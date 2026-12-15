/*
 * tests/c/test_chat_service.c - Comprehensive C11 unit and concurrency tests for
 * holt/chat_service.h (hook signing, rate limiter, event bus, avatar URL SSRF validator,
 * chat HTTP service routes, Discord gateway ingestion, and signed platform relay payloads).
 */
#include "holt/chat_service.h"
#include "test.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- Mock Postgres pool ----------------------------------------------------------------------

#define MOCK_MAX_CALLS  32
#define MOCK_MAX_PARAMS 16
#define MOCK_MAX_ROWS   8
#define MOCK_MAX_COLS   20

typedef struct mock_pg_call {
	char sql[1024];
	int nparams;
	char params[MOCK_MAX_PARAMS][256];
} mock_pg_call;

typedef struct mock_pg_resp {
	int rc;
	size_t row_count;
	size_t col_count;
	size_t row_cols[MOCK_MAX_ROWS];
	int is_null[MOCK_MAX_ROWS][MOCK_MAX_COLS];
	char cells[MOCK_MAX_ROWS][MOCK_MAX_COLS][256];
} mock_pg_resp;

typedef struct mock_pg {
	mock_pg_call calls[MOCK_MAX_CALLS];
	size_t call_count;
	mock_pg_resp resps[MOCK_MAX_CALLS];
	size_t resp_count;
	size_t resp_cursor;
} mock_pg;

static char *test_strdup(const char *s) {
	size_t len = strlen(s);
	char *p = malloc(len + 1u);
	CHECK(p != NULL, "oom");
	memcpy(p, s, len + 1u);
	return p;
}

static int mock_pg_exec(void *impl, const char *sql, int nparams, const char *const *params,
                        hw_pg_result *out) {
	mock_pg *m = (mock_pg *)impl;
	CHECK(m != NULL && sql != NULL && out != NULL, "invalid mock pg args");
	memset(out, 0, sizeof(*out));
	CHECK(m->call_count < MOCK_MAX_CALLS, "too many pg calls");

	mock_pg_call *c = &m->calls[m->call_count++];
	snprintf(c->sql, sizeof(c->sql), "%s", sql);
	c->nparams = nparams;
	CHECK(nparams >= 0 && nparams <= MOCK_MAX_PARAMS, "nparams out of range");
	for (int i = 0; i < nparams; i++) {
		snprintf(c->params[i], sizeof(c->params[i]), "%s", params[i] ? params[i] : "<NULL>");
	}

	if (m->resp_cursor >= m->resp_count) return 0;
	const mock_pg_resp *r = &m->resps[m->resp_cursor++];
	if (r->rc != 0) return r->rc;

	out->col_count = r->col_count;
	if (r->row_count > 0) {
		out->rows = calloc(r->row_count, sizeof(*out->rows));
		CHECK(out->rows != NULL, "oom");
		out->row_count = r->row_count;
		for (size_t row = 0; row < r->row_count; row++) {
			size_t ncols = r->row_cols[row];
			out->rows[row].cols = calloc(ncols, sizeof(char *));
			CHECK(out->rows[row].cols != NULL, "oom");
			out->rows[row].col_count = ncols;
			for (size_t col = 0; col < ncols; col++) {
				if (!r->is_null[row][col]) {
					out->rows[row].cols[col] = test_strdup(r->cells[row][col]);
				}
			}
		}
	}
	return 0;
}

static const hw_pg_pool_ops MOCK_PG_OPS = {
	.exec_params = mock_pg_exec,
	.stats = NULL,
	.destroy = NULL,
};

static void mock_pg_push_row(mock_pg_resp *r, size_t ncols, const char *const *vals) {
	CHECK(r->row_count < MOCK_MAX_ROWS, "too many rows");
	CHECK(ncols <= MOCK_MAX_COLS, "too many cols");
	size_t idx = r->row_count++;
	r->col_count = ncols;
	r->row_cols[idx] = ncols;
	for (size_t i = 0; i < ncols; i++) {
		if (!vals[i]) {
			r->is_null[idx][i] = 1;
		} else {
			r->is_null[idx][i] = 0;
			snprintf(r->cells[idx][i], sizeof(r->cells[idx][i]), "%s", vals[i]);
		}
	}
}

// ---- Mock Redis pub/sub client ---------------------------------------------------------------

typedef struct mock_redis {
	char sub_channel[128];
	hw_redis_pubsub_cb sub_cb;
	void *sub_ud;
	int subscribed;
	int unsubscribed;
	int echo_on_publish;
	char last_pub_channel[128];
	char last_pub_msg[1024];
	size_t pub_count;
} mock_redis;

static int mock_redis_publish(void *impl, const char *channel, const void *msg, size_t len) {
	mock_redis *r = (mock_redis *)impl;
	r->pub_count++;
	snprintf(r->last_pub_channel, sizeof(r->last_pub_channel), "%s", channel);
	size_t n = len < sizeof(r->last_pub_msg) - 1u ? len : sizeof(r->last_pub_msg) - 1u;
	memcpy(r->last_pub_msg, msg, n);
	r->last_pub_msg[n] = '\0';
	if (r->echo_on_publish && r->subscribed && r->sub_cb) {
		r->sub_cb(channel, (const char *)msg, len, r->sub_ud);
	}
	return 1;
}

static int mock_redis_subscribe(void *impl, const char *channel, hw_redis_pubsub_cb cb,
                                void *ud, void **sub_out) {
	mock_redis *r = (mock_redis *)impl;
	snprintf(r->sub_channel, sizeof(r->sub_channel), "%s", channel);
	r->sub_cb = cb;
	r->sub_ud = ud;
	r->subscribed = 1;
	*sub_out = r;
	return 0;
}

static void mock_redis_unsubscribe(void *impl, void *sub) {
	mock_redis *r = (mock_redis *)impl;
	CHECK(sub == r, "unsubscribe handle mismatch");
	r->subscribed = 0;
	r->unsubscribed = 1;
}

static int mock_redis_hmget(void *impl, const char *key, const char *const *fields,
                            size_t field_count, char **vals_out, size_t *lens_out) {
	(void)impl; (void)key; (void)fields;
	for (size_t i = 0; i < field_count; i++) {
		vals_out[i] = NULL;
		lens_out[i] = 0;
	}
	return 0;
}

static int mock_redis_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	(void)impl; (void)key;
	*val_out = NULL;
	*len_out = 0;
	return 0;
}

static const hw_redis_ops MOCK_REDIS_OPS = {
	.hmget = mock_redis_hmget,
	.get = mock_redis_get,
	.set = NULL,
	.del = NULL,
	.publish = mock_redis_publish,
	.subscribe = mock_redis_subscribe,
	.unsubscribe = mock_redis_unsubscribe,
	.destroy = NULL,
};

// ---- Test clock ------------------------------------------------------------------------------

typedef struct test_clock {
	uint64_t mono_ms;
	int64_t wall_s;
} test_clock;

static uint64_t test_now_ms(void *ud) {
	return ((test_clock *)ud)->mono_ms;
}

static int64_t test_wall_sec(void *ud) {
	return ((test_clock *)ud)->wall_s;
}

// ---- Case 1: Hook signing & verification -----------------------------------------------------

static void test_hook_signing(void) {
	const char *secret = "test-hook-secret-32bytes-minimum!";
	const char *body = "{\"identities\":[]}";
	int64_t now = 1765000000;
	char sig[128];

	// Exact golden vector verified against Node.js hook-signature.ts.
	int n = holt_hook_sign_body(secret, body, strlen(body), now, sig, sizeof(sig));
	CHECK(n > 0, "sign failed");
	CHECK_STR(sig, "t=1765000000,v1=pLaq8DDg1QwlzPhmMawKRLTjtJrmER_UBOWHSWndm3Q");

	// Valid at exact time and +/- 300s boundary.
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), sig, now), 1);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), sig, now + 300), 1);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), sig, now - 300), 1);

	// Rejected outside 300s skew window.
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), sig, now + 301), 0);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), sig, now - 301), 0);

	// Reversed order + whitespace around comma still valid (matches TS split/trim).
	const char *reordered = " v1=pLaq8DDg1QwlzPhmMawKRLTjtJrmER_UBOWHSWndm3Q , t=1765000000 ";
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), reordered, now), 1);

	// Tampered body, wrong secret, truncated sig, bad timestamp rejected.
	CHECK_EQ(holt_hook_verify_body(secret, "{\"identities\":[1]}", 18, sig, now), 0);
	CHECK_EQ(holt_hook_verify_body("wrong-secret", body, strlen(body), sig, now), 0);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), "t=1765000000,v1=short", now), 0);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), "t=1765000000x,v1=pLaq8DDg1QwlzPhmMawKRLTjtJrmER_UBOWHSWndm3Q", now), 0);
	CHECK_EQ(holt_hook_verify_body(secret, body, strlen(body), NULL, now), 0);

	// Empty body + large body (> 1024 byte heap path).
	CHECK(holt_hook_sign_body(secret, "", 0, now, sig, sizeof(sig)) > 0, "empty sign");
	CHECK_EQ(holt_hook_verify_body(secret, "", 0, sig, now), 1);

	char big[4096];
	memset(big, 'A', sizeof(big));
	CHECK(holt_hook_sign_body(secret, big, sizeof(big), now, sig, sizeof(sig)) > 0, "big sign");
	CHECK_EQ(holt_hook_verify_body(secret, big, sizeof(big), sig, now), 1);
	big[2000] = 'B';
	CHECK_EQ(holt_hook_verify_body(secret, big, sizeof(big), sig, now), 0);
}

// ---- Case 2: Rate limiter (single-threaded + multi-threaded) ---------------------------------

typedef struct rl_thread_arg {
	holt_rate_limiter *rl;
	int allowed_count;
} rl_thread_arg;

static void *rl_worker(void *ud) {
	rl_thread_arg *arg = (rl_thread_arg *)ud;
	for (int i = 0; i < 50; i++) {
		holt_rate_limit_result res;
		if (holt_rate_limiter_check(arg->rl, "shared-key", 10000u, &res) == 1) {
			arg->allowed_count++;
		}
	}
	return NULL;
}

static void test_rate_limiter(void) {
	holt_rate_limiter *rl = holt_rate_limiter_new(2u, 3u, 5000u);
	CHECK(rl != NULL, "rl new");

	holt_rate_limit_result r;
	CHECK_EQ(holt_rate_limiter_check(rl, "ip:1.1.1.1", 1000u, &r), 1);
	CHECK_EQ(r.allowed, 1);
	CHECK_EQ(r.remaining, 2);
	CHECK_EQ(r.retry_after_s, 0);

	CHECK_EQ(holt_rate_limiter_check(rl, "ip:1.1.1.1", 1500u, &r), 1);
	CHECK_EQ(r.remaining, 1);

	CHECK_EQ(holt_rate_limiter_check(rl, "ip:1.1.1.1", 2000u, &r), 1);
	CHECK_EQ(r.remaining, 0);

	// 4th request within 5000ms window is denied; window ends at 6000ms -> 3.5s -> ceil 4s.
	CHECK_EQ(holt_rate_limiter_check(rl, "ip:1.1.1.1", 2500u, &r), 0);
	CHECK_EQ(r.allowed, 0);
	CHECK_EQ(r.retry_after_s, 4);

	// After window expires (6000ms), allowed again.
	CHECK_EQ(holt_rate_limiter_check(rl, "ip:1.1.1.1", 6000u, &r), 1);
	CHECK_EQ(r.remaining, 2);

	// Bounded capacity (max_keys=2): inserting 2nd and 3rd key evicts oldest cleanly.
	CHECK_EQ(holt_rate_limiter_check(rl, "ip:2.2.2.2", 6100u, &r), 1);
	CHECK_EQ(holt_rate_limiter_check(rl, "ip:3.3.3.3", 6200u, &r), 1);
	holt_rate_limiter_free(rl);

	// Multi-threaded exact limit enforcement: 4 threads x 50 attempts, limit = 25.
	holt_rate_limiter *mt = holt_rate_limiter_new(64u, 25u, 60000u);
	CHECK(mt != NULL, "mt rl new");
	pthread_t tids[4];
	rl_thread_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].rl = mt;
		args[i].allowed_count = 0;
		CHECK_EQ(pthread_create(&tids[i], NULL, rl_worker, &args[i]), 0);
	}
	int total_allowed = 0;
	for (int i = 0; i < 4; i++) {
		CHECK_EQ(pthread_join(tids[i], NULL), 0);
		total_allowed += args[i].allowed_count;
	}
	CHECK_EQ(total_allowed, 25);
	holt_rate_limiter_free(mt);
}

// ---- Case 3: Event bus (local + Redis dedup + Postgres event_log) ----------------------------

typedef struct event_sink {
	size_t count;
	uint64_t last_seq;
	char last_type[64];
	char last_payload[256];
} event_sink;

static void on_test_event(const holt_event *ev, void *ud) {
	event_sink *s = (event_sink *)ud;
	s->count++;
	s->last_seq = ev->seq;
	snprintf(s->last_type, sizeof(s->last_type), "%s", ev->type);
	snprintf(s->last_payload, sizeof(s->last_payload), "%s", ev->payload_json);
}

static void test_event_bus(void) {
	mock_pg mpg;
	memset(&mpg, 0, sizeof(mpg));
	const char *seq_row[1] = { "42" };
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 1, seq_row);
	hw_pg_pool *pg = hw_pg_pool_wrap(&mpg, &MOCK_PG_OPS, 0);

	mock_redis mred;
	memset(&mred, 0, sizeof(mred));
	mred.echo_on_publish = 1; // Simulate Redis echoing our own publish back to us.
	hw_redis_client *rc = hw_redis_client_wrap(&mred, &MOCK_REDIS_OPS, 0);

	holt_event_bus_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.redis = rc;
	cfg.pg = pg;
	cfg.redis_channel = "holt:test:rt";
	cfg.origin_tag = "node-a";
	cfg.persist_event_log = 1;

	holt_event_bus *bus = holt_event_bus_new(&cfg);
	CHECK(bus != NULL, "bus new");
	CHECK_EQ(mred.subscribed, 1);
	CHECK_STR(mred.sub_channel, "holt:test:rt");

	event_sink sink;
	memset(&sink, 0, sizeof(sink));
	uint64_t sub_id = holt_event_bus_subscribe(bus, HOLT_EVENT_BRIDGE_OWNER, on_test_event, &sink);
	CHECK(sub_id != 0, "subscribe failed");

	uint64_t seq = 0;
	CHECK_EQ(holt_event_bus_emit(bus, HOLT_EVENT_BRIDGE_OWNER, "bridge.message.create",
	                             "{\"id\":99}", &seq), 0);
	// Postgres returned seq=42; self-echo from Redis was deduped so sink saw count==1.
	CHECK_EQ(seq, 42);
	CHECK_EQ(sink.count, 1);
	CHECK_EQ(sink.last_seq, 42);
	CHECK_STR(sink.last_type, "bridge.message.create");
	CHECK_STR(sink.last_payload, "{\"id\":99}");
	CHECK_EQ(mred.pub_count, 1);
	CHECK_EQ(mpg.call_count, 1);

	// Remote process publishes on Redis with a different origin -> delivered locally!
	const char *remote_msg =
		"{\"origin\":\"node-b\",\"seq\":50,\"ownerKey\":\"discord:bridge\","
		"\"type\":\"bridge.message.delete\",\"payload\":{\"id\":99}}";
	mred.sub_cb("holt:test:rt", remote_msg, strlen(remote_msg), mred.sub_ud);
	CHECK_EQ(sink.count, 2);
	CHECK_EQ(sink.last_seq, 50);
	CHECK_STR(sink.last_type, "bridge.message.delete");
	CHECK_STR(sink.last_payload, "{\"id\":99}");

	// Next local emit (no DB row returned) stays strictly monotonic (> 50 -> 51).
	CHECK_EQ(holt_event_bus_emit(bus, HOLT_EVENT_BRIDGE_OWNER, "bridge.ping", "{}", &seq), 0);
	CHECK_EQ(seq, 51);
	CHECK_EQ(sink.count, 3);

	// Unsubscribe stops further delivery.
	CHECK_EQ(holt_event_bus_unsubscribe(bus, sub_id), 1);
	CHECK_EQ(holt_event_bus_unsubscribe(bus, sub_id), 0);
	CHECK_EQ(holt_event_bus_emit(bus, HOLT_EVENT_BRIDGE_OWNER, "bridge.ping", "{}", &seq), 0);
	CHECK_EQ(sink.count, 3);

	holt_event_bus_free(bus);
	CHECK_EQ(mred.unsubscribed, 1);

	hw_redis_client_free(rc);
	hw_pg_pool_free(pg);
}

// ---- Case 4: Partner avatar URL SSRF validator -----------------------------------------------

static void test_partner_avatar_url(void) {
	// Valid URLs
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com/a/b.png"), 1);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com:443/avatar.webp?v=1"), 1);
	CHECK_EQ(holt_validate_partner_avatar_url("HTTPS://Sub-1.Media.Example.org/img"), 1);

	// Rejected: non-HTTPS, non-443 ports
	CHECK_EQ(holt_validate_partner_avatar_url("http://cdn.example.com/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com:8443/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com:80/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com:0443/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com:/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("javascript:alert(1)"), 0);

	// Rejected: IP literals (IPv4, IPv6, decimal, hex, octal)
	CHECK_EQ(holt_validate_partner_avatar_url("https://127.0.0.1/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://169.254.169.254/latest/meta-data/"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://1.1.1.1/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://[::1]/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://[2606:4700::1]/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://2130706433/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://0x7f.0x00.0x00.0x01/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://0177.0.0.1/a.png"), 0);

	// Rejected: localhost, single-label, .local, .internal, .lan, .home.arpa
	CHECK_EQ(holt_validate_partner_avatar_url("https://localhost/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://foo.localhost/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://printer.local/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://db.internal/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://router.lan/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://nas.home.arpa/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://intranet/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com./a.png"), 0);

	// Rejected: credentials, backslash, control chars, whitespace, NULL
	CHECK_EQ(holt_validate_partner_avatar_url("https://user:pass@cdn.example.com/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com@127.0.0.1/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com\\@127.0.0.1/a.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com/a\r\n.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url("https://cdn.example.com/a b.png"), 0);
	CHECK_EQ(holt_validate_partner_avatar_url(NULL), 0);
	CHECK_EQ(holt_validate_partner_avatar_url(""), 0);
}

// ---- Case 5: Chat HTTP routes ----------------------------------------------------------------

static int has_resp_header(const holt_http_resp *resp, const char *needle) {
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		if (strstr(resp->extra_headers[i], needle) != NULL) return 1;
	}
	return 0;
}

static void test_chat_http_routes(void) {
	mock_pg mpg;
	memset(&mpg, 0, sizeof(mpg));
	hw_pg_pool *pg = hw_pg_pool_wrap(&mpg, &MOCK_PG_OPS, 0);

	holt_event_bus *bus = holt_event_bus_new(NULL);
	event_sink sink;
	memset(&sink, 0, sizeof(sink));
	(void)holt_event_bus_subscribe(bus, HOLT_EVENT_BRIDGE_OWNER, on_test_event, &sink);

	holt_rate_limiter *rl = holt_rate_limiter_new(64u, 10u, 60000u);
	test_clock clk = { .mono_ms = 5000u, .wall_s = 1765000000 };

	holt_platform_hook platforms[2];
	memset(platforms, 0, sizeof(platforms));
	snprintf(platforms[0].platform_id, sizeof(platforms[0].platform_id), "abulxt");
	snprintf(platforms[0].identity_namespace, sizeof(platforms[0].identity_namespace), "abulxt");
	snprintf(platforms[0].hook_secret, sizeof(platforms[0].hook_secret), "abulxt-secret-key-12345");
	platforms[0].trusted = 1;

	snprintf(platforms[1].platform_id, sizeof(platforms[1].platform_id), "partner");
	snprintf(platforms[1].identity_namespace, sizeof(platforms[1].identity_namespace), "partner");
	snprintf(platforms[1].hook_secret, sizeof(platforms[1].hook_secret), "partner-secret-key-99999");
	platforms[1].trusted = 0;

	holt_chat_service_config svc;
	memset(&svc, 0, sizeof(svc));
	svc.pg = pg;
	svc.bus = bus;
	svc.limiter = rl;
	svc.now_ms = test_now_ms;
	svc.wall_sec = test_wall_sec;
	svc.clock_ud = &clk;
	svc.platforms = platforms;
	svc.platform_count = 2u;

	holt_http_req req;
	holt_http_resp resp;

	// 1. GET /api/discord/bridge/channels
	const char *ch_row[13] = {
		"7", "100000000000000001", "200000000000000002", "general", "chat here",
		"1", "t", "f", NULL, "t", "0", "0", "5"
	};
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 13, ch_row);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/api/discord/bridge/channels";
	req.query = "guild_id=100000000000000001";
	req.client_ip = "203.0.113.10";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"name\":\"general\"") != NULL, "channel json");
	holt_http_resp_free(&resp);

	// 2. GET /api/discord/bridge/messages
	const char *msg_row[18] = {
		"11", "200000000000000002", "discord", "300000000000000003", "discord:400",
		"vida", "https://cdn.example.com/a.webp", "#ff00ff", "admin", "f",
		"hello world", NULL, NULL, "t", "0", "0", "2026-12-15T00:00:00Z", NULL
	};
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 18, msg_row);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/api/discord/bridge/messages";
	req.query = "channel_id=200000000000000002&limit=10";
	req.client_ip = "203.0.113.10";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"content\":\"hello world\"") != NULL, "msg json");
	holt_http_resp_free(&resp);

	// 3. POST /api/discord/bridge/presence
	mpg.resps[mpg.resp_count++].rc = 0; // upsert presence
	const char *pres_body = "{\"key\":\"abulxt:42\",\"status\":\"dnd\"}";
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/api/discord/bridge/presence";
	req.client_ip = "203.0.113.10";
	req.body = (const uint8_t *)pres_body;
	req.body_len = strlen(pres_body);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"status\":\"dnd\"") != NULL, "presence json");
	CHECK_EQ(sink.count, 1);
	CHECK_STR(sink.last_type, "bridge.presence.update");
	holt_http_resp_free(&resp);

	// 4. GET /avatars/<64hex>.webp (strict lowercase hex + approved row)
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/avatars/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.webp";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 404); // Uppercase rejected!
	holt_http_resp_free(&resp);

	req.path = "/avatars/short.webp";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 404);
	holt_http_resp_free(&resp);

	// Approved WebP bytes encoded as Postgres hex bytea ("RIFF" = 52494646).
	const char *av_row[1] = { "\\x524946460000000057454250" };
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 1, av_row);
	req.path = "/avatars/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.webp";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp.content_type, "image/webp");
	CHECK_EQ(resp.body_len, 12u);
	CHECK(memcmp(resp.body, "RIFF\0\0\0\0WEBP", 12u) == 0, "webp bytes");
	CHECK_EQ(has_resp_header(&resp, "default-src 'none'; sandbox"), 1);
	CHECK_EQ(has_resp_header(&resp, "nosniff"), 1);
	holt_http_resp_free(&resp);

	// 5. POST /api/platform/partner/identities: unsigned rejected with 401
	const char *id_body =
		"{\"identities\":["
		"{\"key\":\"partner:7\",\"name\":\"Alice\",\"avatar\":\"https://evil.example/x.png\","
		"\"discordId\":\"123456789012345678\",\"admin\":true,\"emailVerified\":true},"
		"{\"key\":\"abulxt:99\",\"name\":\"Spoof\"}"
		"]}";
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/api/platform/partner/identities";
	req.body = (const uint8_t *)id_body;
	req.body_len = strlen(id_body);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	holt_http_resp_free(&resp);

	// Signed partner push: only partner:7 is upserted (abulxt:99 ignored), and untrusted
	// partner cannot set avatar, discordId, or admin!
	char sig[128];
	CHECK(holt_hook_sign_body(platforms[1].hook_secret, id_body, strlen(id_body),
	                          clk.wall_s, sig, sizeof(sig)) > 0, "sign partner");
	holt_http_header hdrs[1] = { { "X-Holt-Signature", sig } };
	req.headers = hdrs;
	req.header_count = 1u;
	size_t call_before = mpg.call_count;
	mpg.resps[mpg.resp_count++].rc = 0; // upsert identity
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"updated\":1}");
	// Verify DB params: avatar="", discord_id="", admin="false", email_verified="true".
	CHECK_EQ(mpg.call_count, call_before + 1u);
	CHECK_STR(mpg.calls[call_before].params[0], "partner:7");
	CHECK_STR(mpg.calls[call_before].params[3], "");
	CHECK_STR(mpg.calls[call_before].params[4], "");
	CHECK_STR(mpg.calls[call_before].params[5], "false");
	CHECK_STR(mpg.calls[call_before].params[6], "true");
	holt_http_resp_free(&resp);

	// 6. POST /api/platform/abulxt/forget: signed, deletes own namespace only.
	const char *forget_body = "{\"keys\":[\"abulxt:42\",\"partner:7\"]}";
	CHECK(holt_hook_sign_body(platforms[0].hook_secret, forget_body, strlen(forget_body),
	                          clk.wall_s, sig, sizeof(sig)) > 0, "sign forget");
	req.path = "/api/platform/abulxt/forget";
	req.body = (const uint8_t *)forget_body;
	req.body_len = strlen(forget_body);
	call_before = mpg.call_count;
	for (int i = 0; i < 4; i++) mpg.resps[mpg.resp_count++].rc = 0;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"forgotten\":1}");
	CHECK_EQ(mpg.call_count, call_before + 4u);
	CHECK_STR(mpg.calls[call_before].params[0], "abulxt:42");
	holt_http_resp_free(&resp);

	// 7. Unowned path returns 0.
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/healthz";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_chat_handle_http(&svc, &req, &resp), 0);
	holt_http_resp_free(&resp);

	holt_rate_limiter_free(rl);
	holt_event_bus_free(bus);
	hw_pg_pool_free(pg);
}

// ---- Case 6: Discord gateway ingestion & signed platform relay payloads ----------------------

static void test_discord_ingest_and_relay(void) {
	mock_pg mpg;
	memset(&mpg, 0, sizeof(mpg));
	hw_pg_pool *pg = hw_pg_pool_wrap(&mpg, &MOCK_PG_OPS, 0);

	holt_event_bus *bus = holt_event_bus_new(NULL);
	event_sink sink;
	memset(&sink, 0, sizeof(sink));
	(void)holt_event_bus_subscribe(bus, HOLT_EVENT_BRIDGE_OWNER, on_test_event, &sink);

	const char *id_row[1] = { "501" };
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 1, id_row); // CREATE
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 1, id_row); // REACTION_ADD
	mock_pg_push_row(&mpg.resps[mpg.resp_count++], 1, id_row); // DELETE

	holt_discord_gateway_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.kind = HOLT_DISCORD_EVENT_MESSAGE_CREATE;
	ev.guild_id = "100000000000000001";
	ev.channel_id = "200000000000000002";
	ev.discord_message_id = "300000000000000003";
	ev.author_id = "400000000000000004";
	ev.author_name = "vida";
	ev.content = "hi from discord";

	holt_discord_ingest_result res;
	CHECK_EQ(holt_discord_ingest_event(pg, bus, &ev, &res), 0);
	CHECK_EQ(res.message_id, 501);
	CHECK_EQ(res.event_seq, 1);
	CHECK_STR(sink.last_type, "bridge.message.create");
	CHECK(strstr(sink.last_payload, "\"authorKey\":\"discord:400000000000000004\"") != NULL, "authorKey");

	// Reaction add
	ev.kind = HOLT_DISCORD_EVENT_REACTION_ADD;
	ev.emoji = "star";
	ev.reactor_key = "discord:400000000000000004";
	CHECK_EQ(holt_discord_ingest_event(pg, bus, &ev, &res), 0);
	CHECK_EQ(res.message_id, 501);
	CHECK_EQ(res.event_seq, 2);
	CHECK_STR(sink.last_type, "bridge.reaction.add");

	// Message delete
	ev.kind = HOLT_DISCORD_EVENT_MESSAGE_DELETE;
	CHECK_EQ(holt_discord_ingest_event(pg, bus, &ev, &res), 0);
	CHECK_EQ(res.message_id, 501);
	CHECK_EQ(res.event_seq, 3);
	CHECK_STR(sink.last_type, "bridge.message.delete");

	// Platform relay payload formatting + signature verification
	const char *hook_secret = "relay-secret-32-bytes-minimum-key";
	int64_t now = 1765000100;
	holt_relay_payload rp;

	CHECK_EQ(holt_discord_format_relay_payload(hook_secret, 1, NULL,
	                                           "{\"id\":\"99\",\"type\":2}", now, &rp), 0);
	CHECK_STR(rp.path, "/interaction");
	CHECK_STR(rp.body, "{\"interaction\":{\"id\":\"99\",\"type\":2}}");
	CHECK_EQ(holt_hook_verify_body(hook_secret, rp.body, rp.body_len, rp.signature, now), 1);
	holt_relay_payload_free(&rp);

	CHECK_EQ(holt_discord_format_relay_payload(hook_secret, 0, "GUILD_MEMBER_ADD",
	                                           "{\"guild_id\":\"100\"}", now, &rp), 0);
	CHECK_STR(rp.path, "/event");
	CHECK_STR(rp.body, "{\"t\":\"GUILD_MEMBER_ADD\",\"d\":{\"guild_id\":\"100\"}}");
	CHECK_EQ(holt_hook_verify_body(hook_secret, rp.body, rp.body_len, rp.signature, now), 1);
	holt_relay_payload_free(&rp);

	holt_event_bus_free(bus);
	hw_pg_pool_free(pg);
}

int main(void) {
	RUN_CASE(test_hook_signing);
	RUN_CASE(test_rate_limiter);
	RUN_CASE(test_event_bus);
	RUN_CASE(test_partner_avatar_url);
	RUN_CASE(test_chat_http_routes);
	RUN_CASE(test_discord_ingest_and_relay);
	printf("PASS (%d checks)\n", g_checks);
	return 0;
}
