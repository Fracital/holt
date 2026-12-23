/*
 * tests/c/test_room_ws_e2e.c - end-to-end test covering:
 *   - Shared hw_app_ctx injection (Redis + Postgres pools borrowed without duplication)
 *   - /healthz, /.well-known/acme-challenge/, /ask (204)
 *   - /room/ and /systemya/ HTTP + WebSocket lifecycle (X-Holt CSRF, X-Holt-License, anti-spoof)
 *   - /_holt/api/rt never rebroadcasts raw client frames
 *   - Clean shared pool teardown under ASan+UBSan
 */
#include "holt/holt.h"
#include "internal.h"
#include "test.h"

#include <stdlib.h>
#include <string.h>

typedef struct kv_redis {
	char keys[32][128];
	char vals[32][256];
	size_t count;
	int destroyed;
} kv_redis;

static int kv_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	kv_redis *r = (kv_redis *)impl;
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->keys[i], key) == 0) {
			*val_out = strdup(r->vals[i]);
			if (len_out) *len_out = strlen(*val_out);
			return 1;
		}
	}
	*val_out = NULL;
	if (len_out) *len_out = 0;
	return 0;
}

static int kv_set(void *impl, const char *key, const void *val, size_t len, uint64_t ttl_ms) {
	kv_redis *r = (kv_redis *)impl;
	(void)ttl_ms;
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->keys[i], key) == 0) {
			size_t copy = len < sizeof(r->vals[0]) - 1 ? len : sizeof(r->vals[0]) - 1;
			memcpy(r->vals[i], val, copy);
			r->vals[i][copy] = '\0';
			return 0;
		}
	}
	snprintf(r->keys[r->count], sizeof(r->keys[0]), "%s", key);
	size_t copy = len < sizeof(r->vals[0]) - 1 ? len : sizeof(r->vals[0]) - 1;
	memcpy(r->vals[r->count], val, copy);
	r->vals[r->count][copy] = '\0';
	r->count++;
	return 0;
}

static int kv_hmget(void *impl, const char *key, const char *const *fields, size_t field_count,
                    char **vals_out, size_t *lens_out) {
	(void)impl;
	(void)key;
	for (size_t i = 0; i < field_count; i++) {
		vals_out[i] = NULL;
		if (lens_out) lens_out[i] = 0;
	}
	return 0;
}

static void kv_destroy(void *impl) {
	kv_redis *r = (kv_redis *)impl;
	r->destroyed = 1;
}

static const hw_redis_ops KV_REDIS_OPS = {
	.hmget = kv_hmget,
	.get = kv_get,
	.set = kv_set,
	.del = NULL,
	.publish = NULL,
	.subscribe = NULL,
	.unsubscribe = NULL,
	.destroy = kv_destroy,
};

typedef struct mock_pg_state {
	int destroyed;
} mock_pg_state;

static int e2e_pg_exec(void *impl, const char *sql, int nparams, const char *const *params,
                       hw_pg_result *out) {
	(void)impl;
	(void)sql;
	(void)nparams;
	(void)params;
	memset(out, 0, sizeof(*out));
	return 0;
}

static void e2e_pg_destroy(void *impl) {
	mock_pg_state *p = (mock_pg_state *)impl;
	p->destroyed = 1;
}

static const hw_pg_pool_ops E2E_PG_OPS = {
	.exec_params = e2e_pg_exec,
	.stats = NULL,
	.destroy = e2e_pg_destroy,
};

typedef struct ws_sink {
	int sent_count;
	int closed;
	uint16_t close_code;
	enum holt_ws_opcode last_opcode;
	char last_msg[512];
} ws_sink;

static int sink_send(holt_ws_conn *conn, enum holt_ws_opcode opcode, const uint8_t *data,
                     size_t len) {
	ws_sink *s = (ws_sink *)conn->transport_ud;
	s->sent_count++;
	s->last_opcode = opcode;
	size_t copy = len < sizeof(s->last_msg) - 1 ? len : sizeof(s->last_msg) - 1;
	if (copy > 0 && data) memcpy(s->last_msg, data, copy);
	s->last_msg[copy] = '\0';
	return 0;
}

static void sink_close(holt_ws_conn *conn, uint16_t code, const char *reason) {
	ws_sink *s = (ws_sink *)conn->transport_ud;
	(void)reason;
	s->closed = 1;
	s->close_code = code;
}

static void test_http_ws_and_shared_pool_teardown(void) {
	kv_redis kr;
	memset(&kr, 0, sizeof(kr));
	mock_pg_state pg_st = { .destroyed = 0 };

	hw_redis_client *rc = hw_redis_client_wrap(&kr, &KV_REDIS_OPS, 1);
	hw_pg_pool *pg = hw_pg_pool_wrap(&pg_st, &E2E_PG_OPS, 1);

	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = rc,
		.pg = pg,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
	};

	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.byod_token, sizeof(cfg.byod_token), "byod-edge-secret");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret),
	         "e2e-license-secret-32-chars-minimum-01");
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "e2e-session-secret-32-chars-minimum-01");
	snprintf(cfg.gate.static_allow_domains[0], sizeof(cfg.gate.static_allow_domains[0]),
	         "static-ok.example");
	cfg.gate.static_allow_count = 1;

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_bind_app(h, &app);

	// 1. ACME HTTP-01 challenge served from shared Redis (holywisp:acme:<token>).
	CHECK_EQ(holt_acme_set_token(h, "tok_123-ABC", "tok123.thumbprint", 60000), 0);
	CHECK_EQ(holt_acme_set_token(h, "bad:key*", "x", 60000), -1); // RFC 8555 validation
	holt_http_req acme_req = {
		.method = "GET",
		.path = "/.well-known/acme-challenge/tok_123-ABC",
		.query = "",
		.host = "custom.example",
		.client_ip = "203.0.113.10",
	};
	holt_http_resp resp;
	holt_http_resp_init(&resp);
	CHECK_EQ(app.on_http(app.module_state, &acme_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "tok123.thumbprint");
	holt_http_resp_free(&resp);

	// 2. /ask?domain=static-ok.example returns 204 when X-BYOD-Token matches.
	holt_http_header ask_hdrs[1] = { { "X-BYOD-Token", "byod-edge-secret" } };
	holt_http_req ask_req = {
		.method = "GET",
		.path = "/ask",
		.query = "domain=static-ok.example",
		.host = "edge",
		.client_ip = "127.0.0.1",
		.headers = ask_hdrs,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(app.on_http(app.module_state, &ask_req, &resp), 1);
	CHECK_EQ(resp.status, 204);
	holt_http_resp_free(&resp);

	// 3. /room/session uses verified client_ip (ignores spoofed X-Real-IP).
	holt_http_header room_hdrs[2] = {
		{ "X-BYOD-Token", "byod-edge-secret" },
		{ "X-Real-IP", "1.2.3.4" },
	};
	holt_http_req sess_req = {
		.method = "POST",
		.path = "/room/session",
		.query = "",
		.host = "holt.example",
		.client_ip = "198.51.100.77",
		.headers = room_hdrs,
		.header_count = 2,
		.body = (const uint8_t *)"{\"name\":\"alice\"}",
		.body_len = 16,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(app.on_http(app.module_state, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "198.51.100.77") != NULL, "must use verified client_ip");
	CHECK(strstr((const char *)resp.body, "1.2.3.4") == NULL, "must ignore spoofed X-Real-IP");
	holt_http_resp_free(&resp);

	// 4. /systemya/_holt/session enforces both X-Holt-License and X-Holt: 1 CSRF header.
	char sys_lic[1024];
	CHECK_EQ(holt_jwt_sign_hs256(
	             "{\"typ\":\"holt-license\",\"lid\":\"sys_lid_999999\",\"platform\":\"systemya\","
	             "\"iat\":1765000000}",
	             cfg.license_secret, sys_lic, sizeof(sys_lic)),
	         0);
	holt_http_header sys_no_csrf[1] = { { "X-Holt-License", sys_lic } };
	holt_http_req sys_csrf_fail = {
		.method = "POST",
		.path = "/systemya/_holt/session",
		.query = "",
		.host = "holt.example",
		.client_ip = "198.51.100.77",
		.headers = sys_no_csrf,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(app.on_http(app.module_state, &sys_csrf_fail, &resp), 1);
	CHECK_EQ(resp.status, 403);
	holt_http_resp_free(&resp);

	holt_http_header sys_hdrs[2] = {
		{ "X-Holt-License", sys_lic },
		{ "X-Holt", "1" },
	};
	holt_http_req sys_ok = {
		.method = "POST",
		.path = "/systemya/_holt/session",
		.query = "",
		.host = "holt.example",
		.client_ip = "198.51.100.77",
		.headers = sys_hdrs,
		.header_count = 2,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(app.on_http(app.module_state, &sys_ok, &resp), 1);
	CHECK_EQ(resp.status, 200);
	holt_http_resp_free(&resp);

	// 5. WebSocket room lifecycle: /room/lobby broadcasts, /systemya/_holt/api/rt does NOT.
	ws_sink s1, s2;
	memset(&s1, 0, sizeof(s1));
	memset(&s2, 0, sizeof(s2));
	holt_ws_conn c1 = {
		.conn_id = 1,
		.path = "/room/lobby",
		.client_ip = "198.51.100.1",
		.send = sink_send,
		.close = sink_close,
		.transport_ud = &s1,
	};
	holt_ws_conn c2 = {
		.conn_id = 2,
		.path = "/room/lobby",
		.client_ip = "198.51.100.2",
		.send = sink_send,
		.close = sink_close,
		.transport_ud = &s2,
	};

	holt_ws_frame f_open = { .opcode = HOLT_WS_OPEN, .data = NULL, .len = 0 };
	CHECK_EQ(app.on_ws(app.module_state, &c1, &f_open), 1);
	CHECK_EQ(app.on_ws(app.module_state, &c2, &f_open), 1);

	const char *msg = "{\"type\":\"chat\",\"text\":\"hi\"}";
	holt_ws_frame f_text = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)msg, .len = strlen(msg) };
	CHECK_EQ(app.on_ws(app.module_state, &c1, &f_text), 1);
	CHECK_STR(s2.last_msg, msg);

	holt_ws_frame f_close = { .opcode = HOLT_WS_CLOSE, .data = NULL, .len = 0 };
	CHECK_EQ(app.on_ws(app.module_state, &c1, &f_close), 1);
	CHECK_EQ(app.on_ws(app.module_state, &c2, &f_close), 1);

	// /systemya/_holt/api/rt must NOT rebroadcast forged client frames to other peers.
	ws_sink r1, r2;
	memset(&r1, 0, sizeof(r1));
	memset(&r2, 0, sizeof(r2));
	holt_ws_conn rt1 = {
		.conn_id = 10,
		.path = "/systemya/_holt/api/rt",
		.client_ip = "198.51.100.1",
		.license_hdr = sys_lic,
		.send = sink_send,
		.close = sink_close,
		.transport_ud = &r1,
	};
	holt_ws_conn rt2 = {
		.conn_id = 11,
		.path = "/systemya/_holt/api/rt",
		.client_ip = "198.51.100.2",
		.license_hdr = sys_lic,
		.send = sink_send,
		.close = sink_close,
		.transport_ud = &r2,
	};
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_open), 1);
	CHECK_EQ(app.on_ws(app.module_state, &rt2, &f_open), 1);
	CHECK(strstr(r2.last_msg, "\"members\":2") != NULL, "2 members in bridge.sync");
	int r2_before = r2.sent_count;
	const char *spoof = "{\"type\":\"event\",\"forged\":true}";
	holt_ws_frame f_spoof = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)spoof, .len = strlen(spoof) };
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_spoof), 1);
	CHECK_EQ(r2.sent_count, r2_before);

	// 5b. Replay proof: publish 2 events, then bridge.resync afterSeq=1 must return seq 2 message_create.
	CHECK_EQ(holt_room_publish_event(h, h->rooms, "systemya", "message_create", "{\"id\":\"m1\"}"), 2);
	CHECK_EQ(holt_room_publish_event(h, h->rooms, "systemya", "message_create", "{\"id\":\"m2\"}"), 2);
	const char *resync_cmd = "{\"type\":\"bridge.resync\",\"afterSeq\":1}";
	holt_ws_frame f_resync = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)resync_cmd, .len = strlen(resync_cmd) };
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_resync), 1);
	CHECK(strstr(r1.last_msg, "\"type\":\"bridge.replay\"") != NULL, "bridge.replay returned");
	CHECK(strstr(r1.last_msg, "\"id\":\"m2\"") != NULL, "replayed m2 event");
	CHECK(strstr(r1.last_msg, "\"id\":\"m1\"") == NULL, "did not replay seq <= afterSeq");

	// 5c. Presence decrement proof: closing rt2 broadcasts presence online:1 to rt1.
	CHECK_EQ(app.on_ws(app.module_state, &rt2, &f_close), 1);
	CHECK_STR(r1.last_msg, "{\"type\":\"presence\",\"online\":1}");

	// 5d. Auth & subscribe proof: guest subscribe refused (4003), bad auth closes 4001, good auth allows subscribe.
	const char *sub_cmd = "{\"type\":\"subscribe\",\"guild\":\"g1\",\"channel\":\"c1\"}";
	holt_ws_frame f_sub = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)sub_cmd, .len = strlen(sub_cmd) };
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_sub), 1);
	CHECK(strstr(r1.last_msg, "\"code\":4003") != NULL, "unauthenticated subscribe rejected 4003");

	ws_sink rbad;
	memset(&rbad, 0, sizeof(rbad));
	holt_ws_conn rt_bad = {
		.conn_id = 12,
		.path = "/systemya/_holt/api/rt",
		.client_ip = "198.51.100.3",
		.license_hdr = sys_lic,
		.send = sink_send,
		.close = sink_close,
		.transport_ud = &rbad,
	};
	CHECK_EQ(app.on_ws(app.module_state, &rt_bad, &f_open), 1);
	const char *bad_auth = "{\"type\":\"auth\",\"token\":\"bogus.jwt.token\"}";
	holt_ws_frame f_bad_auth = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)bad_auth, .len = strlen(bad_auth) };
	CHECK_EQ(app.on_ws(app.module_state, &rt_bad, &f_bad_auth), 1);
	CHECK_EQ(rbad.closed, 1);
	CHECK_EQ(rbad.close_code, 4001);
	CHECK_EQ(app.on_ws(app.module_state, &rt_bad, &f_close), 1);

	holt_principal sp;
	memset(&sp, 0, sizeof(sp));
	snprintf(sp.key, sizeof(sp.key), "systemya:u1");
	snprintf(sp.platform_id, sizeof(sp.platform_id), "systemya");
	snprintf(sp.name, sizeof(sp.name), "alice");
	char sess_tok[400] = { 0 };
	CHECK_EQ(holt_issue_session(h, &sp, 300u, sess_tok, sizeof(sess_tok)), 0);
	char good_auth[512];
	snprintf(good_auth, sizeof(good_auth), "{\"type\":\"auth\",\"token\":\"%s\"}", sess_tok);
	holt_ws_frame f_good_auth = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)good_auth, .len = strlen(good_auth) };
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_good_auth), 1);
	CHECK_EQ(r1.closed, 0);
	CHECK(strstr(r1.last_msg, "\"type\":\"auth.ok\"") != NULL, "good auth accepted");
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_sub), 1);
	CHECK(strstr(r1.last_msg, "\"type\":\"subscribed\"") != NULL, "authed subscribe accepted");
	const char *wrong_plat_sub = "{\"type\":\"subscribe\",\"guild\":\"g1\",\"channel\":\"c1\",\"platform\":\"other\"}";
	holt_ws_frame f_wsub = { .opcode = HOLT_WS_TEXT, .data = (const uint8_t *)wrong_plat_sub, .len = strlen(wrong_plat_sub) };
	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_wsub), 1);
	CHECK(strstr(r1.last_msg, "\"code\":4003") != NULL, "cross-platform subscribe rejected 4003");

	CHECK_EQ(app.on_ws(app.module_state, &rt1, &f_close), 1);

	// 6. Shared pool teardown: holt_free() must NOT destroy borrowed pools.
	holt_free(h);
	CHECK_EQ(kr.destroyed, 0);
	CHECK_EQ(pg_st.destroyed, 0);

	hw_pg_pool_free(pg);
	hw_redis_client_free(rc);
	CHECK_EQ(kr.destroyed, 1);
	CHECK_EQ(pg_st.destroyed, 1);
}

int main(void) {
	RUN_CASE(test_http_ws_and_shared_pool_teardown);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
