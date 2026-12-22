/*
 * tests/c/test_hw_app_module.c - ASan+UBSan integration test registering Holt's
 * `hw_app_module_v1()` into holyWisp's real `hw_app_registry` both statically (libholt.a)
 * and dynamically via `hw_app_registry_load_so()` (`libhw_holt.so`).
 *
 * Verifies:
 *   - .init / .on_http / .on_ws / .allow_domain / .on_reload / .destroy
 *   - Zero duplicate pools: borrowed host->redis and host->pg are NEVER destroyed on teardown
 *   - In-process TLS SNI approval via hw_app_registry_allow_domain() + SIGHUP reload cache refresh
 *   - Verified req->client_ip anti-spoofing and zero ASan/UBSan leaks
 */
#include "holywisp/app.h"
#include "internal.h"
#include "test.h"

#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern const hw_app_module *hw_app_module_v1(void);

// Minimal stubs for symbols referenced by holyWisp/src/server/app_registry.c when linked standalone.
extern _Atomic int g_hw_log_level;
extern uint64_t hw_now_ms(void);
extern void hw_log(int level, const char *tag, const char *fmt, ...);

_Atomic int g_hw_log_level = 99;

uint64_t hw_now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void hw_log(int level, const char *tag, const char *fmt, ...) {
	(void)level;
	(void)tag;
	(void)fmt;
}

// ---- Host-owned Redis & Postgres mocks (verifying borrowed lifetime) -------------------------

typedef struct host_redis_mock {
	int hmget_calls;
	int destroyed;
	int allow_custom;
} host_redis_mock;

static int hr_hmget(void *impl, const char *key, const char *const *fields, size_t field_count,
                    char **vals_out, size_t *lens_out) {
	host_redis_mock *r = (host_redis_mock *)impl;
	(void)key;
	r->hmget_calls++;
	for (size_t i = 0; i < field_count; i++) {
		vals_out[i] = NULL;
		if (lens_out) lens_out[i] = 0;
		if (strcmp(fields[i], "__ready") == 0) {
			vals_out[i] = strdup("1765000000");
			if (lens_out) lens_out[i] = strlen(vals_out[i]);
		} else if (r->allow_custom && strcmp(fields[i], "custom.example") == 0) {
			vals_out[i] = strdup("fracital");
			if (lens_out) lens_out[i] = strlen(vals_out[i]);
		}
	}
	return 0;
}

static int hr_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	(void)impl;
	if (strcmp(key, "holywisp:acme:tok_hw_1") == 0) {
		*val_out = strdup("tok_hw_1.keyauth");
		if (len_out) *len_out = strlen(*val_out);
		return 1;
	}
	*val_out = NULL;
	if (len_out) *len_out = 0;
	return 0;
}

static void hr_destroy(void *impl) {
	host_redis_mock *r = (host_redis_mock *)impl;
	r->destroyed = 1;
}

static const hw_app_redis_ops HOST_REDIS_OPS = {
	.hmget = hr_hmget,
	.get = hr_get,
	.set = NULL,
	.del = NULL,
	.publish = NULL,
	.subscribe = NULL,
	.unsubscribe = NULL,
	.destroy = hr_destroy,
};

typedef struct host_pg_mock {
	int exec_calls;
	int destroyed;
	int allow_pg_domain;
} host_pg_mock;

static int hp_exec(void *impl, const char *sql, int nparams, const char *const *params,
                   hw_app_pg_result *out) {
	host_pg_mock *p = (host_pg_mock *)impl;
	(void)sql;
	p->exec_calls++;
	memset(out, 0, sizeof(*out));
	if (p->allow_pg_domain) {
		for (int i = 0; i < nparams; i++) {
			if (params[i] && strcmp(params[i], "pg-only.example") == 0) {
				out->row_count = 1;
				out->col_count = 1;
				out->rows = calloc(1, sizeof(*out->rows));
				out->rows[0].col_count = 1;
				out->rows[0].cols = calloc(1, sizeof(char *));
				out->rows[0].cols[0] = strdup("1");
				break;
			}
		}
	}
	return 0;
}

static void hp_destroy(void *impl) {
	host_pg_mock *p = (host_pg_mock *)impl;
	p->destroyed = 1;
}

static const hw_app_pg_ops HOST_PG_OPS = {
	.exec_params = hp_exec,
	.stats = NULL,
	.destroy = hp_destroy,
};

typedef struct ws_capture {
	int sent;
	int closed;
	char last[256];
} ws_capture;

static int cap_send(hw_app_ws_conn *c, enum hw_app_ws_opcode op, const uint8_t *data, size_t len) {
	ws_capture *cap = (ws_capture *)c->transport_ud;
	(void)op;
	cap->sent++;
	size_t n = len < sizeof(cap->last) - 1 ? len : sizeof(cap->last) - 1;
	if (n > 0 && data) memcpy(cap->last, data, n);
	cap->last[n] = '\0';
	return 0;
}

static void cap_close(hw_app_ws_conn *c, uint16_t code, const char *reason) {
	ws_capture *cap = (ws_capture *)c->transport_ud;
	(void)code;
	(void)reason;
	cap->closed = 1;
}

static void run_registry_suite(hw_app_registry *reg, host_redis_mock *rm, host_pg_mock *pm) {
	char err[256] = "";

	// 1. /healthz through registry dispatch.
	hw_app_http_req hreq = {
		.method = "GET",
		.path = "/healthz",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.5",
	};
	hw_app_http_resp resp;
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &hreq, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "ok");
	hw_app_http_resp_free(&resp);

	// 2. ACME HTTP-01 served via shared host->redis.
	hw_app_http_req acme = {
		.method = "GET",
		.path = "/.well-known/acme-challenge/tok_hw_1",
		.query = "",
		.host = "custom.example",
		.client_ip = "203.0.113.5",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &acme, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "tok_hw_1.keyauth");
	hw_app_http_resp_free(&resp);

	// 2b. Unmatched ACME token and /assets/* (when dist_dir is unset) MUST pass through (rc=0)
	// so `use holt;` never breaks fracit.al or splash static/ACME routes.
	hw_app_http_req acme_miss = {
		.method = "GET",
		.path = "/.well-known/acme-challenge/not_in_holt",
		.query = "",
		.host = "fracit.al",
		.client_ip = "203.0.113.5",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &acme_miss, &resp), 0);
	hw_app_http_resp_free(&resp);

	hw_app_http_req site_asset = {
		.method = "GET",
		.path = "/assets/app.js",
		.query = "",
		.host = "fracit.al",
		.client_ip = "203.0.113.5",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &site_asset, &resp), 0);
	hw_app_http_resp_free(&resp);

	// 3. In-process allow_domain() against Redis + Postgres (zero HTTP /ask hop).
	CHECK_EQ(hw_app_registry_allow_domain(reg, "www.custom.example"), 1);
	CHECK_EQ(hw_app_registry_allow_domain(reg, "pg-only.example"), 1);
	CHECK_EQ(hw_app_registry_allow_domain(reg, "nope.example"), 0);

	// 4. SIGHUP reload invalidates caches so revoked domains immediately re-evaluate.
	rm->allow_custom = 0;
	pm->allow_pg_domain = 0;
	CHECK_EQ(hw_app_registry_reload_all(reg, err, sizeof(err)), 0);
	CHECK_EQ(hw_app_registry_allow_domain(reg, "www.custom.example"), 0);
	CHECK_EQ(hw_app_registry_allow_domain(reg, "pg-only.example"), 0);

	// 5. /room/session uses verified client_ip (ignores spoofed X-Real-IP).
	hw_app_header hdrs[2] = {
		{ "X-BYOD-Token", "mod-byod-secret" },
		{ "X-Real-IP", "9.9.9.9" },
	};
	hw_app_http_req room_req = {
		.method = "POST",
		.path = "/room/session",
		.query = "",
		.host = "holt.example",
		.client_ip = "198.51.100.42",
		.headers = hdrs,
		.header_count = 2,
		.body = (const uint8_t *)"{\"name\":\"vida\"}",
		.body_len = 15,
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &room_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "198.51.100.42") != NULL, "verified client_ip");
	CHECK(strstr((const char *)resp.body, "9.9.9.9") == NULL, "must ignore spoofed X-Real-IP");
	hw_app_http_resp_free(&resp);

	// 6. WebSocket /room/lobby + /_holt/api/rt lifecycle.
	ws_capture cap;
	memset(&cap, 0, sizeof(cap));
	hw_app_ws_conn conn = {
		.conn_id = 77,
		.path = "/room/lobby",
		.query = "",
		.client_ip = "198.51.100.42",
		.send = cap_send,
		.close = cap_close,
		.transport_ud = &cap,
	};
	hw_app_ws_frame f_open = { .opcode = HW_APP_WS_OPEN, .data = NULL, .len = 0 };
	hw_app_ws_frame f_ping = { .opcode = HW_APP_WS_PING, .data = (const uint8_t *)"x", .len = 1 };
	hw_app_ws_frame f_close = { .opcode = HW_APP_WS_CLOSE, .data = NULL, .len = 0 };
	CHECK_EQ(hw_app_registry_dispatch_ws(reg, &conn, &f_open), 1);
	CHECK_EQ(cap.sent, 1);
	CHECK_EQ(hw_app_registry_dispatch_ws(reg, &conn, &f_ping), 1);
	CHECK_EQ(cap.sent, 2);
	CHECK_EQ(hw_app_registry_dispatch_ws(reg, &conn, &f_close), 1);
	CHECK(conn.app_ud == NULL, "ws bridge ctx freed on close");
}

static void test_static_registration(void) {
	host_redis_mock rm = { .hmget_calls = 0, .destroyed = 0, .allow_custom = 1 };
	host_pg_mock pm = { .exec_calls = 0, .destroyed = 0, .allow_pg_domain = 1 };
	hw_app_redis redis = { .impl = &rm, .ops = &HOST_REDIS_OPS, .owns_impl = 0 };
	hw_app_pg_pool pg = { .impl = &pm, .ops = &HOST_PG_OPS, .owns_impl = 0 };

	hw_app_host_ctx host = {
		.abi_version = HW_APP_ABI_VERSION,
		.redis = &redis,
		.pg = &pg,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
		.arg = "byod_token=mod-byod-secret session_secret=mod-session-secret-at-least-32-chars",
	};

	hw_app_registry *reg = hw_app_registry_new();
	CHECK(reg != NULL, "registry_new");

	char err[256] = "";
	CHECK_EQ(hw_app_registry_register(reg, hw_app_module_v1(), &host, err, sizeof(err)), 0);
	CHECK_EQ(hw_app_registry_count(reg), 1);

	run_registry_suite(reg, &rm, &pm);

	// Destroy registry: Holt must NOT destroy borrowed host->redis or host->pg!
	hw_app_registry_free(reg);
	CHECK_EQ(rm.destroyed, 0);
	CHECK_EQ(pm.destroyed, 0);
}

static void test_dynamic_so_load(void) {
	host_redis_mock rm = { .hmget_calls = 0, .destroyed = 0, .allow_custom = 1 };
	host_pg_mock pm = { .exec_calls = 0, .destroyed = 0, .allow_pg_domain = 1 };
	hw_app_redis redis = { .impl = &rm, .ops = &HOST_REDIS_OPS, .owns_impl = 0 };
	hw_app_pg_pool pg = { .impl = &pm, .ops = &HOST_PG_OPS, .owns_impl = 0 };

	hw_app_host_ctx host = {
		.abi_version = HW_APP_ABI_VERSION,
		.redis = &redis,
		.pg = &pg,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
		.arg = "byod_token=mod-byod-secret session_secret=mod-session-secret-at-least-32-chars",
	};

	hw_app_registry *reg = hw_app_registry_new();
	CHECK(reg != NULL, "registry_new");

	char err[256] = "";
	int rc = hw_app_registry_load_so(reg, HOLT_BUILD_DIR, "holt", &host, err, sizeof(err));
	CHECK(rc == 0, "load_so failed: %s", err);
	CHECK_EQ(hw_app_registry_count(reg), 1);

	run_registry_suite(reg, &rm, &pm);

	hw_app_registry_free(reg);
	CHECK_EQ(rm.destroyed, 0);
	CHECK_EQ(pm.destroyed, 0);
}

static void write_text_file(const char *path, const char *content) {
	FILE *fp = fopen(path, "wb");
	CHECK(fp != NULL, "fopen %s", path);
	size_t len = strlen(content);
	CHECK_EQ(fwrite(content, 1, len, fp), len);
	fclose(fp);
}

static void test_embed_dist_and_config_json(void) {
	char tmpdir[] = "/tmp/holt-mod-test-XXXXXX";
	CHECK(mkdtemp(tmpdir) != NULL, "mkdtemp");

	char dist_dir[256];
	char assets_dir[280];
	char idx_path[280];
	char asset_path[300];
	char loader_path[280];
	char cfg_path[280];
	snprintf(dist_dir, sizeof(dist_dir), "%s/dist", tmpdir);
	snprintf(assets_dir, sizeof(assets_dir), "%s/dist/assets", tmpdir);
	snprintf(idx_path, sizeof(idx_path), "%s/dist/index.html", tmpdir);
	snprintf(asset_path, sizeof(asset_path), "%s/dist/assets/chunk.abc123.js", tmpdir);
	snprintf(loader_path, sizeof(loader_path), "%s/holt-embed.js", tmpdir);
	snprintf(cfg_path, sizeof(cfg_path), "%s/holt.json", tmpdir);

	CHECK_EQ(mkdir(dist_dir, 0700), 0);
	CHECK_EQ(mkdir(assets_dir, 0700), 0);
	write_text_file(idx_path,
	                "<!doctype html><html><head><script>window.__k=1;</script></head>"
	                "<body><div id=\"root\">v1</div></body></html>");
	write_text_file(asset_path, "console.log('holt-chunk');");
	write_text_file(loader_path, "window.Holt={mount:function(){}};");

	const char *lic_secret = "test-license-secret-32-chars-minimum-01";
	const char *sess_secret = "test-session-secret-32-chars-minimum-01";
	const char *plat_secret = "test-platform-id-secret-32-chars-min-01";

	char cfg_json[2048];
	snprintf(cfg_json, sizeof(cfg_json),
	         "{"
	         "\"byod_token\":\"cfg-byod-secret\","
	         "\"license_secret\":\"%s\","
	         "\"session_secret\":\"%s\","
	         "\"licensing\":true,"
	         "\"public_origin\":\"https://holt.example\","
	         "\"dist_dir\":\"%s\","
	         "\"loader_file\":\"%s\","
	         "\"platforms\":[{"
	         "\"id\":\"abulxt\","
	         "\"name\":\"Abulxt\","
	         "\"identityNamespace\":\"abulxt\","
	         "\"trusted\":true,"
	         "\"chat\":true,"
	         "\"defaultGuild\":\"123456789012345678\","
	         "\"issuer\":\"https://abulxt.example\","
	         "\"secret\":\"%s\","
	         "\"accountLink\":\"https://abulxt.example/account\","
	         "\"settingsLink\":\"https://abulxt.example/settings\","
	         "\"allowedOrigins\":[\"https://abulxt.example\"]"
	         "}]"
	         "}",
	         lic_secret, sess_secret, dist_dir, loader_path, plat_secret);
	write_text_file(cfg_path, cfg_json);

	char arg_buf[320];
	snprintf(arg_buf, sizeof(arg_buf), "config=%s", cfg_path);
	hw_app_host_ctx host = {
		.abi_version = HW_APP_ABI_VERSION,
		.redis = NULL,
		.pg = NULL,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
		.arg = arg_buf,
	};

	hw_app_registry *reg = hw_app_registry_new();
	CHECK(reg != NULL, "registry_new");
	char err[256] = "";
	CHECK_EQ(hw_app_registry_register(reg, hw_app_module_v1(), &host, err, sizeof(err)), 0);

	// 1. GET /holt-embed.js serves loader from disk.
	hw_app_http_req loader_req = {
		.method = "GET",
		.path = "/holt-embed.js",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
	};
	hw_app_http_resp resp;
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &loader_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "window.Holt={mount:function(){}};");
	hw_app_http_resp_free(&resp);

	// 2. Mint valid license for abulxt.
	char lic_tok[1024];
	int64_t now_s = (int64_t)time(NULL);
	char lic_pay[256];
	snprintf(lic_pay, sizeof(lic_pay),
	         "{\"typ\":\"holt-license\",\"lid\":\"abulxt_lid_12345\",\"platform\":\"abulxt\","
	         "\"iat\":%lld,\"exp\":%lld}",
	         (long long)(now_s - 10), (long long)(now_s + 3600));
	CHECK_EQ(holt_jwt_sign_hs256(lic_pay, lic_secret, lic_tok, sizeof(lic_tok)), 0);

	// 3. GET /embed?platform=abulxt&license=<tok> returns HTML with strict CSP + platform block.
	char embed_q[1200];
	snprintf(embed_q, sizeof(embed_q), "platform=abulxt&license=%s", lic_tok);
	hw_app_http_req embed_req = {
		.method = "GET",
		.path = "/embed",
		.query = embed_q,
		.host = "holt.example",
		.client_ip = "203.0.113.10",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &embed_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "id=\"holt-platform\"") != NULL, "platform JSON block");
	CHECK(strstr((const char *)resp.body, "v1") != NULL, "dist index.html served");
	int saw_csp = 0;
	for (size_t i = 0; i < resp.extra_header_count; i++) {
		if (strncmp(resp.extra_headers[i], "Content-Security-Policy:", 24) == 0 &&
		    strstr(resp.extra_headers[i], "'sha256-") != NULL &&
		    strstr(resp.extra_headers[i], "frame-ancestors https://abulxt.example") != NULL) {
			saw_csp = 1;
		}
	}
	CHECK(saw_csp, "strict hash-based CSP header expected");
	hw_app_http_resp_free(&resp);

	// 4. GET /assets/chunk.abc123.js and /abulxt/assets/chunk.abc123.js + traversal block.
	hw_app_http_req asset_req = {
		.method = "GET",
		.path = "/abulxt/assets/chunk.abc123.js",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &asset_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "console.log('holt-chunk');");
	hw_app_http_resp_free(&resp);

	hw_app_http_req trav_req = {
		.method = "GET",
		.path = "/assets/../../etc/passwd",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
	};
	hw_app_http_resp_init(&resp);
	int trav_rc = hw_app_registry_dispatch_http(reg, &trav_req, &resp);
	CHECK(trav_rc == 0 || (trav_rc == 1 && (resp.status == 400 || resp.status == 403)),
	      "path traversal must be blocked (rc=%d status=%d)", trav_rc, resp.status);
	hw_app_http_resp_free(&resp);

	// 5. GET /abulxt/ (proxy embed page) enforces X-Holt-License and serves proxy HTML.
	hw_app_http_req proxy_unlic = {
		.method = "GET",
		.path = "/abulxt/",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &proxy_unlic, &resp), 1);
	CHECK_EQ(resp.status, 403);
	hw_app_http_resp_free(&resp);

	hw_app_header lic_hdr[1] = { { "X-Holt-License", lic_tok } };
	hw_app_http_req proxy_req = {
		.method = "GET",
		.path = "/abulxt/",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
		.headers = lic_hdr,
		.header_count = 1,
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &proxy_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"mode\":\"proxy\"") != NULL, "proxy mode JSON");
	CHECK(strstr((const char *)resp.body, "\"homeGuild\":\"123456789012345678\"") != NULL, "homeGuild");
	hw_app_http_resp_free(&resp);

	// 6. POST /api/session with HS256 identity token -> Bearer session -> GET /api/me.
	char id_pay[512];
	snprintf(id_pay, sizeof(id_pay),
	         "{\"iss\":\"https://abulxt.example\",\"aud\":\"holt\",\"sub\":\"42\","
	         "\"iat\":%lld,\"exp\":%lld,\"jti\":\"jti_e2e_1\",\"name\":\"vida\","
	         "\"email_verified\":true}",
	         (long long)(now_s - 5), (long long)(now_s + 120));
	char id_tok[1024];
	CHECK_EQ(holt_jwt_sign_hs256(id_pay, plat_secret, id_tok, sizeof(id_tok)), 0);

	char sess_body[2400];
	snprintf(sess_body, sizeof(sess_body),
	         "{\"platform\":\"abulxt\",\"license\":\"%s\",\"token\":\"%s\"}",
	         lic_tok, id_tok);
	hw_app_header orig_hdr[1] = { { "Origin", "https://abulxt.example" } };
	hw_app_http_req sess_req = {
		.method = "POST",
		.path = "/api/session",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
		.headers = orig_hdr,
		.header_count = 1,
		.body = (const uint8_t *)sess_body,
		.body_len = strlen(sess_body),
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	char bearer_tok[1024];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "session", bearer_tok, sizeof(bearer_tok)),
	         0);
	hw_app_http_resp_free(&resp);

	char auth_val[1100];
	snprintf(auth_val, sizeof(auth_val), "Bearer %s", bearer_tok);
	hw_app_header me_hdrs[2] = {
		{ "Origin", "https://abulxt.example" },
		{ "Authorization", auth_val },
	};
	hw_app_http_req me_req = {
		.method = "GET",
		.path = "/api/me",
		.query = "",
		.host = "holt.example",
		.client_ip = "203.0.113.10",
		.headers = me_hdrs,
		.header_count = 2,
	};
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"key\":\"abulxt:42\"") != NULL, "verified principal");
	hw_app_http_resp_free(&resp);

	// 7. SIGHUP reload picks up updated dist/index.html.
	write_text_file(idx_path,
	                "<!doctype html><html><head><script>window.__k=2;</script></head>"
	                "<body><div id=\"root\">v2</div></body></html>");
	CHECK_EQ(hw_app_registry_reload_all(reg, err, sizeof(err)), 0);
	hw_app_http_resp_init(&resp);
	CHECK_EQ(hw_app_registry_dispatch_http(reg, &proxy_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "v2") != NULL, "reloaded index.html v2");
	hw_app_http_resp_free(&resp);

	hw_app_registry_free(reg);
	unlink(asset_path);
	unlink(idx_path);
	unlink(loader_path);
	unlink(cfg_path);
	rmdir(assets_dir);
	rmdir(dist_dir);
	rmdir(tmpdir);
}

int main(void) {
	RUN_CASE(test_static_registration);
	RUN_CASE(test_dynamic_so_load);
	RUN_CASE(test_embed_dist_and_config_json);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
