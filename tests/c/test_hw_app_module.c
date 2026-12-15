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

#include <stdlib.h>
#include <string.h>

extern const hw_app_module *hw_app_module_v1(void);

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

int main(void) {
	RUN_CASE(test_static_registration);
	RUN_CASE(test_dynamic_so_load);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
