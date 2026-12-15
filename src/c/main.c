/*
 * src/c/main.c - minimal standalone entry point proving libholt.a links and initializes
 * cleanly outside libholywisp-server with shared Redis + Postgres pool handles.
 */
#include "holt/holt.h"

#include <stdio.h>
#include <stdlib.h>

int main(void) {
	const char *redis_host = getenv("HOLT_REDIS_HOST");
	const char *redis_pass = getenv("SHARED_REDIS_PASSWORD");
	const char *pg_url = getenv("HOLT_PG_URL");

	hw_redis_client *redis = hw_redis_client_new_tcp(
		redis_host ? redis_host : "terp.db", 6380, redis_pass, 0, 200);
	hw_pg_pool *pg = pg_url ? hw_pg_pool_new_libpq(pg_url, 8, 2) : NULL;

	hw_app_ctx app;
	app.abi_version = HOLT_ABI_VERSION;
	app.redis = redis;
	app.pg = pg;
	app.now_ms = NULL;
	app.wall_sec = NULL;
	app.clock_ud = NULL;
	app.on_http = NULL;
	app.on_ws = NULL;
	app.module_state = NULL;

	holt_config cfg;
	holt_config_defaults(&cfg);
	cfg.licensing_enabled = 0;

	holt_ctx *h = holt_new(&cfg, &app);
	if (!h) {
		fprintf(stderr, "holt: init failed\n");
		hw_pg_pool_free(pg);
		hw_redis_client_free(redis);
		return 1;
	}
	holt_bind_app(h, &app);

	holt_http_req req = {
		.method = "GET",
		.path = "/healthz",
		.query = "",
		.host = "localhost",
		.client_ip = "127.0.0.1",
		.headers = NULL,
		.header_count = 0,
		.body = NULL,
		.body_len = 0,
	};
	holt_http_resp resp;
	holt_http_resp_init(&resp);
	int handled = app.on_http(app.module_state, &req, &resp);
	printf("holt-standalone: abi=%u handled=%d status=%d body=%.*s\n",
	       app.abi_version, handled, resp.status, (int)resp.body_len,
	       resp.body ? (const char *)resp.body : "");
	holt_http_resp_free(&resp);

	holt_free(h);
	hw_pg_pool_free(pg);
	hw_redis_client_free(redis);
	return 0;
}
