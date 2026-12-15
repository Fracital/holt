/*
 * tests/c/test_domain_gate.c - unit + concurrency tests for on-demand TLS allow_domain(sni),
 * exact SNI preservation (www.), link_route suffix queries, negative caching, and single-flight.
 */
#include "holt/holt.h"
#include "test.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct gate_mock_pg {
	_Atomic int query_count;
	int sleep_us;
	int fail_query;
	const char *approved_domain;
} gate_mock_pg;

static int mock_pg_exec(void *impl, const char *sql, int nparams, const char *const *params,
                        hw_pg_result *out) {
	gate_mock_pg *pg = (gate_mock_pg *)impl;
	atomic_fetch_add(&pg->query_count, 1);
	if (pg->sleep_us > 0) usleep((useconds_t)pg->sleep_us);
	if (pg->fail_query) return -1;

	// Verify we query the real `link_route` table (never non-existent `byod_domains`).
	CHECK(strstr(sql, "link_route") != NULL, "must query link_route table");

	memset(out, 0, sizeof(*out));
	for (int i = 0; i < nparams; i++) {
		if (params[i] && pg->approved_domain && strcmp(params[i], pg->approved_domain) == 0) {
			out->row_count = 1;
			out->col_count = 1;
			out->rows = calloc(1, sizeof(*out->rows));
			out->rows[0].col_count = 1;
			out->rows[0].cols = calloc(1, sizeof(char *));
			out->rows[0].cols[0] = strdup("1");
			break;
		}
	}
	return 0;
}

static const hw_pg_pool_ops MOCK_PG_OPS = {
	.exec_params = mock_pg_exec,
	.stats = NULL,
	.destroy = NULL,
};

typedef struct sf_worker_arg {
	holt_ctx *h;
	const char *sni;
	enum holt_domain_decision result;
} sf_worker_arg;

static void *sf_worker(void *arg) {
	sf_worker_arg *w = (sf_worker_arg *)arg;
	w->result = holt_allow_domain(w->h, w->sni);
	return NULL;
}

static _Atomic int g_acme_orders = 0;
static char g_last_acme_domain[HOLT_MAX_DOMAIN_LEN + 1];

static int mock_acme_order(const char *domain, void *ud) {
	(void)ud;
	snprintf(g_last_acme_domain, sizeof(g_last_acme_domain), "%s", domain);
	atomic_fetch_add(&g_acme_orders, 1);
	return 0;
}

static void test_single_flight_and_www_preservation(void) {
	gate_mock_pg pg = {
		.query_count = 0,
		.sleep_us = 40000,
		.fail_query = 0,
		.approved_domain = "fresh-sni.example",
	};
	hw_pg_pool *pool = hw_pg_pool_wrap(&pg, &MOCK_PG_OPS, 0);

	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = NULL,
		.pg = pool,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);
	cfg.gate.on_acme_order = mock_acme_order;

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	atomic_store(&g_acme_orders, 0);
	g_last_acme_domain[0] = '\0';

	enum { NTHREADS = 16 };
	pthread_t tids[NTHREADS];
	sf_worker_arg args[NTHREADS];
	for (int i = 0; i < NTHREADS; i++) {
		args[i].h = h;
		// www. must be preserved for ACME cert ordering while matching apex in link_route!
		args[i].sni = "WWW.FRESH-SNI.EXAMPLE";
		args[i].result = HOLT_DOMAIN_ERROR;
		CHECK_EQ(pthread_create(&tids[i], NULL, sf_worker, &args[i]), 0);
	}
	for (int i = 0; i < NTHREADS; i++) {
		CHECK_EQ(pthread_join(tids[i], NULL), 0);
		CHECK_EQ(args[i].result, HOLT_DOMAIN_ALLOW);
	}

	CHECK_EQ(atomic_load(&pg.query_count), 1);
	CHECK_EQ(atomic_load(&g_acme_orders), 1);
	CHECK_STR(g_last_acme_domain, "www.fresh-sni.example");

	holt_free(h);
	hw_pg_pool_free(pool);
}

static void test_negative_cache_and_error_not_cached(void) {
	gate_mock_pg pg = {
		.query_count = 0,
		.sleep_us = 0,
		.fail_query = 0,
		.approved_domain = "ok.example",
	};
	hw_pg_pool *pool = hw_pg_pool_wrap(&pg, &MOCK_PG_OPS, 0);

	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = NULL,
		.pg = pool,
		.now_ms = NULL,
		.wall_sec = NULL,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	CHECK_EQ(holt_allow_domain(h, "127.0.0.1"), HOLT_DOMAIN_DENY);
	CHECK_EQ(holt_allow_domain(h, "1.2.3.4.5"), HOLT_DOMAIN_DENY);
	CHECK_EQ(holt_allow_domain(h, "localhost"), HOLT_DOMAIN_DENY);
	CHECK_EQ(atomic_load(&pg.query_count), 0);

	// Unknown domain hits backend once, then negative cache answers.
	CHECK_EQ(holt_allow_domain(h, "unknown.example"), HOLT_DOMAIN_DENY);
	CHECK_EQ(holt_allow_domain(h, "unknown.example"), HOLT_DOMAIN_DENY);
	CHECK_EQ(atomic_load(&pg.query_count), 1);

	// Backend outage returns HOLT_DOMAIN_ERROR and must NOT be negative-cached as DENY.
	pg.fail_query = 1;
	CHECK_EQ(holt_allow_domain(h, "ok.example"), HOLT_DOMAIN_ERROR);
	pg.fail_query = 0;
	CHECK_EQ(holt_allow_domain(h, "ok.example"), HOLT_DOMAIN_ALLOW);

	holt_free(h);
	hw_pg_pool_free(pool);
}

int main(void) {
	RUN_CASE(test_single_flight_and_www_preservation);
	RUN_CASE(test_negative_cache_and_error_not_cached);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
