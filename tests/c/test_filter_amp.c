/*
 * tests/c/test_filter_amp.c - unit tests for filter API rate-limit token scaling,
 * multi-URL caps (400 instead of silent truncation), nocache rate limit, loopback
 * exemption, Settings Unblocked Links compatibility, and X-Content-Type-Options dedup.
 */
#include "holt/holt.h"
#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct test_clock {
	uint64_t mono_ms;
	int64_t wall_sec;
} test_clock;

static uint64_t mock_now_ms(void *ud) { return ((test_clock *)ud)->mono_ms; }
static int64_t mock_wall_sec(void *ud) { return ((test_clock *)ud)->wall_sec; }

static int resp_has_header(const holt_http_resp *resp, const char *prefix) {
	size_t n = strlen(prefix);
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		if (strncmp(resp->extra_headers[i], prefix, n) == 0) return 1;
	}
	return 0;
}

static int resp_header_count_ci(const holt_http_resp *resp, const char *name) {
	size_t n = strlen(name);
	int count = 0;
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		const char *h = resp->extra_headers[i];
		if (strncasecmp(h, name, n) == 0 && h[n] == ':') count++;
	}
	return count;
}

static holt_ctx *make_ctx(test_clock *clk, hw_app_ctx *app) {
	memset(app, 0, sizeof(*app));
	app->abi_version = HOLT_ABI_VERSION;
	app->now_ms = mock_now_ms;
	app->wall_sec = mock_wall_sec;
	app->clock_ud = clk;
	holt_config cfg;
	holt_config_defaults(&cfg);
	return holt_new(&cfg, app);
}

static void build_unblocked_body(char *buf, size_t cap, int url_count, int nocache, int max_results) {
	size_t pos = 0;
	pos += (size_t)snprintf(buf + pos, cap - pos, "{\"vendors\":[\"goguardian\"],\"urls\":[");
	for (int i = 0; i < url_count; i++) {
		pos += (size_t)snprintf(buf + pos, cap - pos, "%s\"https://site-%d.example.org/\"",
		                        i ? "," : "", i + 1);
	}
	(void)snprintf(buf + pos, cap - pos, "],\"nocache\":%s,\"maxResults\":%d}",
	               nocache ? "true" : "false", max_results);
}

static void build_bulk_body(char *buf, size_t cap, int url_count, int page, int page_size, int nocache) {
	size_t pos = 0;
	pos += (size_t)snprintf(buf + pos, cap - pos, "{\"urls\":\"");
	for (int i = 0; i < url_count; i++) {
		pos += (size_t)snprintf(buf + pos, cap - pos, "%ssite-%d.example.org",
		                        i ? "," : "", i + 1);
	}
	(void)snprintf(buf + pos, cap - pos, "\",\"page\":%d,\"pageSize\":%d,\"nocache\":%s}",
	               page, page_size, nocache ? "true" : "false");
}

static void test_single_check_costs_one_token(void) {
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&clk, &app);
	CHECK(h != NULL, "holt_new failed");

	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "GET";
	hreq.path = "/_holt/api/filter/check";
	hreq.query = "url=example.org&vendor=goguardian";
	hreq.client_ip = "198.51.100.1";

	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Limit: 120"), "std limit 120");
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 119"), "single /check costs 1 std token");
	// JSON responses must not emit X-Content-Type-Options (holyWisp adds it once).
	CHECK_EQ(resp_header_count_ci(&hresp, "X-Content-Type-Options"), 0);
	holt_http_resp_free(&hresp);

	hreq.query = "url=example.org&vendor=goguardian&nocache=true";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Limit: 40"), "nc limit 40");
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 39"), "single nocache /check costs 1 nc token");
	holt_http_resp_free(&hresp);

	holt_free(h);
}

static void test_bulkcheck_costs_url_count_tokens(void) {
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&clk, &app);
	CHECK(h != NULL, "holt_new failed");

	char body[4096];
	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "POST";
	hreq.path = "/_holt/api/filter/bulkcheck";
	hreq.client_ip = "198.51.100.2";

	// 5 URLs with pageSize=5 costs 5 std tokens (120 -> 115).
	build_bulk_body(body, sizeof(body), 5, 1, 5, 0);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 115"), "5-url bulkcheck costs 5 std tokens");
	holt_http_resp_free(&hresp);

	// 5 URLs with pageSize=1 (Discord bot pagination) checks 1 URL -> costs 1 std token (115 -> 114).
	build_bulk_body(body, sizeof(body), 5, 1, 1, 0);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 114"), "pageSize=1 bulkcheck costs 1 std token");
	holt_http_resp_free(&hresp);

	// 5 URLs with pageSize=5 and nocache=true costs 5 nc tokens per call: 8 calls exhaust 40 burst.
	build_bulk_body(body, sizeof(body), 5, 1, 5, 1);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	for (int i = 0; i < 8; i++) {
		holt_http_resp_init(&hresp);
		CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
		CHECK_EQ(hresp.status, 200);
		if (i == 0) {
			CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 35"), "first 5-url nc bulkcheck -> 35");
		}
		if (i == 7) {
			CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 0"), "eighth 5-url nc bulkcheck -> 0");
		}
		holt_http_resp_free(&hresp);
	}

	// 9th call is rate-limited with 429.
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 429);
	CHECK(resp_has_header(&hresp, "Retry-After: "), "missing Retry-After on nc 429");
	holt_http_resp_free(&hresp);

	// Verify lowered nocache refill rate (0.5 tok/s): +1s gives 0.5 tokens (still 429 for 1 URL).
	clk.mono_ms += 1000;
	hreq.method = "GET";
	hreq.path = "/_holt/api/filter/check";
	hreq.query = "url=example.org&vendor=goguardian&nocache=true";
	hreq.body = NULL;
	hreq.body_len = 0;
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 429);
	holt_http_resp_free(&hresp);

	// +1s more (total 2s at 0.5 tok/s = 1.0 token) -> 1-URL nocache /check succeeds.
	clk.mono_ms += 1000;
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	holt_http_resp_free(&hresp);

	holt_free(h);
}

static void test_over_cap_returns_400_no_truncation(void) {
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&clk, &app);
	CHECK(h != NULL, "holt_new failed");

	char body[8192];
	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "POST";
	hreq.client_ip = "198.51.100.3";

	// 1. 50-URL /unblocked with nocache=true -> 400 rejected (cap is 5 for nocache).
	hreq.path = "/_holt/api/filter/unblocked";
	build_unblocked_body(body, sizeof(body), 50, 1, 10);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	CHECK(strstr((const char *)hresp.body, "max 5") != NULL, "clear nocache cap error");
	holt_http_resp_free(&hresp);

	// 2. 6-URL /recommend with nocache=true -> 400 rejected.
	hreq.path = "/_holt/api/filter/recommend";
	build_unblocked_body(body, sizeof(body), 6, 1, 10);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	holt_http_resp_free(&hresp);

	// 3. 51-URL /unblocked with nocache=false -> 400 rejected (not silently truncated to 50).
	hreq.path = "/_holt/api/filter/unblocked";
	build_unblocked_body(body, sizeof(body), 51, 0, 10);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	CHECK(strstr((const char *)hresp.body, "max 50") != NULL, "clear unblocked cap error");
	holt_http_resp_free(&hresp);

	// 4. /bulkcheck with pageSize=11 -> 400 rejected (cap is 10).
	hreq.path = "/_holt/api/filter/bulkcheck";
	build_bulk_body(body, sizeof(body), 11, 1, 11, 0);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	CHECK(strstr((const char *)hresp.body, "pageSize") != NULL, "clear pageSize error");
	holt_http_resp_free(&hresp);

	// 5. /bulkcheck with 33 URLs -> 400 rejected (not silently truncated to 32).
	build_bulk_body(body, sizeof(body), 33, 1, 1, 0);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	CHECK(strstr((const char *)hresp.body, "max 32") != NULL, "clear bulk urls cap error");
	holt_http_resp_free(&hresp);

	// 6. None of the rejected 400 requests consumed tokens: a 5-URL nocache /unblocked
	// still sees full 40 -> 35 remaining.
	hreq.path = "/_holt/api/filter/unblocked";
	build_unblocked_body(body, sizeof(body), 5, 1, 5);
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 35"), "5-url nc /unblocked costs 5 tokens");
	holt_http_resp_free(&hresp);

	holt_free(h);
}

static void test_loopback_exempt_multi_url(void) {
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&clk, &app);
	CHECK(h != NULL, "holt_new failed");

	char body[4096];
	build_bulk_body(body, sizeof(body), 10, 1, 10, 0);

	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "POST";
	hreq.path = "/_holt/api/filter/bulkcheck";
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);

	const char *loopbacks[2] = { "127.0.0.1", "::1" };
	for (int k = 0; k < 2; k++) {
		hreq.client_ip = loopbacks[k];
		for (int i = 0; i < 15; i++) {
			holt_http_resp_init(&hresp);
			CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
			CHECK_EQ(hresp.status, 200);
			if (i == 0) {
				CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 120"), "loopback stays at 120");
			}
			holt_http_resp_free(&hresp);
		}
	}

	holt_free(h);
}

static void test_settings_unblocked_links_flow(void) {
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&clk, &app);
	CHECK(h != NULL, "holt_new failed");

	// Settings -> Unblocked Links fetches up to 50 URLs from /api/links/pool (LIMIT 50)
	// and calls POST /_holt/api/filter/unblocked with nocache=false, maxResults=10.
	char body[8192];
	build_unblocked_body(body, sizeof(body), 50, 0, 10);

	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "POST";
	hreq.path = "/_holt/api/filter/unblocked";
	hreq.client_ip = "198.51.100.5";
	hreq.body = (const uint8_t *)body;
	hreq.body_len = strlen(body);

	// 1st click: 120 -> 70 remaining, all 50 candidates processed.
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 70"), "50-url Settings click costs 50 tokens");
	CHECK(strstr((const char *)hresp.body, "\"totalCandidates\":50") != NULL, "all 50 candidates checked");
	holt_http_resp_free(&hresp);

	// 2nd immediate click: 70 -> 20 remaining, still passes.
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 20"), "second 50-url click -> 20 remaining");
	holt_http_resp_free(&hresp);

	// 3rd immediate click: needs 50 tokens, only 20 remain -> 429.
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 429);
	CHECK(resp_has_header(&hresp, "Retry-After: "), "missing Retry-After on 3rd 50-url click");
	holt_http_resp_free(&hresp);

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_single_check_costs_one_token);
	RUN_CASE(test_bulkcheck_costs_url_count_tokens);
	RUN_CASE(test_over_cap_returns_400_no_truncation);
	RUN_CASE(test_loopback_exempt_multi_url);
	RUN_CASE(test_settings_unblocked_links_flow);
	printf("ALL PASS (%d checks)\n", g_checks);
	return 0;
}
