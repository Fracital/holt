/*
 * tests/c/test_filter_netcraft.c - Unit tests for Netcraft Extension v4 probe.
 */
#include "test.h"
#include "filter_probe_netcraft.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_netcraft_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_netcraft_build_url("porn.com", url, sizeof(url)), 0);
	CHECK(strstr(url, "/aHR0cHM6Ly9wb3JuLmNvbQ/dodns/info") != NULL, "base64url no trailing slash");

	holt_filter_result r;

	const char *mal = "{\"hoster\":\"NearlyFreeSpeech.NET\",\"risk\":\"3\",\"rank\":48919}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Risk 3 (Dangerous)");

	const char *porn = "{\"hoster\":\"unknown\",\"risk\":\"1\",\"rank\":224154}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Risk 1 (Suspicious)");

	const char *ex = "{\"hoster\":\"Cloudflare, Inc.\",\"risk\":\"0\",\"rank\":2621}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(ex, strlen(ex), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Risk 0 (Safe)");

	/* Empty body / HTTP 204 -> UNKNOWN clean miss, not ERROR. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response("", 0, &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Not listed");

	const char *bad = "{\"error\":\"bad\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	/* Risk 2 maps to WARN (Moderate Risk), not BLOCK. */
	const char *r2 = "{\"hoster\":\"Google LLC\",\"risk\":\"2\",\"rank\":76}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(r2, strlen(r2), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Risk 2 (Moderate Risk)");

	/* Tail-truncated JSON slice without leading '{' still extracts trailing "risk". */
	const char *tail_r2 = "},\"country\":\"US\",\"rank\":76,\"risk\":\"2\",\"topsites\":\"B929\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(tail_r2, strlen(tail_r2), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Risk 2 (Moderate Risk)");

	const char *tail_r3 = "],\"risk\":3,\"topsites\":\"7929\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netcraft_parse_response(tail_r3, strlen(tail_r3), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Risk 3 (Dangerous)");
}

static void test_netcraft_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_netcraft_register(eng), 0);
	CHECK(holt_filter_find_vendor("netcraft") != NULL, "netcraft in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_netcraft_url_and_parse);
	RUN_CASE(test_netcraft_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
