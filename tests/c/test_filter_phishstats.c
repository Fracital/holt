/*
 * tests/c/test_filter_phishstats.c - Unit tests for PhishStats API probe.
 */
#include "test.h"
#include "filter_probe_phishstats.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_phishstats_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_phishstats_build_url("example.com", url, sizeof(url)), 0);
	CHECK_STR(url, "https://api.phishstats.info/api/phishing?_where=(host,eq,example.com)&_size=3");

	holt_filter_result r;

	const char *empty = "[]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response(empty, strlen(empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *empty_ws = "  \n [  ] ";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response(empty_ws, strlen(empty_ws), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *hit = "[{\"id\":123,\"url\":\"http://evil.example/login\",\"host\":\"evil.example\"}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response(hit, strlen(hit), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *bad_obj = "{\"error\":\"rate limit\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response(bad_obj, strlen(bad_obj), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	const char *bad_arr = "[123]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response(bad_arr, strlen(bad_arr), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishstats_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_phishstats_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_phishstats_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_phishstats_url_and_parse);
	RUN_CASE(test_phishstats_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
