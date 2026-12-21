/*
 * tests/c/test_filter_walshy.c - Unit tests for the Walshy bad domain probe.
 */
#include "test.h"
#include "filter_probe_walshy.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_walshy_body(void) {
	char body[256];
	CHECK_EQ(holt_fp_walshy_build_body("example.com", body, sizeof(body)), 0);
	CHECK_STR(body, "{\"domain\":\"example.com\"}");

	CHECK_EQ(holt_fp_walshy_build_body("", body, sizeof(body)), -1);
	CHECK_EQ(holt_fp_walshy_build_body("exa\"mple.com", body, sizeof(body)), -1);
	CHECK_EQ(holt_fp_walshy_build_body("example.com", body, 4), -1);
}

static void test_walshy_parse(void) {
	holt_filter_result r;

	const char *clean = "{\"badDomain\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_walshy_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Not Listed");

	const char *bad = "{\"badDomain\":true,\"detection\":\"discord\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_walshy_parse_response(bad, strlen(bad), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Bad Domain (discord)");

	/* True without a detection field still blocks. */
	const char *bad_plain = "{\"badDomain\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_walshy_parse_response(bad_plain, strlen(bad_plain), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Bad Domain");

	const char *malformed = "{\"nope\":1}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_walshy_parse_response(malformed, strlen(malformed), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_walshy_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_walshy_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_walshy_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_walshy_body);
	RUN_CASE(test_walshy_parse);
	RUN_CASE(test_walshy_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
