/*
 * tests/c/test_filter_sinkingyachts.c - Unit tests for the Sinking Yachts probe.
 */
#include "test.h"
#include "filter_probe_sinkingyachts.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_sinkingyachts_url(void) {
	char url[512];
	CHECK_EQ(holt_fp_sinkingyachts_build_url("example.com", url, sizeof(url)), 0);
	CHECK_STR(url, "https://phish.sinking.yachts/v2/check/example.com");

	CHECK_EQ(holt_fp_sinkingyachts_build_url("", url, sizeof(url)), -1);
	CHECK_EQ(holt_fp_sinkingyachts_build_url("example.com/../x", url, sizeof(url)), -1);
	CHECK_EQ(holt_fp_sinkingyachts_build_url("example.com", url, 8), -1);
}

static void test_sinkingyachts_parse(void) {
	holt_filter_result r;

	const char *listed = "true";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response(listed, strlen(listed), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *not_listed = "false";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response(not_listed, strlen(not_listed), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Not Listed");

	/* Leading whitespace is allowed, the body is a bare JSON literal. */
	const char *padded = "  \ntrue\n";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response(padded, strlen(padded), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	const char *html = "<html>error</html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response(html, strlen(html), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sinkingyachts_parse_response(NULL, 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_sinkingyachts_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_sinkingyachts_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_sinkingyachts_url);
	RUN_CASE(test_sinkingyachts_parse);
	RUN_CASE(test_sinkingyachts_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
