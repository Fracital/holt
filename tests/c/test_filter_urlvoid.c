/*
 * tests/c/test_filter_urlvoid.c - Unit tests for URLVoid scan probe.
 */
#include "test.h"
#include "filter_probe_urlvoid.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_urlvoid_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_urlvoid_build_url("example.com", url, sizeof(url)), 0);
	CHECK_STR(url, "https://www.urlvoid.com/scan/example.com/");

	holt_filter_result r;

	const char *clean = "<html><body><td><span class=\"label label-success\">0/36</span></td></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean (0/36)");

	const char *warn = "<html><body><td><span class=\"label label-warning\">1/36</span></td></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response(warn, strlen(warn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Suspicious (1/36 engines)");

	const char *block = "<html><body><td><span class=\"label label-danger\">4/36</span></td></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response(block, strlen(block), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malicious (4/36 engines)");

	const char *not_found = "<html><body><h1>Report Not Found</h1></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response(not_found, strlen(not_found), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Not scanned");

	const char *bad = "<html><body><div>Unexpected page</div></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_urlvoid_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_urlvoid_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_urlvoid_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_urlvoid_url_and_parse);
	RUN_CASE(test_urlvoid_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
