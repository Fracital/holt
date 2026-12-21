/*
 * tests/c/test_filter_phishdestroy.c - Unit tests for PhishDestroy probe.
 */
#include "test.h"
#include "filter_probe_phishdestroy.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_phishdestroy_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_phishdestroy_build_url("evil.example", url, sizeof(url)), 0);
	CHECK_STR(url, "https://api.destroy.tools/v1/check?domain=evil.example");
	CHECK_EQ(holt_fp_phishdestroy_build_url("bad host", url, sizeof(url)), -1);

	holt_filter_result r;

	const char *phish_sev = "{\"threat\":true,\"severity\":\"high\",\"whitelisted\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response(phish_sev, strlen(phish_sev), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing (high)");

	const char *phish_plain = "{\"threat\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response(phish_plain, strlen(phish_plain), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *wl = "{\"threat\":false,\"whitelisted\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response(wl, strlen(wl), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Allowlisted");

	const char *clean = "{\"threat\":false,\"whitelisted\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *bad = "{\"error\":\"rate limit\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_phishdestroy_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_phishdestroy_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_phishdestroy_register(eng);
#ifdef HOLT_HAVE_CURL
	CHECK_EQ(rc, 0);
#else
	CHECK_EQ(rc, 1);
#endif
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_phishdestroy_url_and_parse);
	RUN_CASE(test_phishdestroy_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
