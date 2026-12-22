/*
 * tests/c/test_filter_avast.c - Unit tests for Avast URLite v3 probe.
 */
#include "test.h"
#include "filter_probe_avast.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_avast_parse(void) {
	holt_filter_result r;

	const char *mal = "{\"answers\":[{\"key\":\"https://malware.wicar.org/\",\"result\":{\"success\":{\"classification\":{\"detection-infos\":[{\"finding\":{\"severity-id\":1,\"severity-name\":\"malware\",\"type-id\":20,\"type-name\":\"phishing\"}}],\"result\":{\"malicious\":{\"findings\":[{\"severity-name\":\"malware\",\"type-name\":\"phishing\"}]}}}}}}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_avast_parse_response(mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *unk = "{\"answers\":[{\"key\":\"https://example.com/\",\"result\":{\"success\":{\"classification\":{\"result\":{\"unknown\":{}}}}}}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_avast_parse_response(unk, strlen(unk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "No Threat");

	const char *bad = "{}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_avast_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_avast_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_avast_register(eng), 0);
	CHECK(holt_filter_find_vendor("avast") != NULL, "avast in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_avast_parse);
	RUN_CASE(test_avast_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
