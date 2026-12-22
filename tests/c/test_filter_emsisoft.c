/*
 * tests/c/test_filter_emsisoft.c - Unit tests for Emsisoft Alomar probe.
 */
#include "test.h"
#include "filter_probe_emsisoft.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_emsisoft_hash_and_parse(void) {
	char hex[33];
	CHECK_EQ(holt_fp_emsisoft_hash_host("malware.wicar.org", hex), 0);
	CHECK_STR(hex, "3EF1073BF40D236F5DADE0AB34273B53");

	holt_filter_result r;

	const char *mal = "{\"matches\":[{\"hash\":\"3EF1073BF40D236F5DADE0AB34273B53\",\"regex\":\"RU1TSVNPRlR9\",\"type\":\"malicious\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_emsisoft_parse_response("malware.wicar.org", mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malicious");

	/* Shared host guard: github.com with path-level match must NOT block bare host. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_emsisoft_parse_response("github.com", mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Shared Host");

	const char *clean = "{\"matches\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_emsisoft_parse_response("example.com", clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");
}

static void test_emsisoft_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_emsisoft_register(eng), 0);
	CHECK(holt_filter_find_vendor("emsisoft") != NULL, "emsisoft in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_emsisoft_hash_and_parse);
	RUN_CASE(test_emsisoft_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
