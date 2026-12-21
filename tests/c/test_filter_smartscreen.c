/*
 * tests/c/test_filter_smartscreen.c - Unit tests for Microsoft SmartScreen probe.
 */
#include "test.h"
#include "filter_probe_smartscreen.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_smartscreen_sign_and_parse(void) {
	const char *payload = "{\"destination\":{\"uri\":\"example.com\"}}";
	char hdr[512];
	CHECK_EQ(holt_fp_smartscreen_sign(payload, strlen(payload), hdr, sizeof(hdr)), 0);
	CHECK(strncmp(hdr, "SmartScreenHash ", 16) == 0, "SmartScreenHash prefix");

	holt_filter_result r;

	const char *ok = "{\"allow\":true,\"responseCategory\":\"Allowed\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_smartscreen_parse_response(ok, strlen(ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Allowed");

	const char *phish = "{\"allow\":false,\"responseCategory\":\"Phishing\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_smartscreen_parse_response(phish, strlen(phish), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *bad = "{}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_smartscreen_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_smartscreen_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_smartscreen_register(eng), 0);
	CHECK(holt_filter_find_vendor("smartscreen") != NULL, "smartscreen in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_smartscreen_sign_and_parse);
	RUN_CASE(test_smartscreen_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
