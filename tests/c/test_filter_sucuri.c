/*
 * tests/c/test_filter_sucuri.c - Unit tests for Sucuri SiteCheck v3 probe.
 */
#include "test.h"
#include "filter_probe_sucuri.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_sucuri_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_sucuri_build_url("malware.wicar.org", url, sizeof(url)), 0);
	CHECK_STR(url, "https://sitecheck.sucuri.net/api/v3/?scan=malware.wicar.org");
	CHECK_EQ(holt_fp_sucuri_build_url("bad/host", url, sizeof(url)), -1);

	holt_filter_result r;

	const char *blacklisted =
		"{\"site\":{\"input\":\"malware.wicar.org\"},"
		"\"blacklists\":[{\"vendor\":\"Google Safe Browsing\",\"info_url\":\"https://example.com\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(blacklisted, strlen(blacklisted), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Blacklisted (Google Safe Browsing)");

	const char *malware_warn =
		"{\"site\":{\"input\":\"bad.example\"},\"blacklists\":[],"
		"\"warnings\":{\"security\":{\"malware\":[{\"msg\":\"JS malware\"}]}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(malware_warn, strlen(malware_warn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malware Detected");

	const char *rating_d =
		"{\"site\":{\"input\":\"weak.example\"},\"blacklists\":[],"
		"\"ratings\":{\"security\":{\"rating\":\"D\"}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(rating_d, strlen(rating_d), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Security Rating D");

	const char *rating_e =
		"{\"site\":{\"input\":\"veryweak.example\"},"
		"\"ratings\":{\"security\":{\"rating\":\"E\"}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(rating_e, strlen(rating_e), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Security Rating E");

	const char *rating_b =
		"{\"site\":{\"input\":\"example.com\"},\"blacklists\":[],"
		"\"ratings\":{\"security\":{\"rating\":\"B\"}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(rating_b, strlen(rating_b), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean (Rating B)");

	const char *site_only = "{\"site\":{\"input\":\"example.com\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(site_only, strlen(site_only), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *bad = "{\"error\":\"scan failed\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_sucuri_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_sucuri_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_sucuri_register(eng);
#ifdef HOLT_HAVE_CURL
	CHECK_EQ(rc, 0);
#else
	CHECK_EQ(rc, 1);
#endif
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_sucuri_url_and_parse);
	RUN_CASE(test_sucuri_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
