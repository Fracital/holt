/*
 * tests/c/test_filter_googlesb.c - Unit tests for the Google Safe Browsing probe.
 *
 * The transparency report body is XSSI prefixed and the payload is a flat array
 * of strings, booleans and one integer, so the parser reads it positionally.
 */
#include "test.h"
#include "holt/filter_check.h"
#include "filter_probe_googlesb.h"

#include <string.h>

static void test_gsb_build_url(void) {
	char url[512];

	CHECK_EQ(holt_fp_googlesb_build_url("example.com", url, sizeof(url)), 0);
	CHECK(strstr(url, "site=example.com") != NULL, "example.com missing");

	/* A path with a space has to be percent encoded. */
	CHECK_EQ(holt_fp_googlesb_build_url("testsafebrowsing.appspot.com/s/malware.html",
	                                   url, sizeof(url)), 0);
	CHECK(strstr(url, "site=testsafebrowsing.appspot.com%2Fs%2Fmalware.html") != NULL,
	      "path not encoded");

	/* A host with a control character is refused. */
	CHECK_EQ(holt_fp_googlesb_build_url("bad host", url, sizeof(url)), -1);
	CHECK_EQ(holt_fp_googlesb_build_url("", url, sizeof(url)), -1);
	CHECK_EQ(holt_fp_googlesb_build_url(NULL, url, sizeof(url)), -1);
}

static void test_gsb_safe_host(void) {
	holt_filter_result r;

	/* Status 1 with no flags is safe. */
	const char *safe = ")]}'\n\n[[\"sb.ssr\",1,false,false,false,false,false,1797851915270,\"example.com\",false]]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(safe, strlen(safe), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "No Unsafe Content Found");
}

static void test_gsb_malware_and_phishing(void) {
	holt_filter_result r;

	/* Google's own malware test page: status 2, malware and phishing flags. */
	const char *malware = ")]}'\n\n[[\"sb.ssr\",2,true,false,true,false,false,1797837879210,\"testsafebrowsing.appspot.com/s/malware.html\",false]]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(malware, strlen(malware), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malware");

	/* Phishing only. */
	const char *phish = ")]}'\n\n[[\"sb.ssr\",2,false,false,true,false,false,1797837879210,\"testsafebrowsing.appspot.com/s/phishing.html\",false]]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(phish, strlen(phish), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");
}

static void test_gsb_unwanted_is_a_warning(void) {
	holt_filter_result r;

	/* Unwanted software is a warning, not a block. */
	const char *unwanted = ")]}'\n\n[[\"sb.ssr\",2,false,false,false,true,false,1797837879210,\"x\",false]]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(unwanted, strlen(unwanted), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Unwanted Software");
}

static void test_gsb_social_engineering(void) {
	holt_filter_result r;

	const char *social = ")]}'\n\n[[\"sb.ssr\",2,false,true,false,false,false,1797837879210,\"x\",false]]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(social, strlen(social), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Social Engineering");
}

static void test_gsb_rate_limit_is_an_error(void) {
	holt_filter_result r;

	/* A /sorry/ redirect lands on HTML, which is Google's rate limiter. That
	 * is not a verdict about the host, so it must not read as an allow. */
	const char *sorry = "<HTML><HEAD><title>302 Moved</title></HEAD></HTML>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response(sorry, strlen(sorry), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_googlesb_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

int main(void) {
	RUN_CASE(test_gsb_build_url);
	RUN_CASE(test_gsb_safe_host);
	RUN_CASE(test_gsb_malware_and_phishing);
	RUN_CASE(test_gsb_unwanted_is_a_warning);
	RUN_CASE(test_gsb_social_engineering);
	RUN_CASE(test_gsb_rate_limit_is_an_error);
	printf("PASS test_filter_googlesb (%d checks)\n", g_checks);
	return 0;
}
