/*
 * tests/c/test_filter_surbl.c - Unit tests for SURBL Multi DoH probe.
 */
#include "test.h"
#include "filter_probe_surbl.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_surbl_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_surbl_build_url("example.com", url, sizeof(url)), 0);
	CHECK_STR(url, "https://dns.google/resolve?name=example.com.multi.surbl.org&type=A");

	holt_filter_result r;

	const char *nx = "{\"Status\":3,\"TC\":false,\"RD\":true,\"RA\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(nx, strlen(nx), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *phish = "{\"Status\":0,\"Answer\":[{\"name\":\"bad.example.multi.surbl.org.\",\"type\":1,\"data\":\"127.0.0.8\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(phish, strlen(phish), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing");

	const char *phish_abuse = "{\"Status\":0,\"Answer\":[{\"name\":\"bad.example.multi.surbl.org.\",\"type\":1,\"data\":\"127.0.0.72\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(phish_abuse, strlen(phish_abuse), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing, Abuse");

	const char *all = "{\"Status\":0,\"Answer\":[{\"name\":\"bad.example.multi.surbl.org.\",\"type\":1,\"data\":\"127.0.0.254\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(all, strlen(all), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Phishing, Malware, Abuse, Cracked, Spam");

	const char *refused = "{\"Status\":0,\"Answer\":[{\"name\":\"x.multi.surbl.org.\",\"type\":1,\"data\":\"127.0.0.1\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(refused, strlen(refused), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	const char *no_a = "{\"Status\":0,\"Answer\":[{\"name\":\"x.multi.surbl.org.\",\"type\":5,\"data\":\"other.example.\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(no_a, strlen(no_a), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Clean");

	const char *servfail = "{\"Status\":2}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_surbl_parse_response(servfail, strlen(servfail), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_surbl_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_surbl_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_surbl_url_and_parse);
	RUN_CASE(test_surbl_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
