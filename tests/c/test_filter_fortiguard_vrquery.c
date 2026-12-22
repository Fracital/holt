/*
 * tests/c/test_filter_fortiguard_vrquery.c - Unit tests for FortiGuard vrquery probe.
 */
#include "filter_probe_fortiguard_vrquery.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	char url[512];
	CHECK(holt_fp_fortiguard_vrquery_build_url("dQw4w9WgXcQ", "", url, sizeof(url)) == 0, "build url");
	CHECK(strstr(url, "catver=10&vid=youtube:dQw4w9WgXcQ") != NULL, "query params present");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *j1 = "{\"status\":0,\"data\":{\"category\":[11]}}";
	CHECK(holt_fp_fortiguard_vrquery_parse_response(j1, strlen(j1), &r) == 0, "parse gambling");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Gambling") == 0, "category Gambling");

	memset(&r, 0, sizeof(r));
	const char *j2 = "{\"status\":0,\"data\":{\"category\":[23]}}";
	CHECK(holt_fp_fortiguard_vrquery_parse_response(j2, strlen(j2), &r) == 0, "parse education");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");
	CHECK(strcmp(r.category, "Education") == 0, "category Education");

	printf("test_filter_fortiguard_vrquery: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
