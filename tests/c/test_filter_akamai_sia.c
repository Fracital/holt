/*
 * tests/c/test_filter_akamai_sia.c - Unit tests for Akamai SIA / ETP probe.
 */
#include "filter_probe_akamai_sia.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	unsetenv("HOLT_AKAMAI_SIA_HOST");
	unsetenv("HOLT_AKAMAI_SIA_TOKEN");
	unsetenv("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	CHECK(holt_fp_akamai_sia_is_configured() == 0, "dark without credentials");

	CHECK(strcmp(holt_fp_akamai_sia_cat_name(1), "Malware") == 0, "cat 1");
	CHECK(strcmp(holt_fp_akamai_sia_cat_name(13), "Anonymizers & Proxies") == 0, "cat 13");
	CHECK(strcmp(holt_fp_akamai_sia_cat_name(25), "Education") == 0, "cat 25");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *j_block = "{\"category_id\":2}";
	CHECK(holt_fp_akamai_sia_parse_response(j_block, strlen(j_block), &r) == 0, "parse phishing");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Phishing") == 0, "category Phishing");

	memset(&r, 0, sizeof(r));
	const char *j_allow = "{\"categoryId\":25}";
	CHECK(holt_fp_akamai_sia_parse_response(j_allow, strlen(j_allow), &r) == 0, "parse edu");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");
	CHECK(strcmp(r.category, "Education") == 0, "category Education");

	printf("test_filter_akamai_sia: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
