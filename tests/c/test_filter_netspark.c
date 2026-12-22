/*
 * tests/c/test_filter_netspark.c - Unit tests for NetSpark dynamic content filtering probe.
 */
#include "filter_probe_netspark.h"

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
	unsetenv("HOLT_NETSPARK_API_KEY");
	unsetenv("HOLT_NETSPARK_TOKEN");
	CHECK(holt_fp_netspark_is_configured() == 0, "dark without credentials");

	CHECK(strcmp(holt_fp_netspark_cat_name(2), "Pornography") == 0, "cat 2");
	CHECK(strcmp(holt_fp_netspark_cat_name(12), "Proxy & VPN Bypass") == 0, "cat 12");
	CHECK(strcmp(holt_fp_netspark_cat_name(20), "Education") == 0, "cat 20");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *j_block = "{\"category_id\":12}";
	CHECK(holt_fp_netspark_parse_response(j_block, strlen(j_block), &r) == 0, "parse block");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Proxy & VPN Bypass") == 0, "category Proxy & VPN Bypass");

	memset(&r, 0, sizeof(r));
	const char *j_allow = "{\"categoryId\":20}";
	CHECK(holt_fp_netspark_parse_response(j_allow, strlen(j_allow), &r) == 0, "parse allow");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");
	CHECK(strcmp(r.category, "Education") == 0, "category Education");

	printf("test_filter_netspark: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
