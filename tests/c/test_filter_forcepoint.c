/*
 * tests/c/test_filter_forcepoint.c - Unit tests for Forcepoint URL Database probe.
 */
#include "filter_probe_forcepoint.h"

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
	unsetenv("HOLT_FORCEPOINT_API_KEY");
	unsetenv("HOLT_FORCEPOINT_ENDPOINT");
	unsetenv("HOLT_FORCEPOINT_FEED_URL");
	CHECK(holt_fp_forcepoint_is_configured() == 0, "dark without credentials");

	CHECK(strcmp(holt_fp_forcepoint_cat_name(1), "Adult Material") == 0, "cat 1");
	CHECK(strcmp(holt_fp_forcepoint_cat_name(3), "Education") == 0, "cat 3");
	CHECK(strcmp(holt_fp_forcepoint_cat_name(13), "Gambling") == 0, "cat 13");
	CHECK(strcmp(holt_fp_forcepoint_cat_name(14), "Games") == 0, "cat 14");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *j_block = "{\"category_id\":13}";
	CHECK(holt_fp_forcepoint_parse_response(j_block, strlen(j_block), &r) == 0, "parse block");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Gambling") == 0, "category Gambling");

	memset(&r, 0, sizeof(r));
	const char *j_allow = "{\"categoryId\":3}";
	CHECK(holt_fp_forcepoint_parse_response(j_allow, strlen(j_allow), &r) == 0, "parse allow");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");
	CHECK(strcmp(r.category, "Education") == 0, "category Education");

	printf("test_filter_forcepoint: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
