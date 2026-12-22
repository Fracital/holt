/*
 * tests/c/test_filter_sophos_sxl4_t14.c - Unit tests for Sophos SXL4 T14 taxonomy probe.
 */
#include "filter_probe_sophos_sxl4_t14.h"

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
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_cat_name(3), "Anonymizers") == 0, "cat 3");
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_cat_name(21), "Gambling") == 0, "cat 21");
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_cat_name(43), "Adult") == 0, "cat 43");
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_cat_name(80), "Weapons") == 0, "cat 80");
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_universal_name(50), "Tasteless") == 0, "univ 50");
	CHECK(strcmp(holt_fp_sophos_sxl4_t14_universal_name(52), "Violence") == 0, "univ 52");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *j1 = "{\"productivity_category\":21}";
	CHECK(holt_fp_sophos_sxl4_t14_parse_response(j1, strlen(j1), &r) == 0, "parse prod 21");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Gambling") == 0, "category Gambling");

	memset(&r, 0, sizeof(r));
	const char *j2 = "{\"universal_category\":52}";
	CHECK(holt_fp_sophos_sxl4_t14_parse_response(j2, strlen(j2), &r) == 0, "parse univ 52");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Violence") == 0, "category Violence");

	printf("test_filter_sophos_sxl4_t14: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
