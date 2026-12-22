/*
 * tests/c/test_filter_gaggle_easylist.c - Unit tests for Gaggle EasyList probe.
 */
#include "filter_probe_gaggle_easylist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	const char *rules = "! comment\n||doubleclick.net^\n||adservice.google.com^\n";
	holt_filter_result r;

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_gaggle_easylist_match_buf(rules, strlen(rules), "stats.doubleclick.net", &r) == 0, "hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Ads / Trackers (EasyList)") == 0, "category EasyList");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_gaggle_easylist_match_buf(rules, strlen(rules), "wikipedia.org", &r) == 0, "miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	/* Verify real engine.bin header from extracted archive when present. */
	const char *bin_path = getenv("HOLT_TEST_GAGGLE_EASYLIST_BIN");
	if (!bin_path || !bin_path[0]) {
		bin_path = "/home/dev/src/holt/tooling/scratch/filters/gaggle/unpacked/vendor/easylist/engine.bin";
	}
	if (access(bin_path, R_OK) == 0) {
		FILE *fp = fopen(bin_path, "rb");
		CHECK(fp != NULL, "open engine.bin");
		if (fp) {
			uint8_t hdr[16];
			size_t n = fread(hdr, 1, sizeof(hdr), fp);
			fclose(fp);
			CHECK(n >= 8u && holt_fp_gaggle_easylist_valid_engine_header(hdr, n) == 1, "valid engine.bin magic");
		}
	}

	printf("test_filter_gaggle_easylist: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
