/*
 * tests/c/test_filter_gaggle_rules.c - Unit tests for Gaggle DNR offline category rulesets.
 */
#include "filter_probe_gaggle_rules.h"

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
	const char *sample = "[{\"id\":70000001,\"condition\":{\"urlFilter\":\"||coolmathgames.com^\"}}]";
	CHECK(holt_fp_gaggle_rules_match_json(sample, strlen(sample), "coolmathgames.com") == 1, "exact host match");
	CHECK(holt_fp_gaggle_rules_match_json(sample, strlen(sample), "play.coolmathgames.com") == 1, "subdomain match");
	CHECK(holt_fp_gaggle_rules_match_json(sample, strlen(sample), "notcoolmathgames.com") == 0, "no suffix collision");

	/* Exercise real archive ruleset directory when staged (or env override). */
	const char *rules_dir = getenv("HOLT_TEST_GAGGLE_RULES_DIR");
	if (!rules_dir || !rules_dir[0]) {
		rules_dir = "/home/dev/src/holt/tooling/scratch/filters/gaggle/unpacked/rules";
	}
	if (access(rules_dir, R_OK) == 0) {
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		CHECK(holt_fp_gaggle_rules_check_dir(rules_dir, "google.com", &r) == 0, "google allow check");
		CHECK(r.verdict == HOLT_VERDICT_ALLOW, "google.com allowed by domain-groups");
	}

	printf("test_filter_gaggle_rules: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
