/*
 * tests/c/test_filter_smoothwall_iwf_ctiru.c - Unit tests for Smoothwall IWF/CTIRU
 * offline SHA-1 lists and 24-category taxonomy.
 */
#include "filter_probe_smoothwall_iwf_ctiru.h"
#include "filter_probe_securly_non_cipa.h"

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
	CHECK(strcmp(holt_fp_smoothwall_cat_name(171), "Child Abuse") == 0, "cat 171");
	CHECK(strcmp(holt_fp_smoothwall_cat_name(207), "Terrorism") == 0, "cat 207");
	CHECK(strcmp(holt_fp_smoothwall_cat_name(1536), "Unsafe AI Tools") == 0, "cat 1536");
	CHECK(strcmp(holt_fp_smoothwall_cat_name(6), "Violence") == 0, "cat 6");
	CHECK(holt_fp_smoothwall_cat_name(99999) == NULL, "unmapped cat returns NULL");

	char sha1[41];
	CHECK(holt_fp_securly_sha1_host("example.com", sha1) == 0, "sha1");
	char fake_json[128];
	snprintf(fake_json, sizeof(fake_json), "\"[\\\"%s\\\"]\"", sha1);
	CHECK(holt_fp_smoothwall_json_contains_sha1(fake_json, strlen(fake_json), sha1) == 1, "sha1 hit");

	const char *rtags = "\"[\\\"ac.adanac.|9,13\\\"]\"";
	CHECK(holt_fp_smoothwall_is_removetag(rtags, strlen(rtags), "canada.ca", 9) == 1, "removetag hit cat 9");
	CHECK(holt_fp_smoothwall_is_removetag(rtags, strlen(rtags), "canada.ca", 13) == 1, "removetag hit cat 13");
	CHECK(holt_fp_smoothwall_is_removetag(rtags, strlen(rtags), "canada.ca", 6) == 0, "removetag miss cat 6");

	const char *vids = "\"[\\\"_evF-8mWn1M|207\\\"]\"";
	CHECK(holt_fp_smoothwall_lookup_videoid(vids, strlen(vids), "_evF-8mWn1M") == 207, "videoid hit 207");
	CHECK(holt_fp_smoothwall_lookup_videoid(vids, strlen(vids), "unknown1234") == -1, "videoid miss");

	/* If the extracted archive fixture is present (or overridden via env), verify against real iwflist/ctirulist. */
	const char *fixture_dir = getenv("HOLT_TEST_SMOOTHWALL_ASSETS_DIR");
	if (!fixture_dir || !fixture_dir[0]) {
		fixture_dir = "/home/dev/src/holt/tooling/scratch/filters/smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets";
	}
	if (access(fixture_dir, R_OK) == 0) {
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		CHECK(holt_fp_smoothwall_iwf_ctiru_check_dir(fixture_dir, "example.com", &r) == 0, "fixture check");
		CHECK(r.verdict == HOLT_VERDICT_ALLOW, "example.com not on IWF/CTIRU");
	}

	printf("test_filter_smoothwall_iwf_ctiru: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
