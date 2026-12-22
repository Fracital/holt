/*
 * tests/c/test_filter_dyknow_local_lane.c - Local-lane ctest for Dyknow QSR
 * tracker state loaded via HOLT_DYKNOW_PLAN_JSON=@/path/to/plan.json.
 */
#include "filter_probe_dyknow.h"
#include "holt/filter_check.h"
#include "holt/filter_creds.h"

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
	char plan_path[128];
	char at_path[140];
	snprintf(plan_path, sizeof(plan_path), "/tmp/holt_dyknow_lane_%d.json", (int)getpid());
	snprintf(at_path, sizeof(at_path), "@%s", plan_path);
	unlink(plan_path);

	const holt_filter_vendor_info *vinfo = holt_filter_find_vendor("dyknow");
	CHECK(vinfo != NULL, "dyknow vendor exists in catalog");

	/* 1. Whitelist QSR tracker state with web + chrome + web-fragment rules loaded via @path. */
	const char *wl_json =
		"{\"payload\":{\"type\":\"whitelist\",\"bundles\":[{\"applications\":["
		"{\"name\":\"khanacademy\",\"identifier\":\"khanacademy.org\",\"os\":{\"type\":\"web\"}},"
		"{\"name\":\"testnav\",\"identifier\":\"mdmkkicfmmkgmpkmkdikhlbggogpicma\",\"os\":{\"type\":\"chrome\"}},"
		"{\"name\":\"gforms\",\"identifier\":\"docs.google.com/forms\",\"os\":{\"type\":\"web-fragment\"}}"
		"]}]}}";
	FILE *fp = fopen(plan_path, "wb");
	CHECK(fp != NULL, "write dyknow whitelist plan file");
	if (fp) {
		fwrite(wl_json, 1u, strlen(wl_json), fp);
		fclose(fp);
	}
	setenv("HOLT_DYKNOW_PLAN_JSON", at_path, 1);
	holt_cred_clear();

	CHECK(holt_fp_dyknow_is_configured() == 1, "dyknow configured with @path plan");

	holt_filter_result res;
	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://www.khanacademy.org/math",
	                                 "www.khanacademy.org", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW &&
	      strcmp(res.category, "Dyknow Allow-Only Plan") == 0,
	      "whitelist allows khanacademy.org with Allow-Only Plan label");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://docs.google.com/forms/d/123",
	                                 "docs.google.com", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW &&
	      strcmp(res.category, "Dyknow Allow-Only Plan") == 0,
	      "whitelist allows web-fragment substring docs.google.com/forms");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://securly.com/blocked?r=1",
	                                 "securly.com", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW,
	      "core web-fragment allowlist always allows securly.com/blocked");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://unlisted.example/play",
	                                 "unlisted.example", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_BLOCK &&
	      strcmp(res.category, "Dyknow Allow-Only Plan") == 0,
	      "whitelist blocks unlisted URL with Allow-Only Plan label");

	/* 2. Blacklist QSR tracker state loaded via @path. */
	const char *bl_json =
		"{\"payload\":{\"type\":\"blacklist\",\"bundles\":[{\"applications\":["
		"{\"name\":\"games\",\"identifier\":\"coolmathgames.com\",\"os\":{\"type\":\"web\"}},"
		"{\"name\":\"frag\",\"identifier\":\"docs.google.com/forms\",\"os\":{\"type\":\"web-fragment\"}}"
		"]}]}}";
	fp = fopen(plan_path, "wb");
	CHECK(fp != NULL, "write dyknow blacklist plan file");
	if (fp) {
		fwrite(bl_json, 1u, strlen(bl_json), fp);
		fclose(fp);
	}

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://coolmathgames.com/",
	                                 "coolmathgames.com", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_BLOCK &&
	      strcmp(res.category, "Dyknow Block-Only Plan") == 0,
	      "blacklist blocks listed web domain with Block-Only Plan label");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://docs.google.com/forms/d/123",
	                                 "docs.google.com", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_BLOCK &&
	      strcmp(res.category, "Dyknow Block-Only Plan") == 0,
	      "blacklist blocks web-fragment match with Block-Only Plan label");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_dyknow_probe_check(NULL, vinfo, "https://khanacademy.org/",
	                                 "khanacademy.org", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW &&
	      strcmp(res.category, "Dyknow Block-Only Plan") == 0,
	      "blacklist allows unlisted URL with Block-Only Plan label");

	unsetenv("HOLT_DYKNOW_PLAN_JSON");
	unlink(plan_path);

	printf("test_filter_dyknow_local_lane: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
