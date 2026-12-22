/*
 * tests/c/test_filter_impero_local_lane.c - Local-lane ctest for Impero Backdrop
 * twin JSON loaded via HOLT_IMPERO_TWIN_JSON=@/path/to/twin.json (envelope + bare
 * payload, wildcard '*' stripping, disableWeb, and list/entry caps).
 */
#include "filter_probe_impero.h"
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
	char twin_path[128];
	char at_path[140];
	snprintf(twin_path, sizeof(twin_path), "/tmp/holt_impero_lane_%d.json", (int)getpid());
	snprintf(at_path, sizeof(at_path), "@%s", twin_path);
	unlink(twin_path);

	const holt_filter_vendor_info *vinfo = holt_filter_find_vendor("impero");
	CHECK(vinfo != NULL, "impero vendor exists in catalog");

	/* 1. Envelope form via @path: wildcard '*' stripped, case-insensitive substring match. */
	const char *env_json =
		"{\"method\":\"twin_desired\",\"payload\":{"
		"\"blockList\":[\"*example.com*\"],"
		"\"allowList\":[\"*school.edu*\"],"
		"\"disableWeb\":false,\"lockScreen\":false}}";
	FILE *fp = fopen(twin_path, "wb");
	CHECK(fp != NULL, "write impero envelope twin file");
	if (fp) {
		fwrite(env_json, 1u, strlen(env_json), fp);
		fclose(fp);
	}
	setenv("HOLT_IMPERO_TWIN_JSON", at_path, 1);
	holt_cred_clear();

	CHECK(holt_fp_impero_is_configured() == 1, "impero configured with @path twin");

	holt_filter_result res;
	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_impero_probe_check(NULL, vinfo, "https://SUB.EXAMPLE.COM/page",
	                                 "sub.example.com", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_BLOCK,
	      "envelope @path blocks *example.com* case-insensitively");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_impero_probe_check(NULL, vinfo, "https://portal.school.edu/home",
	                                 "portal.school.edu", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW,
	      "envelope @path allows *school.edu*");

	/* 2. Bare payload form without method envelope + disableWeb:true. */
	const char *bare_json =
		"{\"blockList\":[],\"allowList\":[\"*school.edu*\"],"
		"\"disableWeb\":true,\"lockScreen\":false}";
	fp = fopen(twin_path, "wb");
	CHECK(fp != NULL, "write impero bare payload twin file");
	if (fp) {
		fwrite(bare_json, 1u, strlen(bare_json), fp);
		fclose(fp);
	}

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_impero_probe_check(NULL, vinfo, "https://any-site.example/",
	                                 "any-site.example", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_BLOCK,
	      "bare payload disableWeb:true blocks non-chrome URL");

	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_impero_probe_check(NULL, vinfo, "chrome://settings",
	                                 "settings", &res) == 0 &&
	      res.verdict == HOLT_VERDICT_ALLOW,
	      "bare payload disableWeb:true still allows chrome:// URL");

	/* 3. Verify cap enforcement: >128 list items capped at HOLT_IMPERO_MAX_LIST_ITEMS. */
	char big_json[8192];
	size_t pos = (size_t)snprintf(big_json, sizeof(big_json), "{\"blockList\":[");
	for (int i = 0; i < 140; i++) {
		pos += (size_t)snprintf(big_json + pos, sizeof(big_json) - pos,
		                        "%s\"*item%d.example*\"", i ? "," : "", i);
	}
	snprintf(big_json + pos, sizeof(big_json) - pos, "],\"allowList\":[],\"disableWeb\":false}");
	holt_impero_twin big_twin;
	CHECK(holt_fp_impero_parse_twin(big_json, strlen(big_json), &big_twin) == 0 &&
	      big_twin.block_count == HOLT_IMPERO_MAX_LIST_ITEMS,
	      "blockList capped at HOLT_IMPERO_MAX_LIST_ITEMS (128)");

	/* 4. Unreadable @path returns error cleanly. */
	setenv("HOLT_IMPERO_TWIN_JSON", "@/tmp/holt_impero_missing_file_999999.json", 1);
	memset(&res, 0, sizeof(res));
	CHECK(holt_fp_impero_probe_check(NULL, vinfo, "https://example.com/",
	                                 "example.com", &res) != 0,
	      "missing @path file returns probe error");

	unsetenv("HOLT_IMPERO_TWIN_JSON");
	unlink(twin_path);

	printf("test_filter_impero_local_lane: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
