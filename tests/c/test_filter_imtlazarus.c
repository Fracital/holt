/*
 * tests/c/test_filter_imtlazarus.c - Unit tests for the IMTLazarus offline
 * category list probe: block hits, allow misses, and missing-list diagnostics.
 */
#define _POSIX_C_SOURCE 200809L

#include "filter_probe_imtlazarus.h"
#include "holt/filter_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(cond)) {                                                                             \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_EQ(a, b, msg)                                                                        \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((a) != (b)) {                                                                          \
			fprintf(stderr, "FAIL %s:%d: %s (got %ld, want %ld)\n", __FILE__, __LINE__, (msg),     \
			        (long)(a), (long)(b));                                                         \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void test_missing_list_reports_real_path(void) {
	const char *bad_path = "/tmp/holt-nonexistent-imtlazarus/categories.js";
	CHECK_EQ(setenv(HOLT_IMTLAZARUS_ENV_PATH, bad_path, 1), 0, "setenv missing path");
	holt_fp_imtlazarus_reset();

	/* Direct probe check */
	holt_filter_result res;
	memset(&res, 0, sizeof(res));
	const holt_filter_vendor_info *info = holt_filter_find_vendor(HOLT_IMTLAZARUS_SLUG);
	CHECK(info != NULL, "imtlazarus vendor info exists");
	CHECK_EQ(holt_fp_imtlazarus_probe_check(NULL, info, "https://porn.com/", "porn.com", &res), 0,
	         "missing list probe_check returns 0 with explicit error verdict");
	CHECK_EQ(res.verdict, HOLT_VERDICT_ERROR, "missing list verdict is error, not allow");
	CHECK(strstr(res.category, "upstream failure") == NULL,
	      "missing list category must not say upstream failure");
	CHECK(strstr(res.category, "not found") != NULL,
	      "missing list category reports list not found");
	CHECK(strstr(res.category, bad_path) != NULL,
	      "missing list category names the missing path");
	CHECK_STR(res.source, HOLT_IMTLAZARUS_SOURCE, "missing list source");

	/* End-to-end through holt_filter_engine */
	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *ctx = holt_new(&cfg, &app);
	CHECK(ctx != NULL, "holt_new");
	holt_filter_engine *eng = holt_get_filter_engine(ctx);
	CHECK(eng != NULL, "holt_get_filter_engine");
	CHECK_EQ(holt_fp_imtlazarus_register(eng), 0, "register imtlazarus probe");

	holt_filter_req req = {
		.url = "https://porn.com",
		.vendor_slug = HOLT_IMTLAZARUS_SLUG,
		.nocache = 1,
	};
	holt_filter_report report;
	memset(&report, 0, sizeof(report));
	CHECK_EQ(holt_filter_check(eng, &req, &report), 0, "engine check with missing list");
	CHECK_EQ(report.result_count, 1u, "single vendor result");
	CHECK_EQ(report.results[0].verdict, HOLT_VERDICT_ERROR,
	         "engine verdict is error for missing list");
	CHECK(strstr(report.results[0].category, "upstream failure") == NULL,
	      "engine category must not say upstream failure");
	CHECK(strstr(report.results[0].category, bad_path) != NULL,
	      "engine category names the missing path");

	holt_free(ctx);
	unsetenv(HOLT_IMTLAZARUS_ENV_PATH);
	holt_fp_imtlazarus_reset();
}

static void test_loaded_list_block_and_allow(void) {
	const char *list_path = HOLT_IMTLAZARUS_STAGING_PATH;
	if (access(list_path, R_OK) != 0) {
		list_path = HOLT_IMTLAZARUS_DEFAULT_PATH;
	}
	if (access(list_path, R_OK) != 0) {
		printf("  (skipping test_loaded_list_block_and_allow: categories.js not on disk)\n");
		return;
	}

	CHECK_EQ(setenv(HOLT_IMTLAZARUS_ENV_PATH, list_path, 1), 0, "setenv real list path");
	holt_fp_imtlazarus_reset();

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *ctx = holt_new(&cfg, &app);
	CHECK(ctx != NULL, "holt_new");
	holt_filter_engine *eng = holt_get_filter_engine(ctx);
	CHECK(eng != NULL, "holt_get_filter_engine");
	CHECK_EQ(holt_fp_imtlazarus_register(eng), 0, "register imtlazarus probe");

	/* (a) Real domains from categories.js: badoo.com (dating) and casino.com (gambling). */
	holt_filter_req req_dating = {
		.url = "https://badoo.com/",
		.vendor_slug = HOLT_IMTLAZARUS_SLUG,
		.nocache = 1,
	};
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	CHECK_EQ(holt_filter_check(eng, &req_dating, &rep), 0, "check badoo.com");
	CHECK_EQ(rep.result_count, 1u, "badoo.com result count");
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK, "badoo.com blocked");
	CHECK_STR(rep.results[0].category, "Dating", "badoo.com category is Dating");
	CHECK_STR(rep.results[0].source, HOLT_IMTLAZARUS_SOURCE, "badoo.com source");

	holt_filter_req req_sub = {
		.url = "https://www.casino.com/play",
		.vendor_slug = HOLT_IMTLAZARUS_SLUG,
		.nocache = 1,
	};
	memset(&rep, 0, sizeof(rep));
	CHECK_EQ(holt_filter_check(eng, &req_sub, &rep), 0, "check www.casino.com");
	CHECK_EQ(rep.result_count, 1u, "www.casino.com result count");
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK, "www.casino.com blocked");
	CHECK_STR(rep.results[0].category, "Gambling", "www.casino.com category is Gambling");

	/* (b) Hosts not in the blocklist give ALLOW with "Not in IMTLazarus blocklist". */
	holt_filter_req req_allow = {
		.url = "https://example.com/",
		.vendor_slug = HOLT_IMTLAZARUS_SLUG,
		.nocache = 1,
	};
	memset(&rep, 0, sizeof(rep));
	CHECK_EQ(holt_filter_check(eng, &req_allow, &rep), 0, "check example.com");
	CHECK_EQ(rep.result_count, 1u, "example.com result count");
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW, "example.com allowed");
	/* "Not in the blocklist" is a host report, not a category, so the
	 * category carries no text. */
	CHECK_STR(rep.results[0].category, "",
	          "example.com allow category");

	holt_filter_req req_porn = {
		.url = "https://porn.com/",
		.vendor_slug = HOLT_IMTLAZARUS_SLUG,
		.nocache = 1,
	};
	memset(&rep, 0, sizeof(rep));
	CHECK_EQ(holt_filter_check(eng, &req_porn, &rep), 0, "check porn.com");
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW, "porn.com allowed (no adult list)");
	CHECK_STR(rep.results[0].category, "", "porn.com allow category");

	holt_free(ctx);
	unsetenv(HOLT_IMTLAZARUS_ENV_PATH);
	holt_fp_imtlazarus_reset();
}

static void test_empty_array_does_not_bleed(void) {
	char tmpl[] = "/tmp/holt-imt-boundary-XXXXXX";
	int fd = mkstemp(tmpl);
	CHECK(fd >= 0, "mkstemp boundary categories.js");
	if (fd < 0) return;

	const char *fixture =
	    "local_forced_caches_block_gambling_list=[];"
	    "local_forced_caches_block_dating_list=[\"next-only.example\"];"
	    "local_forced_caches_block_drugs_list=[];"
	    "local_forced_caches_block_violence_list=[];"
	    "local_forced_caches_block_weapon_list=[];"
	    "local_forced_caches_block_socialnet_list=[];"
	    "local_forced_caches_block_games_list=[];"
	    "local_forced_caches_block_shopping_list=[];"
	    "local_forced_caches_block_entertainment_list=[];"
	    "local_forced_caches_block_fashionbeauty_list=[];"
	    "local_forced_caches_education_list=[];";
	size_t flen = strlen(fixture);
	ssize_t wrote = write(fd, fixture, flen);
	close(fd);
	CHECK_EQ((size_t)wrote, flen, "write boundary fixture");

	CHECK_EQ(setenv(HOLT_IMTLAZARUS_ENV_PATH, tmpl, 1), 0, "setenv boundary fixture");
	holt_fp_imtlazarus_reset();

	char cat[128] = { 0 };
	CHECK_EQ(holt_fp_imtlazarus_lookup("next-only.example", cat, sizeof(cat)), 1,
	         "domain in second array is found");
	CHECK_STR(cat, "Dating", "empty gambling array must not claim dating domain");

	unlink(tmpl);
	unsetenv(HOLT_IMTLAZARUS_ENV_PATH);
	holt_fp_imtlazarus_reset();
}

int main(void) {
	test_missing_list_reports_real_path();
	test_empty_array_does_not_bleed();
	test_loaded_list_block_and_allow();
	printf("test_filter_imtlazarus: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures ? 1 : 0;
}
