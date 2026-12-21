/*
 * tests/c/test_filter_stealerlogs.c - Unit tests for Stealerlogs credential leak lookup probe.
 */
#include "test.h"
#include "filter_probe_stealerlogs.h"
#include "holt/filter_check.h"
#include <stdlib.h>
#include <string.h>

static void test_stealerlogs_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_stealerlogs_build_url("example.org", url, sizeof(url)), 0);
	CHECK(strstr(url, "?q=example.org&type=url&page=1&size=25") != NULL, "query params size=25");
	CHECK_EQ(holt_fp_stealerlogs_build_url("bad host/path", url, sizeof(url)), -1);

	holt_filter_result r;

	/* Exact host match (including www. stripping and case-insensitivity) -> BLOCK with count. */
	const char *exact =
	    "{\"hits\":["
	    "{\"id\":\"1\",\"origin\":\"https://WWW.Example.Org/login\",\"timePosted\":\"2026-12-20T00:00:00Z\"},"
	    "{\"id\":\"2\",\"origin\":\"https://sub.example.org/login\",\"timePosted\":\"2026-12-20T00:00:00Z\"},"
	    "{\"id\":\"3\",\"origin\":\"https://example.org:8443/app\",\"timePosted\":\"2026-12-21T00:00:00Z\"}"
	    "],\"total\":10000}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_parse_response("example.org", exact, strlen(exact), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Credential stealer log hits (2)");

	/* Subdomain, lookalike, and path-only matches must all be discarded -> ALLOW. */
	const char *non_matching =
	    "{\"hits\":["
	    "{\"id\":\"1\",\"origin\":\"https://accounts.google.com/signin/v2/identifier\"},"
	    "{\"id\":\"2\",\"origin\":\"https://evil-google.com/login\"},"
	    "{\"id\":\"3\",\"origin\":\"https://other.net/redirect?to=google.com\"}"
	    "],\"total\":10000}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_parse_response("google.com", non_matching, strlen(non_matching), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "No stealer log hits");

	/* Empty hits array -> ALLOW. */
	const char *clean = "{\"hits\":[],\"total\":0}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_parse_response("example.org", clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "No stealer log hits");

	/* Malformed JSON -> ERROR. */
	const char *bad = "not json at all";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_parse_response("example.org", bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	const char *no_hits = "{\"error\":\"unauthorized\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_parse_response("example.org", no_hits, strlen(no_hits), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_stealerlogs_register_and_unset_env(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK(holt_filter_find_vendor("stealerlogs") != NULL, "stealerlogs in catalog");

	unsetenv("HOLT_STEALERLOGS_API_KEY");
	CHECK_EQ(holt_fp_stealerlogs_register(eng), -1);

	/* Direct check with unset env -> UNKNOWN ("Unconfigured"). */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_stealerlogs_check(NULL, NULL, "https://example.org/", "example.org", &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unconfigured");

	setenv("HOLT_STEALERLOGS_API_KEY", "sl_test_dummy_key", 1);
	CHECK_EQ(holt_fp_stealerlogs_register(eng), 0);
	unsetenv("HOLT_STEALERLOGS_API_KEY");

	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_stealerlogs_url_and_parse);
	RUN_CASE(test_stealerlogs_register_and_unset_env);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
