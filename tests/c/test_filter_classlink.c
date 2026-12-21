/*
 * tests/c/test_filter_classlink.c - Unit tests for ClassLink Analytics+ probe & parser.
 */
#include "filter_probe_classlink.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void test_parse_response(void) {
	holt_filter_result r;

	/* Standard Analytics+ telemetry ingest response -> UNKNOWN (no URL verdict) */
	static const char telemetry_json[] =
	    "{\"domainToken\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
	    "\"sessionId\":\"00000000-0000-4000-8000-000000000001\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_parse_response(telemetry_json, sizeof(telemetry_json) - 1u, &r), 0,
	         "telemetry parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "telemetry verdict");
	CHECK_STR(r.category, "Analytics telemetry only (no URL verdict)", "telemetry category");

	/* Explicit blocked boolean + category -> BLOCK */
	static const char blk_json[] = "{\"blocked\":true,\"category\":\"Adult\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_parse_response(blk_json, sizeof(blk_json) - 1u, &r), 0, "blk parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blk verdict");
	CHECK_STR(r.category, "Adult", "blk category");

	/* Explicit allowed boolean -> ALLOW */
	static const char ok_json[] = "{\"blocked\":false,\"category\":\"Education\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_parse_response(ok_json, sizeof(ok_json) - 1u, &r), 0, "ok parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ok verdict");
	CHECK_STR(r.category, "Education", "ok category");

	/* Action string variants -> BLOCK / ALLOW / WARN */
	static const char act_block[] = "{\"action\":\"block\",\"category\":\"Gambling\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_parse_response(act_block, sizeof(act_block) - 1u, &r), 0,
	         "act block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "act block verdict");
	CHECK_STR(r.category, "Gambling", "act block category");

	static const char act_warn[] = "{\"verdict\":\"warn\",\"category\":\"Social\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_parse_response(act_warn, sizeof(act_warn) - 1u, &r), 0,
	         "act warn parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN, "act warn verdict");
	CHECK_STR(r.category, "Social", "act warn category");

	/* Real 401 Unauthorized payload from /launch/v1p1/url/launch -> -1 */
	static const char unauth_json[] =
	    "{\"statusCode\":401,\"error\":\"Unauthorized\",\"message\":\"Invalid token\","
	    "\"req\":\"27ccdbb5-0dae-4c52-9679-52524b0e860f\",\"errorCode\":\"pNsbQg-x401-0000000\"}";
	CHECK_EQ(holt_fp_classlink_parse_response(unauth_json, sizeof(unauth_json) - 1u, &r), -1,
	         "reject 401");

	/* Malformed / empty / null -> -1 */
	CHECK_EQ(holt_fp_classlink_parse_response("{}", 2u, &r), -1, "reject empty object");
	CHECK_EQ(holt_fp_classlink_parse_response("[]", 2u, &r), -1, "reject array");
	CHECK_EQ(holt_fp_classlink_parse_response("", 0u, &r), -1, "reject empty");
	CHECK_EQ(holt_fp_classlink_parse_response(NULL, 10u, &r), -1, "reject null");
}

static void test_url_builder_and_registration(void) {
	char url[512];

	/* Default base, GWS mode */
	CHECK_EQ(holt_fp_classlink_build_launch_url(NULL, NULL, url, sizeof(url)), 0, "default gws");
	CHECK_STR(url, "https://analytics-events.apis.classlink.com/launch/v1p1/url/launch",
	          "default gws url");

	/* Default base, anon_token mode with URL-encoding */
	CHECK_EQ(holt_fp_classlink_build_launch_url(NULL, "tok+1/2=3", url, sizeof(url)), 0,
	         "default anon");
	CHECK_STR(url,
	          "https://analytics-events.apis.classlink.com/anonLaunch/v1p0/launch?token=tok%2B1%2F2%3D3",
	          "default anon url");

	/* Beta override with trailing slash */
	CHECK_EQ(holt_fp_classlink_build_launch_url("https://beta-analytics-events.apis.classlink.com/",
	                                            NULL, url, sizeof(url)),
	         0, "beta override");
	CHECK_STR(url, "https://beta-analytics-events.apis.classlink.com/launch/v1p1/url/launch",
	          "beta override url");

	/* Reject non-https or malformed bases */
	CHECK_EQ(holt_fp_classlink_build_launch_url("http://analytics-events.apis.classlink.com", NULL,
	                                            url, sizeof(url)),
	         -1, "reject http");
	CHECK_EQ(holt_fp_classlink_build_launch_url("https://bad host.com", NULL, url, sizeof(url)), -1,
	         "reject space in base");
	CHECK_EQ(holt_fp_classlink_build_launch_url("https://example.com?q=1", NULL, url, sizeof(url)),
	         -1, "reject query in base");

	/* Unconfigured when env vars are unset */
	unsetenv("HOLT_CLASSLINK_GWS_TOKEN");
	unsetenv("HOLT_CLASSLINK_ANON_TOKEN");
	unsetenv("HOLT_CLASSLINK_API_URL");
	unsetenv("HOLT_CLASSLINK_ATTRIBUTION_NOTE");
	CHECK_EQ(holt_fp_classlink_is_configured(), 0, "unconfigured when unset");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_classlink_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "probe fails when unconfigured");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "unconfigured verdict");
	CHECK(strstr(r.category, "HOLT_CLASSLINK_GWS_TOKEN") != NULL,
	      "unconfigured reason mentions env var");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	if (eng) {
		CHECK_EQ(holt_fp_classlink_register(eng), 1, "register skipped when unconfigured");

		/* Setting anon token makes the slot ready and registers the provider */
		setenv("HOLT_CLASSLINK_ANON_TOKEN", "test-tenant-token", 1);
		CHECK_EQ(holt_fp_classlink_is_configured(), 1, "configured with anon token");
#ifdef HOLT_HAVE_CURL
		CHECK_EQ(holt_fp_classlink_register(eng), 0, "register succeeds when configured");
#else
		CHECK_EQ(holt_fp_classlink_register(eng), 1, "register skipped without libcurl");
#endif
		unsetenv("HOLT_CLASSLINK_ANON_TOKEN");
		holt_filter_engine_free(eng);
	}
}

int main(void) {
	test_parse_response();
	test_url_builder_and_registration();
	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d CLASSLINK CHECKS PASSED\n", g_checks);
	return 0;
}
