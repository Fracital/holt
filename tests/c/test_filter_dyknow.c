/*
 * tests/c/test_filter_dyknow.c - Unit tests for Dyknow Cloud blocking plan & OAuth probe.
 */
#include "filter_probe_dyknow.h"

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

static void clear_dyknow_env(void) {
	unsetenv("HOLT_DYKNOW_PLAN_JSON");
	unsetenv("HOLT_DYKNOW_ACCESS_TOKEN");
	unsetenv("HOLT_DYKNOW_USERNAME");
	unsetenv("HOLT_DYKNOW_CUSTOMER_TOKEN");
	unsetenv("HOLT_DYKNOW_PASSWORD");
	unsetenv("HOLT_DYKNOW_VANITY");
	unsetenv("HOLT_DYKNOW_OAUTH_URL");
	unsetenv("HOLT_DYKNOW_API_BASE");
}

static void test_eval_blacklist_plan(void) {
	static const char plan[] =
	    "{\"type\":\"blacklist\",\"bundles\":[{"
	    "\"applications\":["
	    "{\"name\":\"Games\",\"identifier\":\"coolmathgames.com\",\"os\":{\"type\":\"web\"}},"
	    "{\"name\":\"Shorts\",\"identifier\":\"youtube.com/shorts/\",\"os\":{\"type\":\"web-fragment\"}},"
	    "{\"name\":\"WinApp\",\"identifier\":\"example.com\",\"os\":{\"type\":\"windows\"}}"
	    "]}]}";

	holt_filter_result r;

	/* Web hostname match -> BLOCK */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(plan, sizeof(plan) - 1u,
	                                  "https://www.coolmathgames.com/",
	                                  "www.coolmathgames.com", &r),
	         0, "blacklist web parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blacklist web verdict");
	CHECK_STR(r.category, "Dyknow Block-Only Plan", "blacklist web category");

	/* Web-fragment match with trailing slash -> BLOCK */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(plan, sizeof(plan) - 1u,
	                                  "https://www.youtube.com/shorts/abc123",
	                                  "www.youtube.com", &r),
	         0, "blacklist fragment parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blacklist fragment verdict");

	/* Non-matching path on same host -> ALLOW */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(plan, sizeof(plan) - 1u,
	                                  "https://www.youtube.com/watch?v=123",
	                                  "www.youtube.com", &r),
	         0, "blacklist non-matching path parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "blacklist non-matching path verdict");

	/* Windows-only app rule is ignored for web filtering -> ALLOW */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(plan, sizeof(plan) - 1u,
	                                  "https://example.com/",
	                                  "example.com", &r),
	         0, "windows rule ignored parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "windows rule ignored verdict");

	/* Core whitelist studentontask.com always allowed */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(plan, sizeof(plan) - 1u,
	                                  "https://studentontask.com/",
	                                  "studentontask.com", &r),
	         0, "core whitelist parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "core whitelist verdict");
	CHECK_STR(r.category, "Dyknow Core Whitelist", "core whitelist category");
}

static void test_eval_whitelist_and_wrapped_plan(void) {
	static const char wrapped[] =
	    "{\"payload\":{\"type\":\"whitelist\",\"bundles\":[{"
	    "\"applications\":["
	    "{\"name\":\"Khan\",\"identifier\":\"khanacademy.org\",\"os\":{\"type\":\"web\"}}"
	    "]}]}}";

	holt_filter_result r;

	/* Listed host -> ALLOW */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(wrapped, sizeof(wrapped) - 1u,
	                                  "https://www.khanacademy.org/math",
	                                  "www.khanacademy.org", &r),
	         0, "whitelist allowed parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "whitelist allowed verdict");
	CHECK_STR(r.category, "Dyknow Allow-Only Plan", "whitelist allowed category");

	/* Unlisted host -> BLOCK */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(wrapped, sizeof(wrapped) - 1u,
	                                  "https://example.com/",
	                                  "example.com", &r),
	         0, "whitelist blocked parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "whitelist blocked verdict");

	/* Core whitelist securly.com/blocked allowed even in whitelist mode */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(wrapped, sizeof(wrapped) - 1u,
	                                  "https://securly.com/blocked?reason=test",
	                                  "securly.com", &r),
	         0, "securly blocked page parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "securly blocked page verdict");
	CHECK_STR(r.category, "Dyknow Core Whitelist", "securly blocked page category");

	/* Empty bundles -> ALLOW ALL */
	static const char empty_plan[] = "{\"type\":\"blacklist\",\"bundles\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_eval_plan(empty_plan, sizeof(empty_plan) - 1u,
	                                  "https://example.com/", "example.com", &r),
	         0, "empty plan parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "empty plan verdict");
	CHECK_STR(r.category, "Dyknow Allow All", "empty plan category");

	/* Invalid / malformed inputs -> -1 */
	static const char bad_type[] = "{\"type\":\"unknown\",\"bundles\":[]}";
	CHECK_EQ(holt_fp_dyknow_eval_plan(bad_type, sizeof(bad_type) - 1u,
	                                  "https://example.com/", "example.com", &r),
	         -1, "invalid plan type");
	CHECK_EQ(holt_fp_dyknow_eval_plan("not-json", 8, "https://example.com/", "example.com", &r),
	         -1, "malformed json");
	CHECK_EQ(holt_fp_dyknow_eval_plan(NULL, 0, "https://example.com/", "example.com", &r),
	         -1, "null plan");
}

static void test_oauth_helpers(void) {
	char body[1024];
	CHECK_EQ(holt_fp_dyknow_build_oauth_body("student@school.edu", "p\"w", "school", "tok123",
	                                         body, sizeof(body)),
	         0, "build oauth body");
	CHECK(strstr(body, "\"grant_type\":\"http://api.dyknow.com/grant_types/tacet\"") != NULL,
	      "oauth body grant_type");
	CHECK(strstr(body, "\"username\":\"student@school.edu\"") != NULL, "oauth body username");
	CHECK(strstr(body, "\"password\":\"p\\\"w\"") != NULL, "oauth body escaped password");
	CHECK(strstr(body, "\"customer_token\":\"tok123\"") != NULL, "oauth body customer_token");
	CHECK(strstr(body, "\"client_version\":\"7.11.38\"") != NULL, "oauth body client_version");

	CHECK_EQ(holt_fp_dyknow_build_oauth_body("", "", "", "", body, sizeof(body)), -1,
	         "reject empty username");

	CHECK_STR(HOLT_DYKNOW_CLIENT_BASIC_AUTH,
	          "Basic M1NOOHhDZmNMdlhBam5PYk8wYlI6RTR6czVvWkF6MXJ6QXZBeWVPaTM=",
	          "vendor-global client Basic auth constant");

	char tok[128];
	static const char ok_resp[] = "{\"access_token\":\"dyk_tok_987\",\"token_type\":\"bearer\"}";
	CHECK_EQ(holt_fp_dyknow_parse_oauth_response(ok_resp, sizeof(ok_resp) - 1u, tok, sizeof(tok)),
	         0, "parse oauth ok");
	CHECK_STR(tok, "dyk_tok_987", "parsed oauth token");

	static const char err_resp[] =
	    "{\"error\":\"invalid_request\",\"error_description\":\"customer_token is invalid\"}";
	CHECK_EQ(holt_fp_dyknow_parse_oauth_response(err_resp, sizeof(err_resp) - 1u, tok, sizeof(tok)),
	         -1, "parse oauth error");
}

static void test_env_and_engine_registration(void) {
	clear_dyknow_env();
	CHECK_EQ(holt_fp_dyknow_is_configured(), 0, "unconfigured when unset");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine alloc");
	CHECK_EQ(holt_fp_dyknow_register(eng), 1, "register skipped when unconfigured");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "probe fails when unconfigured");

	/* Activate via HOLT_DYKNOW_PLAN_JSON */
	setenv("HOLT_DYKNOW_PLAN_JSON",
	       "{\"type\":\"blacklist\",\"bundles\":[{\"applications\":["
	       "{\"name\":\"Blocked\",\"identifier\":\"blocked.example\",\"os\":{\"type\":\"web\"}}"
	       "]}]}",
	       1);
	CHECK_EQ(holt_fp_dyknow_is_configured(), 1, "configured with plan json");
	CHECK_EQ(holt_fp_dyknow_register(eng), 0, "register succeeds when configured");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_probe_check(NULL, NULL, "https://blocked.example/",
	                                    "blocked.example", &r),
	         0, "probe check blocked");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "probe check blocked verdict");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dyknow_probe_check(NULL, NULL, "https://allowed.example/",
	                                    "allowed.example", &r),
	         0, "probe check allowed");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "probe check allowed verdict");

	/* Also check OAuth env var configuration detection */
	clear_dyknow_env();
	setenv("HOLT_DYKNOW_USERNAME", "student@school.edu", 1);
	CHECK_EQ(holt_fp_dyknow_is_configured(), 0, "username alone not enough");
	setenv("HOLT_DYKNOW_CUSTOMER_TOKEN", "cust-123", 1);
	CHECK_EQ(holt_fp_dyknow_is_configured(), 1, "username + customer_token configured");

	clear_dyknow_env();
	holt_fp_dyknow_token_cache_free();
	holt_filter_engine_free(eng);
}

int main(void) {
	test_eval_blacklist_plan();
	test_eval_whitelist_and_wrapped_plan();
	test_oauth_helpers();
	test_env_and_engine_registration();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d DYKNOW CHECKS\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d DYKNOW CHECKS PASSED\n", g_checks);
	return 0;
}
