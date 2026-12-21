/*
 * tests/c/test_filter_mobileguardian.c - Unit tests for Mobile Guardian API probe & parser.
 */
#include "filter_probe_mobileguardian.h"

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

	/* Blocked with categories array (status=1) */
	static const char blk_cats[] =
	    "{\"status\":1,\"message\":\"Blocked\",\"data\":{\"categories\":[\"Pornography\",\"Adult\"],"
	    "\"full_message\":\"Site blocked by category\",\"profile\":\"Default\",\"url\":\"\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(blk_cats, sizeof(blk_cats) - 1u, &r), 0,
	         "blocked cats parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blocked cats verdict");
	CHECK_STR(r.category, "Pornography, Adult", "blocked cats label");

	/* Blocked with boolean true and full_message fallback */
	static const char blk_bool[] =
	    "{\"status\":true,\"message\":\"Blocked\",\"data\":{\"categories\":[],"
	    "\"full_message\":\"Blocked by school blacklist\",\"profile\":\"Student\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(blk_bool, sizeof(blk_bool) - 1u, &r), 0,
	         "blocked bool parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blocked bool verdict");
	CHECK_STR(r.category, "Blocked by school blacklist", "blocked bool label");

	/* Blocked with null data and message fallback */
	static const char blk_msg[] = "{\"status\":1,\"message\":\"Custom Blacklist\",\"data\":null}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(blk_msg, sizeof(blk_msg) - 1u, &r), 0,
	         "blocked msg parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blocked msg verdict");
	CHECK_STR(r.category, "Custom Blacklist", "blocked msg label");

	/* Allowed with category (status=0) */
	static const char allow_cats[] =
	    "{\"status\":0,\"message\":\"Allowed\",\"data\":{\"categories\":[\"Education\"]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(allow_cats, sizeof(allow_cats) - 1u, &r), 0,
	         "allow cats parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "allow cats verdict");
	CHECK_STR(r.category, "Education", "allow cats label");

	/* Allowed with boolean false and empty message/data */
	static const char allow_empty[] = "{\"status\":false,\"message\":\"\",\"data\":{}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(allow_empty, sizeof(allow_empty) - 1u, &r), 0,
	         "allow empty parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "allow empty verdict");
	CHECK_STR(r.category, "Allowed", "allow empty label");

	/* Live observed unenrolled sig response MUST fail closed (-1), never ALLOW */
	static const char no_cfg[] =
	    "{\"status\":0,\"message\":\"No Config\","
	    "\"data\":\"No webfilter configuration for this device\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_parse_response(no_cfg, sizeof(no_cfg) - 1u, &r), -1,
	         "no config must fail");

	/* Live observed missing sig error response MUST fail (-1) */
	static const char mg_err[] =
	    "{\"error\":{\"code\":\"MG-EXCEPTION\",\"http_code\":400,"
	    "\"message\":\"An unexpected error occurred.\",\"reference\":\"267135f2f08a\"}}";
	CHECK_EQ(holt_fp_mobileguardian_parse_response(mg_err, sizeof(mg_err) - 1u, &r), -1,
	         "mg exception must fail");

	/* Malformed / missing fields */
	CHECK_EQ(holt_fp_mobileguardian_parse_response("{\"message\":\"ok\"}", 16, &r), -1,
	         "missing status");
	CHECK_EQ(holt_fp_mobileguardian_parse_response("not json", 8, &r), -1, "non json");
	CHECK_EQ(holt_fp_mobileguardian_parse_response("", 0, &r), -1, "empty");
	CHECK_EQ(holt_fp_mobileguardian_parse_response(NULL, 4, &r), -1, "null");
}

static void test_build_url_and_env(void) {
	char url[512];

	CHECK_EQ(holt_fp_mobileguardian_build_url(NULL, "dev-sig-123", "https://example.com/a?b=1",
	                                          url, sizeof(url)),
	         0, "default base build");
	CHECK_STR(url,
	          "https://api.mobileguardian.com/json?sig=dev-sig-123&ver=2.0"
	          "&action=urlIsAllowed&uri=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1",
	          "default base url");

	CHECK_EQ(holt_fp_mobileguardian_build_url("us-api.mobileguardian.com", "abc+1",
	                                          "https://porn.com/", url, sizeof(url)),
	         0, "bare regional host");
	CHECK_STR(url,
	          "https://us-api.mobileguardian.com/json?sig=abc%2B1&ver=2.0"
	          "&action=urlIsAllowed&uri=https%3A%2F%2Fporn.com%2F",
	          "bare regional url");

	CHECK_EQ(holt_fp_mobileguardian_build_url("https://sg-api.mobileguardian.com/json/",
	                                          "s1", "https://example.com/", url, sizeof(url)),
	         0, "strip trailing /json/");
	CHECK_STR(url,
	          "https://sg-api.mobileguardian.com/json?sig=s1&ver=2.0"
	          "&action=urlIsAllowed&uri=https%3A%2F%2Fexample.com%2F",
	          "strip /json/ url");

	CHECK_EQ(holt_fp_mobileguardian_build_url("http://api.mobileguardian.com", "s1",
	                                          "https://example.com/", url, sizeof(url)),
	         -1, "reject http base");
	CHECK_EQ(holt_fp_mobileguardian_build_url("https://bad/host", "s1",
	                                          "https://example.com/", url, sizeof(url)),
	         -1, "reject path in base");
	CHECK_EQ(holt_fp_mobileguardian_build_url(NULL, "", "https://example.com/",
	                                          url, sizeof(url)),
	         -1, "reject empty sig");

	/* Env var configuration check */
	unsetenv("HOLT_MOBILEGUARDIAN_DEVICE_SIG");
	unsetenv("HOLT_MOBILEGUARDIAN_API_BASE");
	CHECK_EQ(holt_fp_mobileguardian_is_configured(), 0, "unconfigured when unset");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_mobileguardian_probe_check(NULL, NULL, "https://example.com/",
	                                            "example.com", &r),
	         -1, "probe fails when unconfigured");
	CHECK(strstr(r.category, "HOLT_MOBILEGUARDIAN_DEVICE_SIG") != NULL,
	      "unconfigured category names env var");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine create");
	if (eng) {
		CHECK_EQ(holt_fp_mobileguardian_register(eng), 1, "register skips when unconfigured");

		setenv("HOLT_MOBILEGUARDIAN_DEVICE_SIG", "test-device-sig", 1);
		CHECK_EQ(holt_fp_mobileguardian_is_configured(), 1, "configured when set");
#ifdef HOLT_HAVE_CURL
		CHECK_EQ(holt_fp_mobileguardian_register(eng), 0, "register succeeds when configured");
#else
		CHECK_EQ(holt_fp_mobileguardian_register(eng), 1, "register skips without curl");
#endif
		unsetenv("HOLT_MOBILEGUARDIAN_DEVICE_SIG");
		holt_filter_engine_free(eng);
	}
}

int main(void) {
	test_parse_response();
	test_build_url_and_env();

	if (g_failures > 0) {
		fprintf(stderr, "%d of %d checks failed\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d MOBILEGUARDIAN CHECKS PASSED\n", g_checks);
	return 0;
}
