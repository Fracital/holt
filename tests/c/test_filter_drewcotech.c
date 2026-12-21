/*
 * tests/c/test_filter_drewcotech.c - Unit tests for DrewcoTech Horizon probe parser.
 */
#include "filter_probe_drewcotech.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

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

static void test_live_fixtures(void) {
	holt_filter_result r;

	/* pornhub.com -> BLOCK "Adult content" */
	static const char porn_json[] =
	    "{\"blocked\":true,\"category\":\"Adult content\",\"code\":\"HRZN-POL-CAT\","
	    "\"domain\":\"pornhub.com\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(porn_json, sizeof(porn_json) - 1u, &r), 0,
	         "pornhub.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "pornhub.com verdict");
	CHECK_STR(r.category, "Adult content", "pornhub.com category");

	/* croxyproxy.com -> BLOCK "Proxies & filter bypass" */
	static const char proxy_json[] =
	    "{\"blocked\":true,\"category\":\"Proxies & filter bypass\",\"code\":\"HRZN-POL-CAT\","
	    "\"domain\":\"croxyproxy.com\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(proxy_json, sizeof(proxy_json) - 1u, &r), 0,
	         "croxyproxy.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "croxyproxy.com verdict");
	CHECK_STR(r.category, "Proxies & filter bypass", "croxyproxy.com category");

	/* discord.com -> BLOCK "Social media" */
	static const char discord_json[] =
	    "{\"blocked\":true,\"category\":\"Social media\",\"code\":\"HRZN-POL-CAT\","
	    "\"domain\":\"discord.com\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(discord_json, sizeof(discord_json) - 1u, &r), 0,
	         "discord.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "discord.com verdict");
	CHECK_STR(r.category, "Social media", "discord.com category");

	/* poki.com -> BLOCK "Games" */
	static const char poki_json[] =
	    "{\"blocked\":true,\"category\":\"Games\",\"code\":\"HRZN-POL-CAT\","
	    "\"domain\":\"poki.com\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(poki_json, sizeof(poki_json) - 1u, &r), 0,
	         "poki.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "poki.com verdict");
	CHECK_STR(r.category, "Games", "poki.com category");

	/* wikipedia.org -> ALLOW "reference" (from suggested) */
	static const char wiki_json[] =
	    "{\"blocked\":false,\"category\":null,\"code\":null,\"domain\":\"wikipedia.org\","
	    "\"suggested\":\"reference\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(wiki_json, sizeof(wiki_json) - 1u, &r), 0,
	         "wikipedia.org parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wikipedia.org verdict");
	CHECK_STR(r.category, "reference", "wikipedia.org category");

	/* example.com -> ALLOW "Allowed" (null category & suggested) */
	static const char example_json[] =
	    "{\"blocked\":false,\"category\":null,\"code\":null,\"domain\":\"example.com\","
	    "\"suggested\":null}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(example_json, sizeof(example_json) - 1u, &r), 0,
	         "example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com verdict");
	CHECK_STR(r.category, "Allowed", "example.com category");
}

static void test_edge_and_error_cases(void) {
	holt_filter_result r;

	/* Blocked with null category falls back to code */
	static const char code_fallback[] =
	    "{\"blocked\":true,\"category\":null,\"code\":\"HRZN-POL-CUSTOM\","
	    "\"domain\":\"custom.example\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(code_fallback, sizeof(code_fallback) - 1u, &r), 0,
	         "code fallback parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "code fallback verdict");
	CHECK_STR(r.category, "HRZN-POL-CUSTOM", "code fallback category");

	/* Blocked with neither category nor code falls back to "Blocked" */
	static const char bare_block[] = "{\"blocked\":true,\"domain\":\"bare.example\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(bare_block, sizeof(bare_block) - 1u, &r), 0,
	         "bare block parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "bare block verdict");
	CHECK_STR(r.category, "Blocked", "bare block category");

	/* Escaped characters and extra nested fields ignored safely */
	static const char nested_json[] =
	    "{\"meta\":{\"blocked\":false,\"nested\":[1,2,\"x\"]},\"blocked\":true,"
	    "\"category\":\"Proxies \\u0026 bypass\",\"domain\":\"esc.example\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(nested_json, sizeof(nested_json) - 1u, &r), 0,
	         "nested+escaped parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "nested+escaped verdict");
	CHECK_STR(r.category, "Proxies & bypass", "nested+escaped category");

	/* Ready/no-URL payload (missing domain) -> rejected */
	static const char ready_json[] =
	    "{\"blocked\":false,\"status\":\"ready\",\"message\":\"No URL supplied\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_drewcotech_parse_response(ready_json, sizeof(ready_json) - 1u, &r), -1,
	         "ready payload rejected");

	/* Missing blocked key -> rejected */
	static const char no_blocked[] = "{\"domain\":\"example.com\",\"category\":\"News\"}";
	CHECK_EQ(holt_fp_drewcotech_parse_response(no_blocked, sizeof(no_blocked) - 1u, &r), -1,
	         "missing blocked rejected");

	/* Non-boolean blocked -> rejected */
	static const char bad_blocked[] = "{\"blocked\":\"true\",\"domain\":\"example.com\"}";
	CHECK_EQ(holt_fp_drewcotech_parse_response(bad_blocked, sizeof(bad_blocked) - 1u, &r), -1,
	         "string blocked rejected");

	/* Empty/null/malformed inputs -> rejected */
	CHECK_EQ(holt_fp_drewcotech_parse_response(NULL, 0, &r), -1, "null body rejected");
	CHECK_EQ(holt_fp_drewcotech_parse_response("", 0, &r), -1, "empty body rejected");
	CHECK_EQ(holt_fp_drewcotech_parse_response("{}", 2, &r), -1, "empty object rejected");
	CHECK_EQ(holt_fp_drewcotech_parse_response("<html>502</html>", 16, &r), -1,
	         "html error rejected");
	CHECK_EQ(holt_fp_drewcotech_parse_response(bare_block, sizeof(bare_block) - 1u, NULL), -1,
	         "null out rejected");
}

int main(void) {
	test_live_fixtures();
	test_edge_and_error_cases();
	if (g_failures > 0) {
		fprintf(stderr, "%d/%d CHECKS FAILED\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d DREWCOTECH CHECKS PASSED\n", g_checks);
	return 0;
}
