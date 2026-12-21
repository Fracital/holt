/*
 * tests/c/test_filter_dnsfilter.c - Unit tests for DNSFilter probe parser and category table.
 */
#define _POSIX_C_SOURCE 200809L
#include "filter_probe_dnsfilter.h"

#include <stdio.h>
#include <stdlib.h>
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
		if (!(a) || strcmp((a), (b)) != 0) {                                                       \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a) ? (a) : "(null)", (b));                                             \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void test_live_fixtures(void) {
	holt_filter_result r;

	/* example.com -> ALLOW "Information Technology" (id 19) */
	static const char example_json[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"example.com\","
	    "\"host\":\"example.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"19\","
	    "\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(example_json, sizeof(example_json) - 1u, &r), 0,
	         "example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com verdict");
	CHECK_STR(r.category, "Information Technology", "example.com category");

	/* wikipedia.org -> ALLOW "Education & Self Help" (id 11, must not be mislabeled Child Abuse) */
	static const char wiki_json[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"wikipedia.org\","
	    "\"host\":\"wikipedia.org\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"11\","
	    "\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(wiki_json, sizeof(wiki_json) - 1u, &r), 0,
	         "wikipedia.org parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wikipedia.org verdict");
	CHECK_STR(r.category, "Education & Self Help", "wikipedia.org category");

	/* pornhub.com -> BLOCK "Adult Content" (id 2) */
	static const char porn_json[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"pornhub.com\","
	    "\"host\":\"pornhub.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"2\","
	    "\"type\":\"categories\"}]},\"applications\":{\"data\":[{\"id\":377,\"name\":\"pornhub\","
	    "\"category\":\"BETA\"}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(porn_json, sizeof(porn_json) - 1u, &r), 0,
	         "pornhub.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "pornhub.com verdict");
	CHECK_STR(r.category, "Adult Content", "pornhub.com category");

	/* croxyproxy.com -> BLOCK "Information Technology, Proxy & Filter Avoidance" (ids 19, 25) */
	static const char proxy_json[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"croxyproxy.com\","
	    "\"host\":\"croxyproxy.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"19\","
	    "\"type\":\"categories\"},{\"id\":\"25\",\"type\":\"categories\"}]},"
	    "\"applications\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(proxy_json, sizeof(proxy_json) - 1u, &r), 0,
	         "croxyproxy.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "croxyproxy.com verdict");
	CHECK_STR(r.category, "Information Technology, Proxy & Filter Avoidance",
	          "croxyproxy.com category");

	/* poki.com -> ALLOW "Games" (id 15) */
	static const char poki_json[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"poki.com\","
	    "\"host\":\"poki.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"15\","
	    "\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(poki_json, sizeof(poki_json) - 1u, &r), 0,
	         "poki.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "poki.com verdict");
	CHECK_STR(r.category, "Games", "poki.com category");
}

static void test_edge_and_error_cases(void) {
	holt_filter_result r;

	/* Empty categories -> ALLOW "Uncategorized" */
	static const char empty_cats[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(empty_cats, sizeof(empty_cats) - 1u, &r), 0,
	         "empty cats parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "empty cats verdict");
	CHECK_STR(r.category, "Uncategorized", "empty cats category");

	/* Duplicate category IDs deduplicated and unknown ID never formatted as "Category <id>" */
	static const char dup_and_unknown[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[{\"id\":\"52\"},"
	    "{\"id\":\"52\"},{\"id\":999}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(dup_and_unknown, sizeof(dup_and_unknown) - 1u, &r), 0,
	         "dup+unknown parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "dup+unknown verdict");
	CHECK_STR(r.category, "Phishing, Unmapped (vendor id 999)", "dup+unknown category");
	CHECK_EQ(strstr(r.category, "Category ") == NULL, 1, "dup+unknown has no Category <id>");

	/* Standalone unknown ID (e.g. adultism.io id 35): non-ALLOW verdict and never "Category 35" */
	static const char unknown_only[] =
	    "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"adultism.io\","
	    "\"host\":\"adultism.io\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"35\","
	    "\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(unknown_only, sizeof(unknown_only) - 1u, &r), 0,
	         "unknown id 35 parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "unknown id 35 verdict is UNKNOWN, not ALLOW");
	CHECK_STR(r.category, "Unmapped (vendor id 35)", "unknown id 35 category");
	CHECK_EQ(strstr(r.category, "Category ") == NULL, 1, "unknown id 35 has no Category <id>");

	/* Vendor sentinel -1 (uncategorized): explicit non-ALLOW marker */
	static const char sentinel_neg1[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[{\"id\":\"-1\","
	    "\"type\":\"categories\"}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(sentinel_neg1, sizeof(sentinel_neg1) - 1u, &r), 0,
	         "sentinel -1 parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "sentinel -1 verdict");
	CHECK_STR(r.category, "Uncategorized (vendor id -1)", "sentinel -1 category");

	/* Vendor sentinel -2 (unknown host, observed in live lookups): explicit non-ALLOW marker */
	static const char sentinel_neg2[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[{\"id\":\"-2\","
	    "\"type\":\"categories\"}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(sentinel_neg2, sizeof(sentinel_neg2) - 1u, &r), 0,
	         "sentinel -2 parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "sentinel -2 verdict");
	CHECK_STR(r.category, "Unknown host (vendor id -2)", "sentinel -2 category");

	/* Numeric sentinel -2 (integer form, not quoted string) */
	static const char sentinel_neg2_num[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[{\"id\":-2}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(sentinel_neg2_num, sizeof(sentinel_neg2_num) - 1u, &r),
	         0, "numeric sentinel -2 parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "numeric sentinel -2 verdict");
	CHECK_STR(r.category, "Unknown host (vendor id -2)", "numeric sentinel -2 category");

	/* Allowed known ID + unknown ID must not yield ALLOW */
	static const char allow_and_unknown[] =
	    "{\"data\":{\"relationships\":{\"categories\":{\"data\":[{\"id\":\"19\"},{\"id\":\"35\"}]}}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(allow_and_unknown, sizeof(allow_and_unknown) - 1u, &r),
	         0, "allow+unknown parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "allow+unknown verdict is UNKNOWN");
	CHECK_STR(r.category, "Information Technology, Unmapped (vendor id 35)",
	          "allow+unknown category");

	/* Unauthorized error JSON rejected */
	static const char unauth_json[] = "{\"error\":\"Not Authorized\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_parse_response(unauth_json, sizeof(unauth_json) - 1u, &r), -1,
	         "unauth error rejected");

	/* Missing categories rejected */
	static const char no_cats[] = "{\"data\":{\"id\":\"\"}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_response(no_cats, sizeof(no_cats) - 1u, &r), -1,
	         "missing categories rejected");

	/* Malformed JSON rejected */
	static const char bad_json[] = "{\"data\":";
	CHECK_EQ(holt_fp_dnsfilter_parse_response(bad_json, sizeof(bad_json) - 1u, &r), -1,
	         "truncated json rejected");

	/* NULL / empty input rejected */
	CHECK_EQ(holt_fp_dnsfilter_parse_response(NULL, 0, &r), -1, "null body rejected");
	CHECK_EQ(holt_fp_dnsfilter_parse_response("{}", 2, NULL), -1, "null out rejected");

	/* Category table spot checks (official 55-name taxonomy) */
	CHECK_STR(holt_fp_dnsfilter_cat_name(1), "Abortion", "cat 1 name");
	CHECK_STR(holt_fp_dnsfilter_cat_name(11), "Education & Self Help", "cat 11 name");
	CHECK_STR(holt_fp_dnsfilter_cat_name(14), "Gambling", "cat 14 name");
	CHECK_STR(holt_fp_dnsfilter_cat_name(25), "Proxy & Filter Avoidance", "cat 25 name");
	CHECK_STR(holt_fp_dnsfilter_cat_name(83), "Suspicious & Deceptive", "cat 83 name");
	CHECK_EQ(holt_fp_dnsfilter_cat_name(35) == NULL, 1, "cat 35 unmapped in official table");
	CHECK_EQ(holt_fp_dnsfilter_cat_name(-1) == NULL, 1, "sentinel -1 not in official table");
	CHECK_EQ(holt_fp_dnsfilter_cat_name(-2) == NULL, 1, "sentinel -2 not in official table");
	CHECK_EQ(holt_fp_dnsfilter_is_blocked_cat(11), 0, "cat 11 not blocked");
	CHECK_EQ(holt_fp_dnsfilter_is_blocked_cat(25), 1, "cat 25 blocked");
	CHECK_EQ(holt_fp_dnsfilter_is_blocked_cat(66), 1, "cat 66 malware blocked");
}

static void test_missing_token_fails_closed(void) {
	holt_filter_result r;
	const char *saved_tok = getenv("HOLT_DNSFILTER_TOKEN");
	const char *saved_file = getenv("HOLT_DNSFILTER_TOKEN_FILE");
	char saved_tok_buf[1024];
	char saved_file_buf[1024];
	int had_saved_tok = 0;
	int had_saved_file = 0;
	if (saved_tok) {
		snprintf(saved_tok_buf, sizeof(saved_tok_buf), "%s", saved_tok);
		had_saved_tok = 1;
	}
	if (saved_file) {
		snprintf(saved_file_buf, sizeof(saved_file_buf), "%s", saved_file);
		had_saved_file = 1;
	}

	unsetenv("HOLT_DNSFILTER_TOKEN");
	unsetenv("HOLT_DNSFILTER_TOKEN_FILE");
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "unset token returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "unset token sets HOLT_VERDICT_ERROR");

	setenv("HOLT_DNSFILTER_TOKEN", "", 1);
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "empty token returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "empty token sets HOLT_VERDICT_ERROR");

	/* Non-existent token file fails closed with HOLT_VERDICT_ERROR */
	unsetenv("HOLT_DNSFILTER_TOKEN");
	setenv("HOLT_DNSFILTER_TOKEN_FILE", "/tmp/holt-dnsfilter-nonexistent-token-file.txt", 1);
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_dnsfilter_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "missing token file returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "missing token file sets HOLT_VERDICT_ERROR");

	/* Valid token file is honoured and trimmed when HOLT_DNSFILTER_TOKEN is unset */
	const char *tmp_path = "/tmp/holt-test-dnsfilter-token.txt";
	FILE *fp = fopen(tmp_path, "w");
	CHECK_EQ(fp != NULL, 1, "open temp token file for write");
	if (fp) {
		fputs("  test-token-value-123  \n", fp);
		fclose(fp);
		setenv("HOLT_DNSFILTER_TOKEN_FILE", tmp_path, 1);
		char tok[128];
		const char *tok_p = tok;
		CHECK_EQ(holt_fp_dnsfilter_load_token(tok, sizeof(tok)), 0,
		         "load_token reads HOLT_DNSFILTER_TOKEN_FILE");
		CHECK_STR(tok_p, "test-token-value-123", "load_token trims whitespace from file");

		/* Env var takes precedence over token file when both are set */
		setenv("HOLT_DNSFILTER_TOKEN", "env-token-override", 1);
		CHECK_EQ(holt_fp_dnsfilter_load_token(tok, sizeof(tok)), 0,
		         "load_token prefers HOLT_DNSFILTER_TOKEN");
		CHECK_STR(tok_p, "env-token-override", "env token overrides file");

		remove(tmp_path);
	}

	if (had_saved_tok) {
		setenv("HOLT_DNSFILTER_TOKEN", saved_tok_buf, 1);
	} else {
		unsetenv("HOLT_DNSFILTER_TOKEN");
	}
	if (had_saved_file) {
		setenv("HOLT_DNSFILTER_TOKEN_FILE", saved_file_buf, 1);
	} else {
		unsetenv("HOLT_DNSFILTER_TOKEN_FILE");
	}
}

int main(void) {
	test_live_fixtures();
	test_edge_and_error_cases();
	test_missing_token_fails_closed();
	printf("test_filter_dnsfilter: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
