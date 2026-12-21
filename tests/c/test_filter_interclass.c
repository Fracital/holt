/*
 * tests/c/test_filter_interclass.c - Unit tests for InterCLASS Filtering Service parser.
 */
#include "filter_probe_interclass.h"

#include <stdio.h>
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

static void test_live_fixtures(void) {
	holt_filter_result r;

	/* porn.com -> BLOCK Pornography (201) */
	static const char porn_json[] = "{\"Category\":[\"201\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(porn_json, sizeof(porn_json) - 1u, &r), 0,
	         "porn.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "porn.com verdict");
	CHECK_STR(r.category, "Pornography", "porn.com category");

	/* casino.com -> BLOCK Gambling (601) */
	static const char casino_json[] = "{\"Category\":[\"601\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(casino_json, sizeof(casino_json) - 1u, &r), 0,
	         "casino.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "casino.com verdict");
	CHECK_STR(r.category, "Gambling", "casino.com category");

	/* croxyproxy.com -> BLOCK Open Proxy (305) */
	static const char proxy_json[] = "{\"Category\":[\"305\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(proxy_json, sizeof(proxy_json) - 1u, &r), 0,
	         "croxyproxy.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "croxyproxy.com verdict");
	CHECK_STR(r.category, "Open Proxy", "croxyproxy.com category");

	/* facebook.com -> ALLOW Social Networking (801) */
	static const char fb_json[] = "{\"Category\":[\"801\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(fb_json, sizeof(fb_json) - 1u, &r), 0,
	         "facebook.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "facebook.com verdict");
	CHECK_STR(r.category, "Social Networking", "facebook.com category");

	/* google.com -> ALLOW Portal Sites (1002) */
	static const char google_json[] = "{\"Category\":[\"1002\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(google_json, sizeof(google_json) - 1u, &r), 0,
	         "google.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "google.com verdict");
	CHECK_STR(r.category, "Portal Sites", "google.com category");

	/* youtube.com -> ALLOW Video Streaming (908) */
	static const char yt_json[] = "{\"Category\":[\"908\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(yt_json, sizeof(yt_json) - 1u, &r), 0,
	         "youtube.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "youtube.com verdict");
	CHECK_STR(r.category, "Video Streaming", "youtube.com category");

	/* wikipedia.org -> ALLOW Encyclopedia (905) */
	static const char wiki_json[] = "{\"Category\":[\"905\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(wiki_json, sizeof(wiki_json) - 1u, &r), 0,
	         "wikipedia.org parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wikipedia.org verdict");
	CHECK_STR(r.category, "Encyclopedia", "wikipedia.org category");

	/* example.com -> ALLOW Allowed (PASS + []) */
	static const char uncat_json[] = "{\"Category\":[],\"check_result\":\"PASS\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(uncat_json, sizeof(uncat_json) - 1u, &r), 0,
	         "example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com verdict");
	CHECK_STR(r.category, "Allowed", "example.com category");
}

static void test_multi_category_and_edge_cases(void) {
	holt_filter_result r;

	/* Multiple categories where one is blocked -> BLOCK */
	static const char multi_json[] = "{\"Category\":[\"801\",\"302\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(multi_json, sizeof(multi_json) - 1u, &r), 0,
	         "multi blocked parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "multi blocked verdict");
	CHECK_STR(r.category, "Social Networking, Malware", "multi blocked category");

	/* Admin LIST block -> BLOCK Admin Blocked */
	static const char list_json[] = "{\"Category\":[\"LIST\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(list_json, sizeof(list_json) - 1u, &r), 0,
	         "LIST parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "LIST verdict");
	CHECK_STR(r.category, "Admin Blocked", "LIST category");

	/* Unknown future numeric category ID -> ALLOW "Category 9999" */
	static const char future_json[] = "{\"Category\":[\"9999\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(future_json, sizeof(future_json) - 1u, &r), 0,
	         "future id parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "future id verdict");
	CHECK_STR(r.category, "Category 9999", "future id category");

	/* Uncategorized 999999 on BLOCK -> BLOCK Uncategorized */
	static const char uncat_blk_json[] = "{\"Category\":[\"999999\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(uncat_blk_json, sizeof(uncat_blk_json) - 1u, &r), 0,
	         "999999 block parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "999999 block verdict");
	CHECK_STR(r.category, "Uncategorized", "999999 block category");
}

static void test_errors(void) {
	holt_filter_result r;

	static const char invalid_param[] = "{\"Category\":null,\"check_result\":\"INVALID_PARAM\"}";
	CHECK_EQ(holt_fp_interclass_parse_response(invalid_param, sizeof(invalid_param) - 1u, &r), -1,
	         "INVALID_PARAM must fail");

	static const char no_user[] = "{\"Category\":[\"NO_USER\"],\"check_result\":\"NO_USER\"}";
	CHECK_EQ(holt_fp_interclass_parse_response(no_user, sizeof(no_user) - 1u, &r), -1,
	         "NO_USER must fail");

	static const char db_dead[] = "{\"Category\":[\"DB_DEAD\"],\"check_result\":\"DB_DEAD\"}";
	CHECK_EQ(holt_fp_interclass_parse_response(db_dead, sizeof(db_dead) - 1u, &r), -1,
	         "DB_DEAD must fail");

	static const char malformed[] = "{\"Category\":[\"201\"";
	CHECK_EQ(holt_fp_interclass_parse_response(malformed, sizeof(malformed) - 1u, &r), -1,
	         "truncated JSON must fail");

	CHECK_EQ(holt_fp_interclass_parse_response(NULL, 0, &r), -1, "NULL body must fail");
	CHECK_EQ(holt_fp_interclass_parse_response("{}", 2, &r), -1, "empty JSON must fail");
}

int main(void) {
	test_live_fixtures();
	test_multi_category_and_edge_cases();
	test_errors();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d INTERCLASS CHECKS PASSED\n", g_checks);
	return 0;
}
