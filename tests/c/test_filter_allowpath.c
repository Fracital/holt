/*
 * tests/c/test_filter_allowpath.c - Unit tests for InterCLASS and Deledao allow/block/error paths.
 */
#include "filter_probe_deledao.h"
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

static void test_interclass_allowpath(void) {
	holt_filter_result r;

	/* Benign host (example.com live raw response) -> ALLOW, not Uncategorized/unknown */
	static const char ic_example[] = "{\"Category\":[],\"check_result\":\"PASS\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_example, sizeof(ic_example) - 1u, &r), 0,
	         "interclass example.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass example.com verdict");
	CHECK_STR(r.category, "Allowed", "interclass example.com category");

	/* Categorized benign host (google.com) -> ALLOW Portal Sites */
	static const char ic_google[] = "{\"Category\":[\"1002\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_google, sizeof(ic_google) - 1u, &r), 0,
	         "interclass google.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass google.com verdict");
	CHECK_STR(r.category, "Portal Sites", "interclass google.com category");

	/* Vendor explicit 999999 on PASS -> ALLOW Uncategorized */
	static const char ic_pass_999999[] = "{\"Category\":[\"999999\"],\"check_result\":\"PASS\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_pass_999999, sizeof(ic_pass_999999) - 1u, &r), 0,
	         "interclass 999999 PASS rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass 999999 PASS verdict");
	CHECK_STR(r.category, "Uncategorized", "interclass 999999 PASS category");

	/* Blocked host (porn.com live raw response) -> BLOCK Pornography */
	static const char ic_porn[] = "{\"Category\":[\"201\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_porn, sizeof(ic_porn) - 1u, &r), 0,
	         "interclass porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "interclass porn.com verdict");
	CHECK_STR(r.category, "Pornography", "interclass porn.com category");

	/* Empty body -> error, never BLOCK */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response("", 0, &r), -1, "interclass empty body rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass empty body must not BLOCK");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass empty body verdict ERROR");

	/* Malformed body -> error, never BLOCK */
	static const char ic_bad[] = "{\"Category\":[\"201\"";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response(ic_bad, sizeof(ic_bad) - 1u, &r), -1,
	         "interclass malformed rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass malformed must not BLOCK");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass malformed verdict ERROR");

	/* API error status -> error, never BLOCK */
	static const char ic_err[] = "{\"Category\":null,\"check_result\":\"SERVER_ERROR\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response(ic_err, sizeof(ic_err) - 1u, &r), -1,
	         "interclass SERVER_ERROR rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass SERVER_ERROR must not BLOCK");
}

static void test_deledao_allowpath(void) {
	holt_filter_result r;

	/* Benign host (example.com live raw response) -> ALLOW, not Uncategorized/unknown */
	static const char dl_example[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_example, sizeof(dl_example) - 1u, &r), 0,
	         "deledao example.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "deledao example.com verdict");
	CHECK_STR(r.category, "Allowed", "deledao example.com category");

	/* Categorized benign host (google.com live raw shape) -> ALLOW Search Engines and Portals */
	static const char dl_google[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"google.com\",\"Cats\":[30],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_google, sizeof(dl_google) - 1u, &r), 0,
	         "deledao google.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "deledao google.com verdict");
	CHECK_STR(r.category, "Search Engines and Portals", "deledao google.com category");

	/* Blocked host (porn.com live raw response) -> BLOCK Adult Content */
	static const char dl_porn[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"porn.com\",\"Cats\":[105],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_porn, sizeof(dl_porn) - 1u, &r), 0,
	         "deledao porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "deledao porn.com verdict");
	CHECK_STR(r.category, "Adult Content", "deledao porn.com category");

	/* Minimal fixture shape ({"Cats":[51]}) -> BLOCK Proxy and VPN Services */
	static const char dl_min[] = "{\"Cats\":[51]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_min, sizeof(dl_min) - 1u, &r), 0,
	         "deledao minimal fixture rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "deledao minimal fixture verdict");
	CHECK_STR(r.category, "Proxy and VPN Services", "deledao minimal fixture category");

	/* Multi-category with one blocked -> BLOCK */
	static const char dl_multi[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"mix.test\",\"Cats\":[21,105]}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_multi, sizeof(dl_multi) - 1u, &r), 0,
	         "deledao multi cat rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "deledao multi cat verdict");
	CHECK_STR(r.category, "Adult Content", "deledao multi cat category");

	/* Empty body -> error, never BLOCK */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response("", 0, &r), -1, "deledao empty body rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao empty body must not BLOCK");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao empty body verdict ERROR");

	/* Malformed body -> error, never BLOCK */
	static const char dl_bad[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Cats\":[105";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response(dl_bad, sizeof(dl_bad) - 1u, &r), -1,
	         "deledao malformed rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao malformed must not BLOCK");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao malformed verdict ERROR");

	/* Non-JSON / empty object -> error, never BLOCK */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response("{}", 2, &r), -1, "deledao empty JSON rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao empty JSON must not BLOCK");

	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response("not json", 8, &r), -1, "deledao garbage rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao garbage must not BLOCK");
}

int main(void) {
	test_interclass_allowpath();
	test_deledao_allowpath();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d ALLOWPATH CHECKS PASSED\n", g_checks);
	return 0;
}
