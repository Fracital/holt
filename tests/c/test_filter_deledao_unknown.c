/*
 * tests/c/test_filter_deledao_unknown.c - Regression tests for Deledao and InterCLASS
 * uncategorized/benign allow handling, adult/gambling block handling, error paths,
 * and report classification safety.
 */
#include "filter_probe_deledao.h"
#include "filter_probe_interclass.h"
#include "holt/filter_check.h"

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

static void test_deledao_cases(void) {
	holt_filter_result r;

	/* Uncategorized benign host (example.com live raw response): ALLOW, not block or unknown. */
	static const char dl_example[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_example, sizeof(dl_example) - 1u, &r), 0,
	         "deledao example.com rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao example.com must not block");
	CHECK(r.verdict != HOLT_VERDICT_UNKNOWN, "deledao example.com must not be unknown");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "deledao example.com verdict");
	CHECK_STR(r.category, "Allowed", "deledao example.com category");

	/* Categorized benign hosts (wikipedia.org, github.com with Paths sub-objects). */
	static const char dl_wiki[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"wikipedia.org\",\"Cats\":[22],"
	    "\"Exp\":\"1d\",\"Paths\":{\"en.wikipedia.org/wiki/Battleship_(game)\":[118]}}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_wiki, sizeof(dl_wiki) - 1u, &r), 0,
	         "deledao wikipedia.org rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "deledao wikipedia.org verdict");
	CHECK_STR(r.category, "Reference", "deledao wikipedia.org category");

	static const char dl_gh[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"github.com\",\"Cats\":[29],"
	    "\"Exp\":\"1d\",\"Paths\":{\"github.com/ggml-org/llama.cpp\":[53]}}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_gh, sizeof(dl_gh) - 1u, &r), 0,
	         "deledao github.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "deledao github.com verdict");
	CHECK_STR(r.category, "Information Technology", "deledao github.com category");

	/* Real adult category (porn.com live raw response): BLOCK Adult Content. */
	static const char dl_porn[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"porn.com\",\"Cats\":[105],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_porn, sizeof(dl_porn) - 1u, &r), 0,
	         "deledao porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "deledao porn.com verdict");
	CHECK_STR(r.category, "Adult Content", "deledao porn.com category");

	/* Gambling category (casino.com live raw response): BLOCK Gambling. */
	static const char dl_casino[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"casino.com\",\"Cats\":[109],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_deledao_parse_response(dl_casino, sizeof(dl_casino) - 1u, &r), 0,
	         "deledao casino.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "deledao casino.com verdict");
	CHECK_STR(r.category, "Gambling", "deledao casino.com category");

	/* Failed/error response is an error, not unknown and not block. */
	static const char dl_err[] = "{\"error\":\"unauthorized\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response(dl_err, sizeof(dl_err) - 1u, &r), -1,
	         "deledao error JSON rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao error JSON verdict");
	CHECK(r.verdict != HOLT_VERDICT_UNKNOWN, "deledao error JSON must not be unknown");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao error JSON must not block");

	static const char dl_trunc[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Cats\":[105";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response(dl_trunc, sizeof(dl_trunc) - 1u, &r), -1,
	         "deledao truncated JSON rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao truncated JSON verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao truncated JSON must not block");

	/* Empty body is an error, never a block or unknown. */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response("", 0, &r), -1, "deledao empty body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao empty body verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao empty body must not block");

	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_deledao_parse_response(NULL, 0, &r), -1, "deledao NULL body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "deledao NULL body verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "deledao NULL body must not block");
}

static void test_interclass_cases(void) {
	holt_filter_result r;

	/* Uncategorized benign host (example.com live raw response): ALLOW, not block or unknown. */
	static const char ic_example[] = "{\"Category\":[],\"check_result\":\"PASS\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_example, sizeof(ic_example) - 1u, &r), 0,
	         "interclass example.com rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass example.com must not block");
	CHECK(r.verdict != HOLT_VERDICT_UNKNOWN, "interclass example.com must not be unknown");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass example.com verdict");
	CHECK_STR(r.category, "Allowed", "interclass example.com category");

	/* Explicit 999999 Uncategorized on PASS: ALLOW, not unknown or block. */
	static const char ic_uncat_pass[] = "{\"Category\":[\"999999\"],\"check_result\":\"PASS\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_uncat_pass, sizeof(ic_uncat_pass) - 1u, &r), 0,
	         "interclass 999999 PASS rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass 999999 PASS verdict");
	CHECK_STR(r.category, "Uncategorized", "interclass 999999 PASS category");

	/* Categorized benign hosts (wikipedia.org, github.com live raw responses). */
	static const char ic_wiki[] = "{\"Category\":[\"905\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_wiki, sizeof(ic_wiki) - 1u, &r), 0,
	         "interclass wikipedia.org rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass wikipedia.org verdict");
	CHECK_STR(r.category, "Encyclopedia", "interclass wikipedia.org category");

	static const char ic_gh[] = "{\"Category\":[\"910\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_gh, sizeof(ic_gh) - 1u, &r), 0,
	         "interclass github.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "interclass github.com verdict");
	CHECK_STR(r.category, "Cloud Storage", "interclass github.com category");

	/* Real adult category (porn.com live raw response): BLOCK Pornography. */
	static const char ic_porn[] = "{\"Category\":[\"201\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_porn, sizeof(ic_porn) - 1u, &r), 0,
	         "interclass porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "interclass porn.com verdict");
	CHECK_STR(r.category, "Pornography", "interclass porn.com category");

	/* Gambling category (casino.com live raw response): BLOCK Gambling. */
	static const char ic_casino[] = "{\"Category\":[\"601\"],\"check_result\":\"BLOCK\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_interclass_parse_response(ic_casino, sizeof(ic_casino) - 1u, &r), 0,
	         "interclass casino.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "interclass casino.com verdict");
	CHECK_STR(r.category, "Gambling", "interclass casino.com category");

	/* Failed/error API response is an error, not unknown and not block. */
	static const char ic_err[] = "{\"Category\":null,\"check_result\":\"SERVER_ERROR\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response(ic_err, sizeof(ic_err) - 1u, &r), -1,
	         "interclass SERVER_ERROR rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass SERVER_ERROR verdict");
	CHECK(r.verdict != HOLT_VERDICT_UNKNOWN, "interclass SERVER_ERROR must not be unknown");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass SERVER_ERROR must not block");

	static const char ic_bad[] = "{\"Category\":[\"201\"";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response(ic_bad, sizeof(ic_bad) - 1u, &r), -1,
	         "interclass truncated JSON rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass truncated JSON verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass truncated JSON must not block");

	/* Empty body is an error, never a block or unknown. */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response("", 0, &r), -1, "interclass empty body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass empty body verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass empty body must not block");

	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_interclass_parse_response(NULL, 0, &r), -1, "interclass NULL body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "interclass NULL body verdict");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "interclass NULL body must not block");
}

static void test_classify_report_safety(void) {
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	rep.result_count = 2;

	rep.results[0].vendor = HOLT_FV_DELEDAO;
	rep.results[0].verdict = HOLT_VERDICT_ALLOW;
	snprintf(rep.results[0].category, sizeof(rep.results[0].category), "Allowed");

	rep.results[1].vendor = HOLT_FV_INTERCLASS;
	rep.results[1].verdict = HOLT_VERDICT_ALLOW;
	snprintf(rep.results[1].category, sizeof(rep.results[1].category), "Allowed");

	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.blocked_count, 0u, "classify Allowed blocked_count");
	CHECK_EQ(rep.total_count, 2u, "classify Allowed total_count");
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN, "classify Allowed green");

	/* Verify Uncategorized with ALLOW also stays green and counted. */
	snprintf(rep.results[1].category, sizeof(rep.results[1].category), "Uncategorized");
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.blocked_count, 0u, "classify Uncategorized ALLOW blocked_count");
	CHECK_EQ(rep.total_count, 2u, "classify Uncategorized ALLOW total_count");
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN, "classify Uncategorized ALLOW green");
}

int main(void) {
	test_deledao_cases();
	test_interclass_cases();
	test_classify_report_safety();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d DELEDAO/INTERCLASS UNKNOWN-FIX CHECKS PASSED\n", g_checks);
	return 0;
}
