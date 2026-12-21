/*
 * tests/c/test_filter_symantec.c - Unit tests for the Norton Safe Web probe.
 *
 * The Norton category space is numeric too, and the table had gaps, so a
 * category id with no name shipped as "Category 59" on ebay.com.
 */
#include "test.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <string.h>

static void test_symantec_rating_verdicts(void) {
	holt_filter_result r;

	/* A bad rating is a block whatever the categories say. */
	const char *bad = "{\"id\":1,\"url\":\"x\",\"rating\":\"b\",\"categories\":[0]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(bad, strlen(bad), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malicious / Unsafe");

	/* A warning rating is a warning. */
	const char *warn = "{\"id\":1,\"url\":\"x\",\"rating\":\"w\",\"categories\":[0]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(warn, strlen(warn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Caution");
}

static void test_symantec_named_categories(void) {
	holt_filter_result r;

	/* 49 is Reference, wikipedia.org comes back as [49]. */
	const char *reference = "{\"id\":1,\"url\":\"x\",\"rating\":\"g\",\"categories\":[49]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(reference, strlen(reference), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Reference");

	/* 55 is Social Networking, facebook.com comes back as [55]. */
	const char *social = "{\"id\":1,\"url\":\"x\",\"rating\":\"g\",\"categories\":[55]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(social, strlen(social), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Social Networking");
}

static void test_symantec_unknown_category_is_not_a_bare_number(void) {
	holt_filter_result r;

	/*
	 * 59 is Auctions, which is what ebay.com and liveauctioneers.com come
	 * back as. Before the table was filled in the answer was "Category 59".
	 */
	const char *auction = "{\"id\":444,\"url\":\"ebay.com\",\"rating\":\"g\",\"categories\":[59]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(auction, strlen(auction), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Auctions");

	/* 45 is Jobs / Careers, indeed.com and monster.com come back as [45]. */
	const char *jobs = "{\"id\":1,\"url\":\"x\",\"rating\":\"g\",\"categories\":[45]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(jobs, strlen(jobs), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Jobs / Careers");

	/* 66 is Travel, expedia.com and kayak.com come back as [66]. */
	const char *travel = "{\"id\":1,\"url\":\"x\",\"rating\":\"g\",\"categories\":[66]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(travel, strlen(travel), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Travel");
}

static void test_symantec_uncategorized(void) {
	holt_filter_result r;

	/* An empty category list is unrated, not a block. */
	const char *empty = "{\"id\":1,\"url\":\"x\",\"rating\":\"g\",\"categories\":[0]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_symantec_parse_response(empty, strlen(empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");
}

int main(void) {
	RUN_CASE(test_symantec_rating_verdicts);
	RUN_CASE(test_symantec_named_categories);
	RUN_CASE(test_symantec_unknown_category_is_not_a_bare_number);
	RUN_CASE(test_symantec_uncategorized);
	printf("PASS test_filter_symantec (%d checks)\n", g_checks);
	return 0;
}
