/*
 * tests/c/test_filter_blockp.c - Unit tests for BlockP URL classification probe.
 * Network-free: exercises holt_fp_blockp_parse_response and registration.
 */
#include "test.h"
#include "filter_probe_blockp.h"
#include "holt/filter_check.h"

#include <string.h>

static void test_blockp_parse_verdicts(void) {
	holt_filter_result r;

	/* porn.com -> BLOCK, Pornography */
	const char *porn =
	    "{\"success\":true,\"data\":{\"domain\":\"porn.com\",\"status\":\"ready\","
	    "\"category\":[\"Pornography\"],\"group\":\"Adult\",\"confidence_level\":\"high\","
	    "\"rating\":{\"language\":false,\"violence\":false,\"nudity\":true,\"adult\":true,"
	    "\"value\":\"R & NSFW\"},\"summary\":null,\"source\":\"blockp\"},\"meta\":{}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blockp_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography (R & NSFW)");

	/* casino.com -> BLOCK via Gambling group, exact "Casino & Betting" */
	const char *casino =
	    "{\"success\":true,\"data\":{\"domain\":\"casino.com\",\"status\":\"ready\","
	    "\"category\":[\"Casino & Betting\"],\"group\":\"Gambling\",\"confidence_level\":\"high\","
	    "\"rating\":{\"language\":false,\"violence\":false,\"nudity\":false,\"adult\":false,"
	    "\"value\":\"PG\"},\"summary\":null,\"source\":\"ut1\"},\"meta\":{}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blockp_parse_response(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Casino & Betting (PG)");

	/* example.com -> ALLOW, Other */
	const char *clean =
	    "{\"success\":true,\"data\":{\"domain\":\"example.com\",\"status\":\"ready\","
	    "\"category\":[\"Other\"],\"group\":\"Other\",\"confidence_level\":\"high\","
	    "\"rating\":{\"language\":false,\"violence\":false,\"nudity\":false,\"adult\":false,"
	    "\"value\":\"PG\"},\"summary\":null,\"source\":\"ai\"},\"meta\":{}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blockp_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Other");

	/* success:false -> ERROR */
	const char *fail = "{\"success\":false,\"error\":\"unauthorized\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blockp_parse_response(fail, strlen(fail), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_blockp_group_words(void) {
	/* The vendor names a proxy group "Proxy & VPN", which an exact match on "Proxy"
	 * misses, so the proxy group has to block. */
	CHECK(holt_fp_blockp_group_is_blocked("Proxy & VPN"), "Proxy & VPN blocks");
	CHECK(holt_fp_blockp_group_is_blocked("Proxy"), "Proxy blocks");
	CHECK(holt_fp_blockp_group_is_blocked("VPN"), "VPN blocks");
	CHECK(holt_fp_blockp_group_is_blocked("Adult"), "Adult blocks");
	CHECK(holt_fp_blockp_group_is_blocked("Gambling"), "Gambling blocks");
	/* A group that carries no blocked word stays allowed. */
	CHECK(!holt_fp_blockp_group_is_blocked("Other"), "Other allowed");
	CHECK(!holt_fp_blockp_group_is_blocked("Business"), "Business allowed");
	CHECK(!holt_fp_blockp_group_is_blocked(""), "empty allowed");
	CHECK(!holt_fp_blockp_group_is_blocked(NULL), "null allowed");
}

static void test_blockp_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_blockp_register(eng), 0);
	CHECK(holt_filter_find_vendor("blockp") != NULL, "blockp in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_blockp_parse_verdicts);
	RUN_CASE(test_blockp_group_words);
	RUN_CASE(test_blockp_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
