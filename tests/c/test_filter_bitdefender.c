/*
 * tests/c/test_filter_bitdefender.c - Unit tests for Bitdefender TrafficLight probe.
 * Network-free: exercises holt_fp_bitdefender_parse_response and registration.
 */
#include "test.h"
#include "filter_probe_bitdefender.h"
#include "holt/filter_check.h"

#include <string.h>

static void test_bitdefender_parse_verdicts(void) {
	holt_filter_result r;

	/* Pornography -> BLOCK with exact vendor string "porn". */
	const char *porn = "{\"status_code\":0,\"status_message\":\"not found\",\"domain_grey\":false,\"categories\":[\"porn\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	/* Multi-category gambling -> BLOCK with exact strings joined. */
	const char *casino = "{\"status_code\":0,\"status_message\":\"not found\",\"domain_grey\":false,\"categories\":[\"gambling\",\"games\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling, Games");

	/* Clean domain -> ALLOW with exact vendor string "computersandsoftware". */
	const char *clean = "{\"status_code\":0,\"status_message\":\"not found\",\"domain_grey\":false,\"categories\":[\"computersandsoftware\"],\"exp\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Computers & Software");

	/* Grey-market domain (github.com shape) -> BLOCK even when category is benign. */
	const char *grey = "{\"status_code\":0,\"status_message\":\"not found\",\"domain_grey\":true,\"categories\":[\"computersandsoftware\"],\"exp\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(grey, strlen(grey), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Computers & Software");

	/* Empty categories + domain_grey false -> UNKNOWN. */
	const char *empty = "{\"status_code\":0,\"status_message\":\"not found\",\"domain_grey\":false,\"categories\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(empty, strlen(empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);

	/* Positive threat finding (live malware.wicar.org body): status_code 1 -> BLOCK "malware". */
	const char *mal = "{\"status_code\":1,\"status_message\":\"malware\",\"domain_grey\":true,\"categories\":[\"misc\"],\"exp\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malware");

	/* Negative status_code -> ERROR. */
	const char *err = "{\"status_code\":-1,\"status_message\":\"error\",\"domain_grey\":false,\"categories\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(err, strlen(err), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	/* Malformed JSON -> ERROR. */
	const char *bad = "not json";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_bitdefender_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_bitdefender_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_bitdefender_register(eng), 0);
	CHECK(holt_filter_find_vendor("bitdefender") != NULL, "bitdefender in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_bitdefender_parse_verdicts);
	RUN_CASE(test_bitdefender_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
