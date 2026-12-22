/*
 * tests/c/test_filter_vionika.c - Unit tests for Vionika Web Filter probe.
 * Network-free: exercises 66-entry category table, parser, and registration.
 */
#include "test.h"
#include "filter_probe_vionika.h"
#include "holt/filter_check.h"

#include <string.h>

static void test_vionika_table_and_parse(void) {
	CHECK_EQ(holt_fp_vionika_cat_count(), 66);
	CHECK_STR(holt_fp_vionika_cat_name(1), "Video & Streaming");
	CHECK_STR(holt_fp_vionika_cat_name(11), "Education");
	CHECK_STR(holt_fp_vionika_cat_name(1003), "Finance & Banking");
	CHECK_STR(holt_fp_vionika_cat_name(1005), "Computers & Internet");
	CHECK_STR(holt_fp_vionika_cat_name(1007), "Shopping");
	CHECK_STR(holt_fp_vionika_cat_name(1029), "Reference");
	CHECK_STR(holt_fp_vionika_cat_name(1042), "Sports");
	CHECK_STR(holt_fp_vionika_cat_name(1060), "Music & Audio");
	CHECK_STR(holt_fp_vionika_cat_name(1061), "Government");
	CHECK_STR(holt_fp_vionika_cat_name(1063), "News & Media");
	CHECK_STR(holt_fp_vionika_cat_name(10010), "Uncategorized");
	CHECK_STR(holt_fp_vionika_cat_name(10002), "Prone to Bad Content");
	CHECK_STR(holt_fp_vionika_cat_name(1011), "Pornography");
	CHECK_STR(holt_fp_vionika_cat_name(1027), "Gambling");
	CHECK_STR(holt_fp_vionika_cat_name(1056), "Malware Sites");
	CHECK(holt_fp_vionika_cat_name(99999) == NULL, "99999 is unnamed");

	CHECK_EQ(holt_fp_vionika_is_prohibited(10002), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(1011), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(1062), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(10007), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(1031), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(1058), 1);
	CHECK_EQ(holt_fp_vionika_is_prohibited(1056), 1); /* Malware Sites */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1057), 1); /* Phishing & Other Frauds */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1067), 1); /* Bot Nets */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1071), 1); /* Spam URLs */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1059), 1); /* Spyware & Adware */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1049), 1); /* Keyloggers & Monitoring */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1027), 1); /* Gambling */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1010), 1); /* Drugs */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1036), 1); /* Weapons */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1046), 1); /* Hate & Racism */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1048), 1); /* Violence & Suicide */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1064), 1); /* Illegal */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1033), 1); /* Hacking */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1068), 0); /* Abortion not auto-blocked */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1019), 0); /* Sex Education not auto-blocked */
	CHECK_EQ(holt_fp_vionika_is_prohibited(1005), 0);

	holt_filter_result r;

	/* malware.wicar.org -> [1056] -> BLOCK, "Malware Sites" (exact live body) */
	const char *mal = "{\"resultCode\":0,\"categories\":[1056]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malware Sites");

	/* porn.com -> [10002] -> BLOCK, "Prone to Bad Content" */
	const char *porn = "{\"resultCode\":0,\"categories\":[10002]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Prone to Bad Content");

	/* casino.com -> [1011,1027,1056] -> BLOCK with decisive first prohibited category */
	const char *casino = "{\"resultCode\":0,\"categories\":[1011,1027,1056]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	/* example.com -> [1005] -> ALLOW with mapped category name */
	const char *clean = "{\"resultCode\":0,\"categories\":[1005]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Computers & Internet");

	/* Unmapped ID falls back to labeled format (never bare integer) */
	const char *unnamed = "{\"resultCode\":0,\"categories\":[99999]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(unnamed, strlen(unnamed), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Vionika category 99999");

	/* resultCode -10 (bad key) and -15 (missing key) -> ERROR */
	const char *badkey = "{\"resultCode\":-10,\"categories\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(badkey, strlen(badkey), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
	CHECK(strstr(r.category, "bad key") != NULL, "bad key message");

	const char *nokey = "{\"resultCode\":-15,\"categories\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_vionika_parse_response(nokey, strlen(nokey), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
	CHECK(strstr(r.category, "missing key") != NULL, "missing key message");
}

static void test_vionika_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_vionika_register(eng), 0);
	CHECK(holt_filter_find_vendor("vionika") != NULL, "vionika in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_vionika_table_and_parse);
	RUN_CASE(test_vionika_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
