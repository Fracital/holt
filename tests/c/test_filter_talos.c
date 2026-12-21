/*
 * tests/c/test_filter_talos.c - Unit tests for Cisco Talos Intelligence probe.
 */
#include "test.h"
#include "filter_probe_talos.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_talos_parse(void) {
	holt_filter_result r;

	const char *porn = "{\"reputation\":{\"threat_level_id\":4,\"threat_level_mnemonic\":\"Favorable\",\"aup_cat\":[{\"name\":\"Pornography\",\"description\":\"Sexually explicit\"}],\"threat_cat\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_talos_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	const char *casino = "{\"reputation\":{\"threat_level_id\":4,\"threat_level_mnemonic\":\"Favorable\",\"aup_cat\":[{\"name\":\"Gambling\",\"description\":\"Casinos\"},{\"name\":\"Regional Restricted Sites (Italy)\",\"description\":\"IT\"}],\"threat_cat\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_talos_parse_response(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling");

	const char *ex = "{\"reputation\":{\"threat_level_id\":4,\"threat_level_mnemonic\":\"Favorable\",\"aup_cat\":[{\"name\":\"Reference\",\"description\":\"Reference\"}],\"threat_cat\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_talos_parse_response(ex, strlen(ex), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Reference");

	const char *unk = "{\"reputation\":{\"threat_level_id\":6,\"threat_level_mnemonic\":\"Unknown\",\"aup_cat\":[],\"threat_cat\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_talos_parse_response(unk, strlen(unk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);

	const char *bad = "{}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_talos_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_talos_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_talos_register(eng), 0);
	CHECK(holt_filter_find_vendor("talos") != NULL, "talos in catalog");
	const holt_filter_vendor_info *cisco = holt_filter_find_vendor("cisco");
	CHECK(cisco != NULL, "cisco in catalog");
	CHECK_STR(cisco->display_name, "OpenDNS FamilyShield");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_talos_parse);
	RUN_CASE(test_talos_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
