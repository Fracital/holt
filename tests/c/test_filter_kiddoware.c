/*
 * tests/c/test_filter_kiddoware.c - Unit tests for Kiddoware Safe Browser probe.
 */
#include "test.h"
#include "filter_probe_kiddoware.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_kiddoware_parse(void) {
	holt_filter_result r;

	const char *porn = "{\"url\":\"https://porn.com/\",\"domain\":\"porn.com\",\"sld\":\"porn.com\",\"rule\":\"personal_keywords\",\"category\":null,\"allowed\":0,\"keyword\":\"Porn\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_kiddoware_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	const char *casino = "{\"url\":\"https://casino.com/\",\"domain\":\"casino.com\",\"sld\":\"casino.com\",\"rule\":\"bb\",\"category\":\"gambling\",\"allowed\":0}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_kiddoware_parse_response(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling");

	/* A hit with no category and no keyword only has the internal rule code ("bb"),
	 * which is not a category: it must not become the label. */
	const char *raw = "{\"url\":\"https://raw.test/\",\"domain\":\"raw.test\",\"sld\":\"raw.test\",\"rule\":\"bb\",\"category\":null,\"allowed\":0}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_kiddoware_parse_response(raw, strlen(raw), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Uncategorized");

	const char *clean = "{\"url\":\"https://example.com/\",\"domain\":\"example.com\",\"sld\":\"example.com\",\"rule\":\"bb\",\"category\":\"general\",\"allowed\":1}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_kiddoware_parse_response(clean, strlen(clean), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "General");

	const char *bad = "{}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_kiddoware_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_kiddoware_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_kiddoware_register(eng), 0);
	CHECK(holt_filter_find_vendor("kiddoware") != NULL, "kiddoware in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_kiddoware_parse);
	RUN_CASE(test_kiddoware_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
