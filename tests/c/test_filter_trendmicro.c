/*
 * tests/c/test_filter_trendmicro.c - Unit tests for Trend Micro Site Safety Center probe.
 */
#include "test.h"
#include "filter_probe_trendmicro.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_trendmicro_parse(void) {
	holt_filter_result r;

	const char *porn = "<div class=\"labeltitleresult\">Safe</div><div class=\"labeltitlesmallresult\">Adult / Mature Content</div><div class=\"labeltitlesmallresult\">Pornography</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult / Mature Content");

	const char *casino = "<div class=\"labeltitleresult\">Safe</div><div class=\"labeltitlesmallresult\">Gambling</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(casino, strlen(casino), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling");

	const char *ex = "<div class=\"labeltitleresult\">Safe</div><div class=\"labeltitlesmallresult\">Computers / Internet</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(ex, strlen(ex), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Computers / Internet");

	const char *mal = "<div class=\"labeltitleresult\">Dangerous</div><div class=\"labeltitlesmallresult\">Disease Vector</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(mal, strlen(mal), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Disease Vector");

	/* Untested + Newly Observed Domain must be UNKNOWN, never BLOCK. */
	const char *nx = "<div class=\"labeltitleresult\">Untested</div><div class=\"labeltitlesmallresult\">Newly Observed Domain</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(nx, strlen(nx), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Newly Observed Domain");

	const char *bad = "<html>no result</html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_trendmicro_parse_html(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_trendmicro_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_trendmicro_register(eng), 0);
	CHECK(holt_filter_find_vendor("trendmicro") != NULL, "trendmicro in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_trendmicro_parse);
	RUN_CASE(test_trendmicro_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
