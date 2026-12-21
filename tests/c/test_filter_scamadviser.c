/*
 * tests/c/test_filter_scamadviser.c - Unit tests for ScamAdviser trust-score probe.
 */
#include "test.h"
#include "filter_probe_scamadviser.h"
#include "holt/filter_check.h"
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

static void test_scamadviser_url_and_parse(void) {
	char url[512];
	CHECK_EQ(holt_fp_scamadviser_build_url("example.com", url, sizeof(url)), 0);
	CHECK_STR(url, "https://www.scamadviser.com/check-website/example.com");

	holt_filter_result r;

	const char *red_json = "<script>window.__DATA={\"trustScoreColor\":\"red\"};</script>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(red_json, strlen(red_json), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Low Trust (Red)");

	const char *red_html = "<div data-page=\"{&quot;trustScoreColor&quot;:&quot;red&quot;}\"></div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(red_html, strlen(red_html), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Low Trust (Red)");

	const char *red_esc = "<script>var s = \"{\\\"trustScoreColor\\\":\\\"red\\\"}\";</script>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(red_esc, strlen(red_esc), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Low Trust (Red)");

	const char *yellow = "{\"trustScoreColor\":\"yellow\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(yellow, strlen(yellow), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Medium Trust (Yellow)");

	const char *green = "{\"trustScoreColor\":\"green\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(green, strlen(green), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "High Trust (Green)");

	const char *unscored = "<!DOCTYPE html><html><body>No score yet</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(unscored, strlen(unscored), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unscored");

	const char *bad = "not html at all";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response(bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_scamadviser_parse_response("", 0, &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_scamadviser_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	int rc = holt_fp_scamadviser_register(eng);
	CHECK(rc == 0 || rc == 1, "register returns 0 (curl) or 1 (no curl)");
	holt_filter_engine_free(eng);
}

static _Atomic int g_low_prio_called = 0;

static int slow_normal_probe(void *ud, const holt_filter_vendor_info *info,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud; (void)info; (void)canonical_url; (void)host;
	usleep(1600000); /* 1.6s: exceeds 1500ms low-priority budget */
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Clean");
	snprintf(out->source, sizeof(out->source), "slow-normal");
	return 0;
}

static int mock_low_prio_scamadviser(void *ud, const holt_filter_vendor_info *info,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out) {
	(void)ud; (void)info; (void)canonical_url; (void)host;
	atomic_fetch_add(&g_low_prio_called, 1);
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "High Trust (Green)");
	snprintf(out->source, sizeof(out->source), "scamadviser-trust");
	return 0;
}

static void test_scamadviser_deprioritized_in_batch(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	holt_filter_set_parallel(eng, 1);

	/* Fill 32 normal-priority slots with slow probes so all workers are busy
	 * past the 1500ms low-priority budget before scamadviser is picked up. */
	size_t vcount = 0;
	const holt_filter_vendor_info *list = holt_filter_vendors(&vcount);
	holt_filter_provider_ops norm_ops = {
		.name = "slow-normal",
		.auth = "none",
		.check = slow_normal_probe,
		.destroy = NULL,
	};
	size_t registered_norm = 0;
	for (size_t i = 0; i < vcount && registered_norm < 33; i++) {
		if (strcmp(list[i].slug, "scamadviser") == 0) continue;
		CHECK_EQ(holt_filter_register_provider(eng, list[i].slug, &norm_ops, NULL), 0);
		registered_norm++;
	}

	atomic_store(&g_low_prio_called, 0);
	holt_filter_provider_ops low_ops = {
		.name = HOLT_SCAMADVISER_SOURCE,
		.auth = "none",
		.check = mock_low_prio_scamadviser,
		.destroy = NULL,
	};
	CHECK_EQ(holt_filter_register_provider(eng, HOLT_SCAMADVISER_SLUG, &low_ops, NULL), 0);

	holt_filter_req req = { .url = "example.com", .vendor_slug = "all", .nocache = 1 };
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);

	int found_sa = 0;
	for (size_t i = 0; i < rep.result_count; i++) {
		if (strcmp(rep.results[i].slug, "scamadviser") == 0) {
			found_sa = 1;
			CHECK_EQ(rep.results[i].verdict, HOLT_VERDICT_ERROR);
			CHECK(strstr(rep.results[i].category, "deferred") != NULL,
			      "scamadviser deferred when batch exceeds low-priority budget");
		}
	}
	CHECK(found_sa == 1, "scamadviser result present");
	CHECK_EQ(atomic_load(&g_low_prio_called), 0);

	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_scamadviser_url_and_parse);
	RUN_CASE(test_scamadviser_register);
	RUN_CASE(test_scamadviser_deprioritized_in_batch);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
