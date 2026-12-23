/*
 * tests/c/test_filter_secondary_fallback.c - Contract test for secondary lane fallback:
 *   1. Configured primary returning BLOCK is never overridden by secondary; source names primary.
 *   2a. Configured primary returning ALLOW is overridden when the local secondary blocklist HITS (BLOCK);
 *       source names the secondary slug.
 *   2b. Configured primary returning ALLOW is NOT overridden when the local secondary misses (ALLOW);
 *       source keeps naming primary.
 *   3. Configured primary returning ERROR is never masked by secondary; source names primary.
 *   4. Configured primary returning UNKNOWN falls back to secondary; source names secondary slug.
 *   5. Unconfigured (dark) primary falls back to secondary; source names secondary slug.
 */
#include "filter_probe_netsupport.h"
#include "holt/filter_check.h"
#include "holt/filter_creds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

typedef struct {
	int verdict;
	const char *category;
} mock_primary_cfg;

static int mock_primary_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)vendor;
	(void)canonical_url;
	(void)host;
	const mock_primary_cfg *cfg = (const mock_primary_cfg *)ud;
	out->verdict = cfg->verdict;
	snprintf(out->category, sizeof(out->category), "%s", cfg->category);
	snprintf(out->source, sizeof(out->source), "primary-mock");
	return 0;
}

int main(void) {
	char ctiru_path[128];
	snprintf(ctiru_path, sizeof(ctiru_path), "/tmp/holt_sec_fb_%d.txt", (int)getpid());
	FILE *fp = fopen(ctiru_path, "wb");
	CHECK(fp != NULL, "create temp CTIRU list");
	if (fp) {
		fprintf(fp, "URL/keyword\nhttps://ctiru-bad.example\n");
		fclose(fp);
	}

	unsetenv("HOLT_NETSUPPORT_ACCOUNT_ID");
	unsetenv("HOLT_NETSUPPORT_DEVICE_ID");
	setenv("HOLT_CREDENTIALS_FILE", "/tmp/holt_nonexistent_sec_fb.env", 1);
	setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, ctiru_path, 1);
	holt_cred_clear();
	holt_fp_netsupport_ctiru_reset();

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "create filter engine");
	if (eng) {
		CHECK(holt_fp_netsupport_ctiru_register(eng) == 0, "register netsupport_ctiru");

		holt_filter_req req;
		holt_filter_report rep;

		/* Case 1: Configured primary returning BLOCK is never overridden (even on clean URL). */
		mock_primary_cfg cfg_block = { HOLT_VERDICT_BLOCK, "Primary Policy Block" };
		holt_filter_provider_ops ops = {
			.name = "primary-mock",
			.auth = "none",
			.check = mock_primary_check,
			.destroy = NULL,
		};
		CHECK(holt_filter_register_provider(eng, "netsupport", &ops, &cfg_block) == 0,
		      "register primary BLOCK mock");
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://clean.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK &&
		      strcmp(rep.results[0].source, "primary-mock") == 0,
		      "primary BLOCK is not overridden by secondary and keeps primary source");

		/* Case 2a: Configured primary returning ALLOW IS overridden by a local CTIRU BLOCK hit. */
		mock_primary_cfg cfg_allow = { HOLT_VERDICT_ALLOW, "Primary Policy Allow" };
		CHECK(holt_filter_register_provider(eng, "netsupport", &ops, &cfg_allow) == 0,
		      "register primary ALLOW mock");
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://ctiru-bad.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK &&
		      strcmp(rep.results[0].source, "netsupport_ctiru") == 0,
		      "local blocklist HIT overrides primary ALLOW and names secondary source");

		/* Case 2b: Configured primary returning ALLOW is preserved when local CTIRU misses. */
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://clean.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_ALLOW &&
		      strcmp(rep.results[0].source, "primary-mock") == 0,
		      "local miss preserves primary ALLOW and keeps primary source");

		/* Case 3: Configured primary returning ERROR is never masked by secondary. */
		mock_primary_cfg cfg_err = { HOLT_VERDICT_ERROR, "Probe error: primary failed" };
		CHECK(holt_filter_register_provider(eng, "netsupport", &ops, &cfg_err) == 0,
		      "register primary ERROR mock");
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://ctiru-bad.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_ERROR &&
		      strcmp(rep.results[0].source, "primary-mock") == 0,
		      "primary ERROR is not masked by secondary and keeps primary source");

		/* Case 4: Configured primary returning UNKNOWN falls back to secondary with secondary source. */
		mock_primary_cfg cfg_unk = { HOLT_VERDICT_UNKNOWN, "Uncategorized" };
		CHECK(holt_filter_register_provider(eng, "netsupport", &ops, &cfg_unk) == 0,
		      "register primary UNKNOWN mock");
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://ctiru-bad.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK &&
		      strcmp(rep.results[0].source, "netsupport_ctiru") == 0,
		      "primary UNKNOWN falls back to netsupport_ctiru with source=netsupport_ctiru");

		/* Case 5: Unconfigured (dark) primary falls back to secondary with secondary source. */
		CHECK(holt_filter_unregister_provider(eng, "netsupport") == 0,
		      "unregister primary netsupport");
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://ctiru-bad.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK &&
		      strcmp(rep.results[0].source, "netsupport_ctiru") == 0,
		      "dark primary falls back to netsupport_ctiru with source=netsupport_ctiru");

		holt_filter_engine_free(eng);
	}

	unsetenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
	unsetenv("HOLT_CREDENTIALS_FILE");
	unlink(ctiru_path);

	printf("test_filter_secondary_fallback: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
