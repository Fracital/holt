/*
 * tests/c/test_filter_netsupport_bugfix.c - Regression test for NetSupport:
 *   - WEB0001 (500 on non-32-byte AccountID) rejected as HOLT_VERDICT_ERROR
 *   - INPUT_DATA_INVALID (400 on invalid 32-byte AccountID) rejected as HOLT_VERDICT_ERROR
 *   - Valid getInternetRestrictionsConfig JSON parsed accurately
 *   - Secondary netsupport_ctiru lane runs when primary netsupport is unconfigured
 *     and sets out->source to "netsupport_ctiru"
 */
#include "filter_probe_netsupport.h"
#include "filter_probe_secondtenant.h"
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

int main(void) {
	holt_filter_result out;

	/* 1. WEB0001 error body (even inside HTTP 200 or 500) must return ERROR, never hit/allow. */
	const char *web0001 = "WEB0001";
	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netsupport_eval_ir_config(web0001, strlen(web0001),
	                                        "https://example.com/", &out) != 0 &&
	      out.verdict == HOLT_VERDICT_ERROR &&
	      strstr(out.category, "WEB0001") != NULL,
	      "WEB0001 rejected as HOLT_VERDICT_ERROR");

	/* 2. INPUT_DATA_INVALID error body (400) must return ERROR. */
	const char *invalid_body = "{\"error\":\"INPUT_DATA_INVALID\"}";
	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netsupport_eval_ir_config(invalid_body, strlen(invalid_body),
	                                        "https://example.com/", &out) != 0 &&
	      out.verdict == HOLT_VERDICT_ERROR &&
	      strstr(out.category, "INPUT_DATA_INVALID") != NULL,
	      "INPUT_DATA_INVALID rejected as HOLT_VERDICT_ERROR");

	/* 3. Valid getInternetRestrictionsConfig payload parses block/allow cleanly. */
	const char *good_body =
		"{\"internetRestrictionsEnabled\":true,\"whitelistedUrls\":\"school.edu\","
		"\"websites\":[{\"websiteURL\":\"blocked.example\",\"status\":\"Restricted\",\"friendlyName\":\"Games\"}]}";
	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netsupport_eval_ir_config(good_body, strlen(good_body),
	                                        "https://blocked.example/play", &out) == 0 &&
	      out.verdict == HOLT_VERDICT_BLOCK,
	      "valid NetSupport IR config blocks matching websiteURL");

	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netsupport_eval_ir_config(good_body, strlen(good_body),
	                                        "https://portal.school.edu/", &out) == 0 &&
	      out.verdict == HOLT_VERDICT_ALLOW,
	      "valid NetSupport IR config allows whitelistedUrls");

	/* 4. Secondary netsupport_ctiru fallback runs when primary netsupport is dark
	 *    and sets out->source to "netsupport_ctiru". */
	char ctiru_path[128];
	snprintf(ctiru_path, sizeof(ctiru_path), "/tmp/holt_ns_ctiru_%d.txt", (int)getpid());
	FILE *fp = fopen(ctiru_path, "wb");
	CHECK(fp != NULL, "create temp UTF-8 CTIRU list");
	if (fp) {
		fprintf(fp, "URL/keyword\nhttps://ctiru-bad.example\n");
		fclose(fp);
	}
	unsetenv("HOLT_NETSUPPORT_ACCOUNT_ID");
	unsetenv("HOLT_NETSUPPORT_DEVICE_ID");
	setenv("HOLT_CREDENTIALS_FILE", "/tmp/holt_nonexistent_ns_cred.env", 1);
	setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, ctiru_path, 1);
	holt_cred_clear();

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "create filter engine");
	if (eng) {
		(void)holt_filter_install_live_probes(eng);
		holt_filter_req req;
		memset(&req, 0, sizeof(req));
		req.url = "https://ctiru-bad.example/";
		req.vendor_slug = "netsupport";
		req.nocache = 1;
		holt_filter_report rep;
		memset(&rep, 0, sizeof(rep));
		CHECK(holt_filter_check(eng, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK &&
		      strcmp(rep.results[0].source, "netsupport_ctiru") == 0,
		      "dark netsupport primary falls back to netsupport_ctiru with source=netsupport_ctiru");
		holt_filter_engine_free(eng);
	}

	unsetenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
	unsetenv("HOLT_CREDENTIALS_FILE");
	unlink(ctiru_path);

	printf("test_filter_netsupport_bugfix: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
