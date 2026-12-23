/*
 * tests/c/test_filter_creds.c - Unit tests for HOLT_CREDENTIALS_FILE loader
 * and precedence over/under process environment variables.
 */
#include "holt/filter_check.h"
#include "holt/filter_creds.h"
#include "filter_probe_akamai_sia.h"
#include "filter_probe_forcepoint.h"
#include "filter_probe_netspark.h"

#include <pthread.h>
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
	char tmp_path[128];
	snprintf(tmp_path, sizeof(tmp_path), "/tmp/holt_creds_test_%d.env", (int)getpid());
	unlink(tmp_path);

	/* Ensure target env vars are unset initially. */
	unsetenv("HOLT_FORCEPOINT_API_KEY");
	unsetenv("HOLT_FORCEPOINT_ENDPOINT");
	unsetenv("HOLT_FORCEPOINT_FEED_URL");
	unsetenv("HOLT_AKAMAI_SIA_HOST");
	unsetenv("HOLT_AKAMAI_SIA_TOKEN");
	unsetenv("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	unsetenv("HOLT_NETSPARK_API_KEY");
	unsetenv("HOLT_NETSPARK_TOKEN");
	setenv(HOLT_CREDENTIALS_FILE_ENV, "/tmp/holt_nonexistent_creds_file.env", 1);
	holt_cred_clear();

	CHECK(holt_cred_get("HOLT_FORCEPOINT_API_KEY") == NULL,
	      "unset env and missing file returns NULL");
	CHECK(holt_fp_forcepoint_is_configured() == 0,
	      "forcepoint unconfigured without env or file");
	CHECK(holt_fp_akamai_sia_is_configured() == 0,
	      "akamai-sia unconfigured without env or file");
	CHECK(holt_fp_netspark_is_configured() == 0,
	      "netspark unconfigured without env or file");

	/* Write temporary credentials file with comments, export prefix, and quotes. */
	FILE *fp = fopen(tmp_path, "w");
	CHECK(fp != NULL, "create temp credentials file");
	if (fp) {
		fprintf(fp, "# Holt test credentials\n");
		fprintf(fp, "\n");
		fprintf(fp, "HOLT_FORCEPOINT_API_KEY=\"file-fp-key-123\"\n");
		fprintf(fp, "HOLT_FORCEPOINT_ENDPOINT=https://fp.example/check\n");
		fprintf(fp, "export HOLT_AKAMAI_SIA_HOST='sia.example'\n");
		fprintf(fp, "HOLT_AKAMAI_SIA_TOKEN=file-sia-tok\n");
		fprintf(fp, "HOLT_AKAMAI_SIA_CLIENT_SECRET=file-sia-sec\n");
		fprintf(fp, "HOLT_NETSPARK_API_KEY=file-ns-key\n");
		fclose(fp);
	}

	setenv(HOLT_CREDENTIALS_FILE_ENV, tmp_path, 1);
	holt_cred_reload();

	const char *fp_key = holt_cred_get("HOLT_FORCEPOINT_API_KEY");
	CHECK(fp_key != NULL && strcmp(fp_key, "file-fp-key-123") == 0,
	      "reads double-quoted value from credentials file when env is unset");
	const char *sia_host = holt_cred_get("HOLT_AKAMAI_SIA_HOST");
	CHECK(sia_host != NULL && strcmp(sia_host, "sia.example") == 0,
	      "reads export + single-quoted value from credentials file");
	CHECK(holt_fp_forcepoint_is_configured() == 1,
	      "forcepoint probe reports configured from credentials file");
	CHECK(holt_fp_akamai_sia_is_configured() == 1,
	      "akamai-sia probe reports configured from credentials file");
	CHECK(holt_fp_netspark_is_configured() == 1,
	      "netspark probe reports configured from credentials file");

	/* Process environment must win over the credentials file. */
	setenv("HOLT_FORCEPOINT_API_KEY", "env-fp-override-999", 1);
	fp_key = holt_cred_get("HOLT_FORCEPOINT_API_KEY");
	CHECK(fp_key != NULL && strcmp(fp_key, "env-fp-override-999") == 0,
	      "process environment overrides credentials file when both are set");

	/* Cleanup */
	unsetenv("HOLT_FORCEPOINT_API_KEY");
	unsetenv(HOLT_CREDENTIALS_FILE_ENV);
	holt_cred_clear();
	unlink(tmp_path);

	/* Dynamic re-registration test: add and remove key after engine init with no re-init. */
	char dyn_path[128];
	snprintf(dyn_path, sizeof(dyn_path), "/tmp/holt_creds_dyn_%d.env", (int)getpid());
	unlink(dyn_path);
	fp = fopen(dyn_path, "w");
	CHECK(fp != NULL, "create empty dynamic credentials file");
	if (fp) {
		fprintf(fp, "# empty initially\n");
		fclose(fp);
	}
	setenv(HOLT_CREDENTIALS_FILE_ENV, dyn_path, 1);
	holt_cred_clear();

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "create filter engine for dynamic re-registration test");
	if (eng) {
		(void)holt_filter_install_live_probes(eng);
		uint64_t gen0 = holt_cred_generation();

		char *vjson = calloc(1, 65536u);
		CHECK(vjson != NULL, "alloc vendors json buffer");
		if (vjson) {
			CHECK(holt_filter_vendors_to_json_for_engine(eng, vjson, 65536u) == 0,
			      "vendors json before adding key");
			const char *ns0 = strstr(vjson, "\"slug\":\"netspark\"");
			CHECK(ns0 != NULL && strstr(ns0, "\"configured\":false") != NULL,
			      "netspark starts unconfigured before key is written");

			/* Write key to credentials file without re-initializing engine. */
			fp = fopen(dyn_path, "w");
			CHECK(fp != NULL, "write key to dynamic credentials file");
			if (fp) {
				fprintf(fp, "HOLT_NETSPARK_API_KEY=dyn-live-test-key\n");
				fclose(fp);
			}
			memset(vjson, 0, 65536u);
			CHECK(holt_filter_vendors_to_json_for_engine(eng, vjson, 65536u) == 0,
			      "vendors json after adding key");
			uint64_t gen1 = holt_cred_generation();
			CHECK(gen1 > gen0, "generation counter incremented after credentials file write");
			const char *ns1 = strstr(vjson, "\"slug\":\"netspark\"");
			CHECK(ns1 != NULL && strstr(ns1, "\"configured\":true") != NULL,
			      "netspark flipped to configured:true without engine re-init");

			/* Remove key and confirm it flips back to unconfigured. */
			fp = fopen(dyn_path, "w");
			CHECK(fp != NULL, "clear dynamic credentials file");
			if (fp) {
				fprintf(fp, "# cleared\n");
				fclose(fp);
			}
			memset(vjson, 0, 65536u);
			CHECK(holt_filter_vendors_to_json_for_engine(eng, vjson, 65536u) == 0,
			      "vendors json after clearing key");
			uint64_t gen2 = holt_cred_generation();
			CHECK(gen2 > gen1, "generation counter incremented after credentials file clear");
			const char *ns2 = strstr(vjson, "\"slug\":\"netspark\"");
			CHECK(ns2 != NULL && strstr(ns2, "\"configured\":false") != NULL,
			      "netspark flipped back to configured:false after key removal");

			/* Verify lookup after credential removal returns UNKNOWN (not stale L1 hit). */
			holt_filter_req freq;
			memset(&freq, 0, sizeof(freq));
			freq.url = "https://example.com/";
			freq.vendor_slug = "netspark";
			holt_filter_report rep;
			memset(&rep, 0, sizeof(rep));
			CHECK(holt_filter_check(eng, &freq, &rep) == 0 && rep.result_count == 1u &&
			      rep.results[0].verdict == HOLT_VERDICT_UNKNOWN &&
			      rep.results[0].from_cache == 0,
			      "lookup after credential removal returns UNKNOWN with from_cache=0");

			/* Concurrent unregister safety: toggle credentials while lookups run. */
			for (int round = 0; round < 6; round++) {
				fp = fopen(dyn_path, "w");
				if (fp) {
					if (round % 2 == 0) {
						fprintf(fp, "HOLT_FORCEPOINT_API_KEY=race-key-%d\n"
						            "HOLT_FORCEPOINT_ENDPOINT=http://127.0.0.1:1/fp\n", round);
					} else {
						fprintf(fp, "# cleared round %d\n", round);
					}
					fclose(fp);
				}
				holt_filter_req rreq;
				memset(&rreq, 0, sizeof(rreq));
				rreq.url = "https://example.com/";
				rreq.vendor_slug = "forcepoint";
				holt_filter_report rrep;
				memset(&rrep, 0, sizeof(rrep));
				CHECK(holt_filter_check(eng, &rreq, &rrep) == 0 && rrep.result_count == 1u,
				      "lookup succeeds cleanly during register/unregister toggle");
			}
			/* Final state after odd round (round=5) is cleared -> must be unconfigured + UNKNOWN. */
			holt_filter_req final_req;
			memset(&final_req, 0, sizeof(final_req));
			final_req.url = "https://example.com/";
			final_req.vendor_slug = "forcepoint";
			holt_filter_report final_rep;
			memset(&final_rep, 0, sizeof(final_rep));
			CHECK(holt_filter_check(eng, &final_req, &final_rep) == 0 &&
			      final_rep.result_count == 1u &&
			      final_rep.results[0].verdict == HOLT_VERDICT_UNKNOWN &&
			      final_rep.results[0].from_cache == 0,
			      "final lookup after unregister returns UNKNOWN without stale cache");
			free(vjson);
		}
		holt_filter_engine_free(eng);
	}
	unsetenv(HOLT_CREDENTIALS_FILE_ENV);
	holt_cred_clear();
	unlink(dyn_path);

	printf("test_filter_creds: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
