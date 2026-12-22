/*
 * tests/c/test_filter_creds.c - Unit tests for HOLT_CREDENTIALS_FILE loader
 * and precedence over/under process environment variables.
 */
#include "holt/filter_creds.h"
#include "filter_probe_akamai_sia.h"
#include "filter_probe_forcepoint.h"
#include "filter_probe_netspark.h"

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

	printf("test_filter_creds: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
