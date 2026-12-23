/*
 * tests/c/test_filter_akamai_edgegrid.c - Regression test for Akamai SIA EdgeGrid
 * EG1-HMAC-SHA256 signing and default host (akaa-test.luna.akamaiapis.net).
 */
#include "filter_probe_akamai_sia.h"
#include "holt/filter_creds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	CHECK(strcmp(HOLT_AKAMAI_SIA_DEFAULT_HOST, "akaa-test.luna.akamaiapis.net") == 0,
	      "default Akamai SIA host is akaa-test.luna.akamaiapis.net");

	unsetenv("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	unsetenv("HOLT_AKAMAI_SIA_CLIENT_KEY");
	unsetenv("HOLT_AKAMAI_SIA_TOKEN");
	unsetenv("HOLT_AKAMAI_SIA_CLIENT_SECRET");
	setenv("HOLT_CREDENTIALS_FILE", "/tmp/holt_nonexistent_ak.env", 1);
	holt_cred_clear();

	/* Client key alone without client secret is NOT configured. */
	setenv("HOLT_AKAMAI_SIA_CLIENT_TOKEN", "akab-test-client", 1);
	CHECK(holt_fp_akamai_sia_is_configured() == 0, "requires client secret for EdgeGrid");

	setenv("HOLT_AKAMAI_SIA_CLIENT_SECRET", "test-edgegrid-secret", 1);
	CHECK(holt_fp_akamai_sia_is_configured() == 1, "configured with client key + secret");

	/* Deterministic EdgeGrid EG1-HMAC-SHA256 header generation. */
	char auth[768] = { 0 };
	char xauth[768] = { 0 };
	CHECK(holt_fp_akamai_sia_build_edgegrid_auth(
		      "akab-client-123", "secret-xyz", "akaa-test.luna.akamaiapis.net",
		      "/etp-report/v3/domains/example.com", "20261223T00:00:00+0000",
		      "11223344-5566-7788-99aa-bbccddeeff00",
		      auth, sizeof(auth), xauth, sizeof(xauth)) == 0,
	      "EdgeGrid signing succeeds");
	CHECK(strncmp(auth, "EG1-HMAC-SHA256 client=akab-client-123,ts=20261223T00:00:00+0000,"
	                    "nonce=11223344-5566-7788-99aa-bbccddeeff00,signature=", 105u) == 0,
	      "Authorization header has exact EG1-HMAC-SHA256 format");
	CHECK(strcmp(auth, xauth) == 0 && strlen(auth) > 140u,
	      "X-Akamai-Authorization matches signed EdgeGrid header with base64 signature");

	/* Changing secret changes the signature. */
	char auth2[768] = { 0 };
	char xauth2[768] = { 0 };
	CHECK(holt_fp_akamai_sia_build_edgegrid_auth(
		      "akab-client-123", "different-secret", "akaa-test.luna.akamaiapis.net",
		      "/etp-report/v3/domains/example.com", "20261223T00:00:00+0000",
		      "11223344-5566-7788-99aa-bbccddeeff00",
		      auth2, sizeof(auth2), xauth2, sizeof(xauth2)) == 0 &&
	      strcmp(auth, auth2) != 0,
	      "different client secret produces different EdgeGrid signature");

	unsetenv("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	unsetenv("HOLT_AKAMAI_SIA_CLIENT_SECRET");
	unsetenv("HOLT_CREDENTIALS_FILE");

	printf("test_filter_akamai_edgegrid: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
