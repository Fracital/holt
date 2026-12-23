/*
 * tests/c/test_filter_netspark_bugfix.c - Regression test for NetSpark probe:
 *   - Default endpoint is https://www.netsparkmobile.com/mobile.php?my_block_host=
 *   - Session cookie auth via HOLT_NETSPARK_SESSION_COOKIE (or HOLT_NETSPARK_TOKEN)
 *   - Login redirect HTML (en/index.php) rejected as HOLT_VERDICT_ERROR, not allow
 */
#include "filter_probe_netspark.h"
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
	CHECK(strcmp(HOLT_NETSPARK_DEFAULT_ENDPOINT,
	             "https://www.netsparkmobile.com/mobile.php?my_block_host=") == 0,
	      "default endpoint uses www.netsparkmobile.com/mobile.php?my_block_host=");

	unsetenv("HOLT_NETSPARK_SESSION_COOKIE");
	unsetenv("HOLT_NETSPARK_TOKEN");
	unsetenv("HOLT_NETSPARK_API_KEY");
	setenv("HOLT_CREDENTIALS_FILE", "/tmp/holt_nonexistent_ns.env", 1);
	holt_cred_clear();
	CHECK(holt_fp_netspark_is_configured() == 0, "dark when session cookie unset");

	setenv("HOLT_NETSPARK_SESSION_COOKIE", "PHPSESSID=testcookie123", 1);
	CHECK(holt_fp_netspark_is_configured() == 1, "configured when HOLT_NETSPARK_SESSION_COOKIE set");
	unsetenv("HOLT_NETSPARK_SESSION_COOKIE");

	setenv("HOLT_NETSPARK_TOKEN", "rawsessval456", 1);
	CHECK(holt_fp_netspark_is_configured() == 1, "configured when HOLT_NETSPARK_TOKEN set");
	unsetenv("HOLT_NETSPARK_TOKEN");
	unsetenv("HOLT_CREDENTIALS_FILE");

	/* Recorded 302 -> en/index.php login page must return ERROR, never ALLOW. */
	const char *login_html =
		"<html><body><form action=\"en/index.php\" method=\"post\">"
		"<input type=\"password\" name=\"pass\"/></form></body></html>";
	holt_filter_result out;
	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netspark_parse_response(login_html, strlen(login_html), &out) != 0 &&
	      out.verdict == HOLT_VERDICT_ERROR,
	      "en/index.php login redirect returns HOLT_VERDICT_ERROR");

	/* Valid category response still parses accurately. */
	const char *ok_json = "{\"category_id\":2,\"action\":\"block\"}";
	memset(&out, 0, sizeof(out));
	CHECK(holt_fp_netspark_parse_response(ok_json, strlen(ok_json), &out) == 0 &&
	      out.verdict == HOLT_VERDICT_BLOCK && strcmp(out.category, "Pornography") == 0,
	      "valid NetSpark category JSON parses to BLOCK Pornography");

	printf("test_filter_netspark_bugfix: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
