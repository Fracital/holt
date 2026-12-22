/*
 * tests/c/test_filter_securly_iwf.c - Unit tests for Securly IWF SHA-1 blocklist probe.
 */
#include "filter_probe_securly_iwf.h"
#include "filter_probe_securly_non_cipa.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	char h1[41];
	CHECK(holt_fp_securly_sha1_host("blocked.test", h1) == 0, "sha1 blocked.test");

	char list_buf[128];
	snprintf(list_buf, sizeof(list_buf), "%s\r\n", h1);

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_iwf_match_buf(list_buf, strlen(list_buf), "www.blocked.test", &r) == 0, "match hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "IWF / Child Abuse") == 0, "category IWF / Child Abuse");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_iwf_match_buf(list_buf, strlen(list_buf), "safe.test", &r) == 0, "match miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	printf("test_filter_securly_iwf: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
