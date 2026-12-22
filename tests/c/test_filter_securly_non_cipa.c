/*
 * tests/c/test_filter_securly_non_cipa.c - Unit tests for Securly Non-CIPA SHA-1 + bitmask probe.
 */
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
	char h1[41], h2[41];
	CHECK(holt_fp_securly_sha1_host("www.Example.COM", h1) == 0, "sha1 www.Example.COM");
	CHECK(holt_fp_securly_sha1_host("example.com", h2) == 0, "sha1 example.com");
	CHECK(strcmp(h1, h2) == 0, "www. prefix and case normalize identically");
	CHECK(strcmp(h1, "0caaf24ab1a0c33440c06afe99df986365b0781f") == 0, "known SHA-1 of example.com");

	char mask_buf[128];
	CHECK(holt_fp_securly_non_cipa_format_mask(8u | 32u, mask_buf, sizeof(mask_buf)) == 2, "2 bits matched");
	CHECK(strcmp(mask_buf, "Pornography, Gambling") == 0, "bitmask labels");

	char list_buf[256];
	snprintf(list_buf, sizeof(list_buf), "%s,24\n0000000000000000000000000000000000000000,8\n", h1);

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_non_cipa_match_buf(list_buf, strlen(list_buf), "www.example.com", &r) == 0, "match hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Pornography, Drugs") == 0, "category decoded");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_non_cipa_match_buf(list_buf, strlen(list_buf), "clean.org", &r) == 0, "match miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	printf("test_filter_securly_non_cipa: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
