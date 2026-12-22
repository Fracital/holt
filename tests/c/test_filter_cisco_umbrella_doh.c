/*
 * tests/c/test_filter_cisco_umbrella_doh.c - Unit tests for Cisco Umbrella DoH probe.
 */
#include "filter_probe_cisco_umbrella_doh.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

static size_t build_a_resp(uint8_t *out, uint16_t txid, uint32_t ipv4) {
	memset(out, 0, 64);
	out[0] = (uint8_t)(txid >> 8);
	out[1] = (uint8_t)(txid & 0xFFu);
	out[2] = 0x81u; out[3] = 0x80u;
	out[5] = 1u; out[7] = 1u;
	size_t o = 12;
	out[o++] = 1; out[o++] = 'a'; out[o++] = 0;
	out[o++] = 0; out[o++] = 1; out[o++] = 0; out[o++] = 1;
	out[o++] = 0xC0u; out[o++] = 0x0Cu;
	out[o++] = 0; out[o++] = 1; out[o++] = 0; out[o++] = 1;
	out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60;
	out[o++] = 0; out[o++] = 4;
	out[o++] = (uint8_t)(ipv4 >> 24);
	out[o++] = (uint8_t)(ipv4 >> 16);
	out[o++] = (uint8_t)(ipv4 >> 8);
	out[o++] = (uint8_t)(ipv4 & 0xFFu);
	return o;
}

int main(void) {
	CHECK(strcmp(holt_fp_cisco_umbrella_blockpage_cat(0x92703D68u), "Malware") == 0, ".104 Malware");
	CHECK(strcmp(holt_fp_cisco_umbrella_blockpage_cat(0x92703D6Bu), "Phishing") == 0, ".107 Phishing");
	CHECK(holt_fp_cisco_umbrella_blockpage_cat(0x01010101u) == NULL, "1.1.1.1 allowed");

	uint8_t pkt[64];
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	size_t n = build_a_resp(pkt, 0x2222u, 0x92703D6Bu);
	CHECK(holt_fp_cisco_umbrella_doh_parse_dns(pkt, n, 0x2222u, &r) == 0, "parse phishing");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "Phishing") == 0, "category Phishing");

	memset(&r, 0, sizeof(r));
	n = build_a_resp(pkt, 0x2223u, 0x5DB8D822u);
	CHECK(holt_fp_cisco_umbrella_doh_parse_dns(pkt, n, 0x2223u, &r) == 0, "parse allow");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	printf("test_filter_cisco_umbrella_doh: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
