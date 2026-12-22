/*
 * tests/c/test_filter_dnsfilter_doh.c - Unit tests for DNSFilter DoH probe.
 */
#include "filter_probe_dnsfilter_doh.h"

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
	out[2] = 0x81u; out[3] = 0x80u; /* QR=1, NOERROR */
	out[5] = 1u; /* QDCOUNT=1 */
	out[7] = 1u; /* ANCOUNT=1 */
	/* Question: 1 "a" 0, QTYPE=1, QCLASS=1 */
	size_t o = 12;
	out[o++] = 1; out[o++] = 'a'; out[o++] = 0;
	out[o++] = 0; out[o++] = 1; out[o++] = 0; out[o++] = 1;
	/* Answer: pointer 0xC00C, TYPE=A(1), CLASS=IN(1), TTL=60, RDLENGTH=4, IP */
	out[o++] = 0xC0u; out[o++] = 0x0Cu;
	out[o++] = 0; out[o++] = 1;
	out[o++] = 0; out[o++] = 1;
	out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60;
	out[o++] = 0; out[o++] = 4;
	out[o++] = (uint8_t)(ipv4 >> 24);
	out[o++] = (uint8_t)(ipv4 >> 16);
	out[o++] = (uint8_t)(ipv4 >> 8);
	out[o++] = (uint8_t)(ipv4 & 0xFFu);
	return o;
}

int main(void) {
	CHECK(holt_fp_dnsfilter_doh_is_blockpage_ip(0x67F72424u) == 1, "103.247.36.36 blocked");
	CHECK(holt_fp_dnsfilter_doh_is_blockpage_ip(0x5DB8D822u) == 0, "93.184.216.34 allowed");

	const char *json = "[\"103.247.36.36\",\"103.247.37.37\"]";
	CHECK(holt_fp_dnsfilter_doh_json_has_ip(json, strlen(json), "103.247.36.36") == 1, "json has blockpage IP");

	uint8_t pkt[64];
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	size_t n = build_a_resp(pkt, 0x1234u, 0x67F72424u);
	CHECK(holt_fp_dnsfilter_doh_parse_dns(pkt, n, 0x1234u, &r) == 0, "parse blockpage DNS");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "DNSFilter Blocked") == 0, "category DNSFilter Blocked");

	memset(&r, 0, sizeof(r));
	n = build_a_resp(pkt, 0x1235u, 0x5DB8D822u);
	CHECK(holt_fp_dnsfilter_doh_parse_dns(pkt, n, 0x1235u, &r) == 0, "parse allow DNS");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	printf("test_filter_dnsfilter_doh: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
