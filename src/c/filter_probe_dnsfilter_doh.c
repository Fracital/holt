/*
 * src/c/filter_probe_dnsfilter_doh.c - DNSFilter Extension DoH + blockpage IP table probe.
 */
#include "filter_probe_dnsfilter_doh.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

int holt_fp_dnsfilter_doh_is_blockpage_ip(uint32_t ipv4) {
	/* Known DNSFilter blockpage IPs (103.247.36.36, 103.247.37.37, 0.0.0.0, 127.0.0.1). */
	switch (ipv4) {
	case 0x00000000u: /* 0.0.0.0 */
	case 0x7F000001u: /* 127.0.0.1 */
	case 0x67F72424u: /* 103.247.36.36 */
	case 0x67F72525u: /* 103.247.37.37 */
		return 1;
	default:
		return 0;
	}
}

int holt_fp_dnsfilter_doh_json_has_ip(const char *json, size_t len, const char *ipv4_str) {
	if (!json || len == 0 || !ipv4_str || !ipv4_str[0]) return 0;
	char quoted[64];
	snprintf(quoted, sizeof(quoted), "\"%s\"", ipv4_str);
	const char *hit = strstr(json, quoted);
	return (hit && (size_t)(hit - json) < len) ? 1 : 0;
}

int holt_fp_dnsfilter_doh_parse_dns(const uint8_t *pkt, size_t pkt_len, uint16_t txid,
                                    holt_filter_result *out) {
	if (!pkt || pkt_len < 12u || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_DNSFILTER_DOH_SOURCE);

	uint8_t rcode = 0;
	uint32_t ips[8];
	size_t ip_count = 0;
	char cname[128] = { 0 };
	char txt[128] = { 0 };
	if (holt_dns_parse_answers(pkt, pkt_len, txid, &rcode, ips, 8u, &ip_count,
	                           cname, sizeof(cname), txt, sizeof(txt)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: DNSFilter DoH malformed DNS");
		return -1;
	}
	if (rcode == 3u) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "NXDOMAIN");
		return 0;
	}
	for (size_t i = 0; i < ip_count; i++) {
		if (holt_fp_dnsfilter_doh_is_blockpage_ip(ips[i])) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNSFilter Blocked");
			return 0;
		}
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Allowed");
	return 0;
}

int holt_fp_dnsfilter_doh_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_DNSFILTER_DOH_SOURCE);
	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "DNSFilter DoH requires live DoH transport");
	return 0;
}

int holt_fp_dnsfilter_doh_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_DNSFILTER_DOH_SOURCE,
		.auth = "none",
		.check = holt_fp_dnsfilter_doh_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DNSFILTER_DOH_SLUG, &ops, NULL);
}
