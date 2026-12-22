/*
 * src/c/filter_probe_cisco_umbrella_doh.c - Cisco Security for Chromebook DoH probe.
 */
#include "filter_probe_cisco_umbrella_doh.h"

#include <stdio.h>
#include <string.h>

const char *holt_fp_cisco_umbrella_blockpage_cat(uint32_t ipv4) {
	switch (ipv4) {
	case 0x92703D68u: return "Malware";              /* 146.112.61.104 */
	case 0x92703D69u: return "Botnet";               /* 146.112.61.105 */
	case 0x92703D6Au: return "Adult / Category";     /* 146.112.61.106 */
	case 0x92703D6Bu: return "Phishing";             /* 146.112.61.107 */
	case 0x92703D6Cu: return "Malware / Command";    /* 146.112.61.108 */
	case 0x92703D6Du: return "Blocked (Policy)";     /* 146.112.61.109 */
	case 0x92703D6Eu: return "Blocked (Umbrella)";   /* 146.112.61.110 */
	default:          return NULL;
	}
}

int holt_fp_cisco_umbrella_doh_parse_dns(const uint8_t *pkt, size_t pkt_len, uint16_t txid,
                                         holt_filter_result *out) {
	if (!pkt || pkt_len < 12u || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_CISCO_UMBRELLA_DOH_SOURCE);

	uint8_t rcode = 0;
	uint32_t ips[8];
	size_t ip_count = 0;
	char cname[128] = { 0 };
	char txt[128] = { 0 };
	if (holt_dns_parse_answers(pkt, pkt_len, txid, &rcode, ips, 8u, &ip_count,
	                           cname, sizeof(cname), txt, sizeof(txt)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Cisco Umbrella DoH malformed DNS");
		return -1;
	}
	if (rcode == 3u) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "NXDOMAIN");
		return 0;
	}
	for (size_t i = 0; i < ip_count; i++) {
		const char *cat = holt_fp_cisco_umbrella_blockpage_cat(ips[i]);
		if (cat) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", cat);
			return 0;
		}
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Allowed");
	return 0;
}

int holt_fp_cisco_umbrella_doh_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_CISCO_UMBRELLA_DOH_SOURCE);
	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "Cisco Umbrella DoH requires live DoH transport");
	return 0;
}

int holt_fp_cisco_umbrella_doh_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_CISCO_UMBRELLA_DOH_SOURCE,
		.auth = "none",
		.check = holt_fp_cisco_umbrella_doh_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_CISCO_UMBRELLA_DOH_SLUG, &ops, NULL);
}
