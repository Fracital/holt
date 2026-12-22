/*
 * src/c/filter_probe_cisco_umbrella_doh.h - Cisco Security for Chromebook DoH probe.
 *
 * Evidence: cisco_security_for_chromebook/unpacked/background.js
 *   - DoH endpoint: https://doh.umbrella.com/dns-query (fallback: https://doh.sse.cisco.com/dns-query)
 *   - Blockpage IPs: 146.112.61.104..110 (.104 Malware, .105 Botnet, .106 Adult/Category,
 *     .107 Phishing, .108 Malware/Command, .110 Blocked)
 */
#ifndef HOLT_FILTER_PROBE_CISCO_UMBRELLA_DOH_H
#define HOLT_FILTER_PROBE_CISCO_UMBRELLA_DOH_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_CISCO_UMBRELLA_DOH_SLUG         "cisco-umbrella-doh"
#define HOLT_CISCO_UMBRELLA_DOH_DISPLAY_NAME "Cisco Umbrella DoH"
#define HOLT_CISCO_UMBRELLA_DOH_SOURCE       "cisco-umbrella-doh"
#define HOLT_CISCO_UMBRELLA_DOH_URL          "https://doh.umbrella.com/dns-query"
#define HOLT_CISCO_SSE_DOH_URL               "https://doh.sse.cisco.com/dns-query"

/* Map a Cisco Umbrella / OpenDNS blockpage IPv4 (host byte order) to its category name, or NULL. */
const char *holt_fp_cisco_umbrella_blockpage_cat(uint32_t ipv4);

/* Classify an RFC 1035 DNS wire response from doh.umbrella.com into out. */
int holt_fp_cisco_umbrella_doh_parse_dns(const uint8_t *pkt, size_t pkt_len, uint16_t txid,
                                         holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_cisco_umbrella_doh_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out);

/* Register the Cisco Umbrella DoH probe on eng. Returns 0 on success. */
int holt_fp_cisco_umbrella_doh_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_CISCO_UMBRELLA_DOH_H */
