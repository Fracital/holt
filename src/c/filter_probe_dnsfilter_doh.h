/*
 * src/c/filter_probe_dnsfilter_doh.h - DNSFilter Extension DoH + blockpage IP table probe.
 *
 * Evidence: dnsfilter/unpacked/background.js
 *   - DoH endpoint: https://doh.dnsfilter.com/dns-query
 *   - Blockpage IP list: https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json
 *   - IWF status check: https://iwf.filterdns.net/status.json
 */
#ifndef HOLT_FILTER_PROBE_DNSFILTER_DOH_H
#define HOLT_FILTER_PROBE_DNSFILTER_DOH_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DNSFILTER_DOH_SLUG          "dnsfilter-doh"
#define HOLT_DNSFILTER_DOH_DISPLAY_NAME  "DNSFilter DoH"
#define HOLT_DNSFILTER_DOH_SOURCE        "dnsfilter-doh"
#define HOLT_DNSFILTER_DOH_URL           "https://doh.dnsfilter.com/dns-query"
#define HOLT_DNSFILTER_BLOCKPAGE_IPS_URL "https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json"
#define HOLT_DNSFILTER_IWF_STATUS_URL    "https://iwf.filterdns.net/status.json"

/* Return 1 if ipv4 (host byte order) is a known DNSFilter blockpage server IP, else 0. */
int holt_fp_dnsfilter_doh_is_blockpage_ip(uint32_t ipv4);

/* Check whether an IPv4 dotted-quad appears in a blockpage_server_ips.json payload. */
int holt_fp_dnsfilter_doh_json_has_ip(const char *json, size_t len, const char *ipv4_str);

/* Classify an RFC 1035 DNS wire response from doh.dnsfilter.com into out. */
int holt_fp_dnsfilter_doh_parse_dns(const uint8_t *pkt, size_t pkt_len, uint16_t txid,
                                    holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_dnsfilter_doh_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);

/* Register the DNSFilter DoH probe on eng. Returns 0 on success. */
int holt_fp_dnsfilter_doh_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DNSFILTER_DOH_H */
