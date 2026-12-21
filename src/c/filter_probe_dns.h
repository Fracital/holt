/*
 * src/c/filter_probe_dns.h - Cisco Umbrella FamilyShield DoH probe and DNS
 * NXDOMAIN false-block guard helpers.
 *
 * Exposes:
 *   - holt_fp_cisco_familyshield_eval_pkt(): parses a DNS A response from
 *     OpenDNS FamilyShield (DoH https://doh.familyshield.opendns.com/dns-query
 *     or UDP 208.67.222.123:53) and classifies block-page IPs (146.112.61.x),
 *     sinkholes (0.0.0.0, 127.0.0.1), REFUSED, NXDOMAIN, and SERVFAIL safely.
 *   - holt_fp_cisco_familyshield_check(): libcurl DoH probe against
 *     https://doh.familyshield.opendns.com/dns-query with UDP 208.67.222.123:53
 *     fallback. Replaces the unfiltered https://doh.sse.cisco.com/dns-query
 *     endpoint in filter_vendor_probes.c.
 *   - holt_fp_cisco_familyshield_register(): registers the FamilyShield probe
 *     under slug "cisco" as "cisco-doh" (with UDP "cisco-dns" fallback).
 *   - holt_fp_dns_nxdomain_is_filter_block(): inspects the DNS AUTHORITY
 *     section of an NXDOMAIN packet so NXDOMAIN-blocking resolvers
 *     (CleanBrowsing, Safe Surfer) do not false-block real typos or
 *     nonexistent domains that carry a real TLD SOA (e.g. com. SOA
 *     a.gtld-servers.net.).
 */
#ifndef HOLT_FILTER_PROBE_DNS_H
#define HOLT_FILTER_PROBE_DNS_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_CISCO_FAMILYSHIELD_DOH_URL "https://doh.familyshield.opendns.com/dns-query"
#define HOLT_CISCO_FAMILYSHIELD_UDP_IP  "208.67.222.123"
#define HOLT_CISCO_FAMILYSHIELD_PORT    53u

/*
 * Inspect an NXDOMAIN DNS wire packet and decide whether it represents a
 * synthetic filter block or a genuine negative answer for a nonexistent domain.
 *
 * Returns:
 *   1  if the packet looks like a filter block (either NSCOUNT == 0, as Safe
 *      Surfer sends for blocked hosts, or an AUTHORITY SOA whose MNAME
 *      contains ".rpz." or "cleanbrowsing", as CleanBrowsing sends for blocked
 *      hosts),
 *   0  if the packet carries a normal public authority SOA (e.g. com. SOA
 *      a.gtld-servers.net.) indicating the domain genuinely does not exist,
 *  -1  on invalid or truncated input, or when rcode is not NXDOMAIN (3).
 */
int holt_fp_dns_nxdomain_is_filter_block(const uint8_t *pkt, size_t pkt_len,
                                         uint16_t expected_txid);

/*
 * Parse a DNS A-record response packet from Cisco OpenDNS FamilyShield.
 *
 * Verdict mapping:
 *   - RCODE 0 with 0.0.0.0, 127.0.0.1 (non-localhost), or 146.112.61.{104..108,110}:
 *       HOLT_VERDICT_BLOCK
 *   - RCODE 0 with any other A record:
 *       HOLT_VERDICT_ALLOW ("Resolved (<ip>)")
 *   - RCODE 0 with 0 A records:
 *       HOLT_VERDICT_UNKNOWN ("DNS NODATA")
 *   - RCODE 3 (NXDOMAIN):
 *       HOLT_VERDICT_UNKNOWN ("NXDOMAIN")
 *   - RCODE 5 (REFUSED):
 *       HOLT_VERDICT_ERROR ("Probe error: DNS REFUSED"), returns 0
 *   - Any other RCODE (SERVFAIL=2, FORMERR=1, NOTIMP=4, etc.) or parse failure:
 *       returns -1 (caller treats as HOLT_VERDICT_ERROR, never a block)
 */
int holt_fp_cisco_familyshield_eval_pkt(const uint8_t *resp, size_t rlen,
                                        uint16_t txid, const char *host,
                                        holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Queries https://doh.familyshield.opendns.com/dns-query over DoH when built
 * with libcurl, falling back to UDP 208.67.222.123:53.
 */
int holt_fp_cisco_familyshield_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out);

/*
 * Register the Cisco OpenDNS FamilyShield probe under slug "cisco".
 * Returns 0 on success, -1 on error.
 */
int holt_fp_cisco_familyshield_register(holt_filter_engine *eng);

/*
 * Classification of a DNS resolver's filtering capability, determined by
 * querying a known-blocked canary domain and a known-clean canary domain.
 */
typedef enum holt_dns_resolver_kind {
	HOLT_DNS_RESOLVER_UNKNOWN = 0,
	HOLT_DNS_RESOLVER_FILTERING,  /* Blocks canary_block_host, allows canary_allow_host */
	HOLT_DNS_RESOLVER_PLAIN,      /* Allows both canaries (does not filter) */
	HOLT_DNS_RESOLVER_BLOCK_ALL,  /* Blocks canary_allow_host or returns same IP for both */
	HOLT_DNS_RESOLVER_ERROR,      /* Transport/parse failure, SERVFAIL, or REFUSED */
} holt_dns_resolver_kind;

/*
 * Map a known categorised DNS block-page IPv4 address (host byte order) to its
 * vendor-published category name, or NULL if the address is uncategorised.
 *
 * Covers measured categorised sinkholes:
 *   - AdGuard Family:  94.140.14.35 / 94.140.15.15 -> "Adult Content"
 *   - AdGuard Malware: 94.140.14.33 / 94.140.15.16 -> "Malware"
 *   - CIRA Family:     75.2.78.201  / 99.83.232.37 -> "Adult Content"
 *   - CIRA Phishing:   75.2.110.227 / 99.83.178.7  -> "Malware & Phishing"
 *   - Cisco Family:    146.112.61.106              -> "Adult Content"
 *   - Cisco Malware:   146.112.61.108              -> "Malware & Phishing"
 *   - Yandex Family:   93.158.134.250 / 213.180.193.250 -> "Adult Content"
 */
const char *holt_fp_dns_sinkhole_category(uint32_t ip_host);

/*
 * Evaluate a single DNS A-record response packet under the honest error
 * contract:
 *   - Sinkhole (0.0.0.0, non-exempt 127.0.0.0/8) or block_ips match -> BLOCK
 *   - RCODE 3 (NXDOMAIN): BLOCK when block_on_nxdomain && synthetic filter
 *     block, else UNKNOWN ("NXDOMAIN")
 *   - RCODE 5 (REFUSED): BLOCK when block_on_refused, else ERROR
 *     ("Probe error: DNS REFUSED") with return 0 (never WARN)
 *   - Any other non-zero RCODE -> ERROR ("Probe error: DNS rcode <n>"), return 0
 *   - Normal A record -> ALLOW ("Resolved (<ip>)")
 *   - NOERROR with 0 A records -> UNKNOWN ("DNS NODATA")
 *
 * Optionally writes the first parsed IPv4 address (host byte order) to
 * first_ip_out and sets *has_ip_out = 1 when an A record was present.
 * Returns 0 when out->verdict was populated, -1 on invalid args / parse error.
 */
int holt_fp_dns_eval_response(const uint8_t *resp, size_t rlen, uint16_t txid,
                              const char *host, int block_on_nxdomain,
                              int block_on_refused, const uint32_t *block_ips,
                              size_t block_ip_count, holt_filter_result *out,
                              uint32_t *first_ip_out, int *has_ip_out);

/*
 * Probe a DNS resolver with a known-blocked canary host (default "porn.com")
 * and a known-clean canary host (default "example.com") using cfg->transport
 * (or UDP when NULL) to determine whether it filters, is a plain resolver,
 * blocks all traffic, or errored.
 *
 * Returns 0 on completion (kind_out and reason_out populated), -1 on bad args.
 */
int holt_fp_dns_classify_resolver(const holt_dns_probe_cfg *cfg,
                                  const char *canary_block_host,
                                  const char *canary_allow_host,
                                  holt_dns_resolver_kind *kind_out,
                                  char *reason_out, size_t reason_cap);

/*
 * Register a self-verifying DNS probe for vendor_slug. On first check, it
 * classifies the resolver using canary_block_host (default "porn.com") and
 * canary_allow_host (default "example.com") over cfg->transport (injectable
 * for network-free unit tests). If the resolver is plain (does not filter)
 * or blocks all traffic, every query returns HOLT_VERDICT_ERROR with
 * "Probe error: <reason>" and return 0, never ALLOW.
 */
int holt_fp_dns_register_verified_probe(holt_filter_engine *eng,
                                        const char *vendor_slug,
                                        const holt_dns_probe_cfg *cfg,
                                        const char *canary_block_host,
                                        const char *canary_allow_host);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DNS_H */
