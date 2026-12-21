/*
 * src/c/filter_probe_doh.h - Generic RFC 8484 wire-format DoH filtered resolver probe.
 *
 * Queries verified DoH-only filtered DNS resolvers via HTTP POST with
 * Content-Type: application/dns-message and evaluates responses using
 * holt_fp_dns_eval_response().
 */
#ifndef HOLT_FILTER_PROBE_DOH_H
#define HOLT_FILTER_PROBE_DOH_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct holt_doh_probe_cfg {
	const char *slug;
	const char *doh_url;
	const char *label;
	int block_on_nxdomain;
	const char *const *block_ips;
	size_t block_ip_count;
} holt_doh_probe_cfg;

/*
 * Build a standard RFC 1035 A-record DNS wire query packet for host.
 * Returns wire length > 0 on success, or -1 on error.
 */
int holt_fp_doh_build_query(const char *host, uint16_t txid, uint8_t *buf, size_t cap);

/*
 * Evaluate a DNS wire-format response packet using cfg->block_ips and
 * cfg->block_on_nxdomain via holt_fp_dns_eval_response().
 * Returns 0 on populated verdict, or -1 on parse/input error.
 */
int holt_fp_doh_eval_pkt(const holt_doh_probe_cfg *cfg, const uint8_t *resp, size_t rlen,
                         uint16_t txid, const char *host, holt_filter_result *out);

/*
 * Register a single DoH probe with an owned copy of cfg (.destroy = free).
 * Returns 0 on success, or -1 on error.
 */
int holt_fp_doh_register_one(holt_filter_engine *eng, const holt_doh_probe_cfg *cfg);

/*
 * Register all verified DoH-only filtered resolvers:
 * switch, dnsbunker, dnsforge, openbld, decloudus, libredns, tiarapp,
 * adguard-default, cleanbrowsing-security.
 * Returns the number of registered probes, or -1 if eng is NULL.
 */
int holt_fp_doh_register_all(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DOH_H */
