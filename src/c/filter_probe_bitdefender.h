/*
 * src/c/filter_probe_bitdefender.h - Bitdefender TrafficLight URL classification probe.
 *
 * Route (unauthenticated GET):
 *   GET https://nimbus.bitdefender.net/url/status?url=<host>
 *
 * Returns JSON:
 *   {"status_code":0,"status_message":"not found","domain_grey":false,"categories":["porn"]}
 *
 * Note: status_message "not found" is normal on HTTP 200 (not on a blocklist);
 * status_code == 0 with categories/domain_grey carries the classification.
 */
#ifndef HOLT_FILTER_PROBE_BITDEFENDER_H
#define HOLT_FILTER_PROBE_BITDEFENDER_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_BITDEFENDER_SLUG     "bitdefender"
#define HOLT_BITDEFENDER_SOURCE   "bitdefender-tl"
#define HOLT_BITDEFENDER_ENDPOINT "https://nimbus.bitdefender.net/url/status"

/* Return 1 if a Bitdefender category string is in the blocked set, 0 otherwise. */
int holt_fp_bitdefender_cat_is_blocked(const char *cat);

/*
 * Parse a Bitdefender TrafficLight /url/status JSON body into out.
 * Sets out->verdict and out->category using the vendor's exact category strings.
 * Returns 0 on valid reply, -1 on malformed JSON or non-zero status_code.
 */
int holt_fp_bitdefender_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Probe callback matching holt_filter_provider_ops.check. */
int holt_fp_bitdefender_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* Register the Bitdefender TrafficLight probe under slug "bitdefender". */
int holt_fp_bitdefender_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_BITDEFENDER_H */
