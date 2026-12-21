/*
 * src/c/filter_probe_talos.h - Cisco Talos Intelligence URL reputation / AUP category probe.
 *
 * Route (unauthenticated GET):
 *   GET https://talosintelligence.com/cloud_intel/url_reputation?url=<host>
 *
 * Content classifier returning Cisco AUP categories (Pornography, Gambling, Adult,
 * Reference, Computers and Internet, etc.). threat_cat is empty on this public route,
 * so verdicts derive from the AUP category set.
 */
#ifndef HOLT_FILTER_PROBE_TALOS_H
#define HOLT_FILTER_PROBE_TALOS_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_TALOS_SLUG     "talos"
#define HOLT_TALOS_SOURCE   "cisco-talos"
#define HOLT_TALOS_ENDPOINT "https://talosintelligence.com/cloud_intel/url_reputation"

int holt_fp_talos_cat_is_blocked(const char *cat);
int holt_fp_talos_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_talos_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);
int holt_fp_talos_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_TALOS_H */
