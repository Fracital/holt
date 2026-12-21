/*
 * src/c/filter_probe_avast.h - Avast / Avira URLite v3 security classification probe.
 *
 * Route (unauthenticated POST JSON):
 *   POST https://urlite.ff.avast.com/v3/urlinfo
 *
 * Security-only classifier (malware/phishing); clean/adult sites return unknown/clean.
 */
#ifndef HOLT_FILTER_PROBE_AVAST_H
#define HOLT_FILTER_PROBE_AVAST_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_AVAST_SLUG     "avast"
#define HOLT_AVAST_SOURCE   "avast-urlite-v3"
#define HOLT_AVAST_ENDPOINT "https://urlite.ff.avast.com/v3/urlinfo"

int holt_fp_avast_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_avast_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);
int holt_fp_avast_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_AVAST_H */
