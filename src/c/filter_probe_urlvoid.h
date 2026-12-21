/*
 * src/c/filter_probe_urlvoid.h - URLVoid multi-engine scan HTML probe.
 *
 * Route (unauthenticated GET):
 *   GET https://www.urlvoid.com/scan/<host>/
 *   Header: User-Agent: Mozilla/5.0
 */
#ifndef HOLT_FILTER_PROBE_URLVOID_H
#define HOLT_FILTER_PROBE_URLVOID_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_URLVOID_SLUG     "urlvoid"
#define HOLT_URLVOID_SOURCE   "urlvoid-scan"
#define HOLT_URLVOID_ENDPOINT "https://www.urlvoid.com/scan"

int holt_fp_urlvoid_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_urlvoid_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_urlvoid_check(void *ud, const holt_filter_vendor_info *vendor,
                          const char *canonical_url, const char *host,
                          holt_filter_result *out);
int holt_fp_urlvoid_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_URLVOID_H */
