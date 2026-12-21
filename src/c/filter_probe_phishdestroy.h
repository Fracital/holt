/*
 * src/c/filter_probe_phishdestroy.h - PhishDestroy domain check URL probe.
 *
 * Route (unauthenticated GET):
 *   GET https://api.destroy.tools/v1/check?domain=<host>
 */
#ifndef HOLT_FILTER_PROBE_PHISHDESTROY_H
#define HOLT_FILTER_PROBE_PHISHDESTROY_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_PHISHDESTROY_SLUG     "phishdestroy"
#define HOLT_PHISHDESTROY_SOURCE   "phishdestroy-api"
#define HOLT_PHISHDESTROY_ENDPOINT "https://api.destroy.tools/v1/check"

int holt_fp_phishdestroy_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_phishdestroy_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_phishdestroy_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);
int holt_fp_phishdestroy_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_PHISHDESTROY_H */
