/*
 * src/c/filter_probe_scamadviser.h - ScamAdviser trust-score HTML probe.
 *
 * Route (unauthenticated GET):
 *   GET https://www.scamadviser.com/check-website/<host>
 *   Header: User-Agent: Mozilla/5.0
 */
#ifndef HOLT_FILTER_PROBE_SCAMADVISER_H
#define HOLT_FILTER_PROBE_SCAMADVISER_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SCAMADVISER_SLUG     "scamadviser"
#define HOLT_SCAMADVISER_SOURCE   "scamadviser-trust"
#define HOLT_SCAMADVISER_ENDPOINT "https://www.scamadviser.com/check-website"

int holt_fp_scamadviser_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_scamadviser_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_scamadviser_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);
int holt_fp_scamadviser_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SCAMADVISER_H */
