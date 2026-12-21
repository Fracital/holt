/*
 * src/c/filter_probe_sinkingyachts.h - Sinking Yachts phishing domain probe.
 */
#ifndef HOLT_FILTER_PROBE_SINKINGYACHTS_H
#define HOLT_FILTER_PROBE_SINKINGYACHTS_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SINKINGYACHTS_SLUG     "sinkingyachts"
#define HOLT_SINKINGYACHTS_SOURCE   "sinkingyachts-api"
#define HOLT_SINKINGYACHTS_ENDPOINT "https://phish.sinking.yachts/v2/check"
/* The API asks callers to identify themselves with this header. */
#define HOLT_SINKINGYACHTS_IDENTITY "holt"

int holt_fp_sinkingyachts_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_sinkingyachts_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_sinkingyachts_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);
int holt_fp_sinkingyachts_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SINKINGYACHTS_H */
