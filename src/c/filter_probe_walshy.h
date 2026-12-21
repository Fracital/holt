/*
 * src/c/filter_probe_walshy.h - Walshy bad domain probe.
 */
#ifndef HOLT_FILTER_PROBE_WALSHY_H
#define HOLT_FILTER_PROBE_WALSHY_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_WALSHY_SLUG     "walshy"
#define HOLT_WALSHY_SOURCE   "walshy-baddomain"
#define HOLT_WALSHY_ENDPOINT "https://bad-domains.walshy.dev/check"

int holt_fp_walshy_build_body(const char *host, char *body_out, size_t cap);
int holt_fp_walshy_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_walshy_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out);
int holt_fp_walshy_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_WALSHY_H */
