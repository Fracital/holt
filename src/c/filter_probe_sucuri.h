/*
 * src/c/filter_probe_sucuri.h - Sucuri SiteCheck v3 URL probe.
 *
 * Route (unauthenticated GET):
 *   GET https://sitecheck.sucuri.net/api/v3/?scan=<host>
 */
#ifndef HOLT_FILTER_PROBE_SUCURI_H
#define HOLT_FILTER_PROBE_SUCURI_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SUCURI_SLUG     "sucuri"
#define HOLT_SUCURI_SOURCE   "sucuri-sitecheck"
#define HOLT_SUCURI_ENDPOINT "https://sitecheck.sucuri.net/api/v3/"

int holt_fp_sucuri_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_sucuri_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_sucuri_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out);
int holt_fp_sucuri_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SUCURI_H */
