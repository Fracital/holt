/*
 * src/c/filter_probe_trendmicro.h - Trend Micro Site Safety Center URL probe.
 *
 * Two-step unauthenticated form POST:
 *   1. GET https://global.sitesafety.trendmicro.com/index.php (session cookie)
 *   2. POST https://global.sitesafety.trendmicro.com/result.php
 *      body: urlname=<host>&getinfo=Check+Now
 */
#ifndef HOLT_FILTER_PROBE_TRENDMICRO_H
#define HOLT_FILTER_PROBE_TRENDMICRO_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_TRENDMICRO_SLUG       "trendmicro"
#define HOLT_TRENDMICRO_SOURCE     "trendmicro-ssc"
#define HOLT_TRENDMICRO_INDEX_URL  "https://global.sitesafety.trendmicro.com/index.php"
#define HOLT_TRENDMICRO_RESULT_URL "https://global.sitesafety.trendmicro.com/result.php"

int holt_fp_trendmicro_cat_is_blocked(const char *cat);
int holt_fp_trendmicro_parse_html(const char *body, size_t len, holt_filter_result *out);
int holt_fp_trendmicro_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);
int holt_fp_trendmicro_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_TRENDMICRO_H */
