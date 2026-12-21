/*
 * src/c/filter_probe_phishstats.h - PhishStats API phishing host probe.
 *
 * Route (unauthenticated GET):
 *   GET https://api.phishstats.info/api/phishing?_where=(host,eq,<host>)&_size=3
 */
#ifndef HOLT_FILTER_PROBE_PHISHSTATS_H
#define HOLT_FILTER_PROBE_PHISHSTATS_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_PHISHSTATS_SLUG     "phishstats"
#define HOLT_PHISHSTATS_SOURCE   "phishstats-api"
#define HOLT_PHISHSTATS_ENDPOINT "https://api.phishstats.info/api/phishing"

int holt_fp_phishstats_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_phishstats_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_phishstats_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out);
int holt_fp_phishstats_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_PHISHSTATS_H */
