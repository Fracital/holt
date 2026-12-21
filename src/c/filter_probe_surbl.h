/*
 * src/c/filter_probe_surbl.h - SURBL Multi DNSBL probe via Google DoH.
 *
 * Route (unauthenticated GET):
 *   GET https://dns.google/resolve?name=<host>.multi.surbl.org&type=A
 *   Header: Accept: application/dns-json
 */
#ifndef HOLT_FILTER_PROBE_SURBL_H
#define HOLT_FILTER_PROBE_SURBL_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SURBL_SLUG         "surbl"
#define HOLT_SURBL_SOURCE       "surbl-multi"
#define HOLT_SURBL_DOH_ENDPOINT "https://dns.google/resolve"

int holt_fp_surbl_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_surbl_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_surbl_check(void *ud, const holt_filter_vendor_info *vendor,
                        const char *canonical_url, const char *host,
                        holt_filter_result *out);
int holt_fp_surbl_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SURBL_H */
