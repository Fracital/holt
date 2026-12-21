/*
 * src/c/filter_probe_netcraft.h - Netcraft Extension v4 risk-rating URL probe.
 *
 * Route (unauthenticated GET):
 *   GET https://mirror2.extension.netcraft.com/check_url/v4/<base64url("https://<host>")>/dodns/info
 *
 * IMPORTANT: no trailing slash in "https://<host>"; URL-safe base64 without padding.
 * Returns HTTP 204 / empty body for unlisted hosts (clean UNKNOWN miss).
 * Risk scale (vendor labels, no invented category): 0 Safe, 1 Suspicious, 2 High Risk, 3 Dangerous.
 */
#ifndef HOLT_FILTER_PROBE_NETCRAFT_H
#define HOLT_FILTER_PROBE_NETCRAFT_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_NETCRAFT_SLUG     "netcraft"
#define HOLT_NETCRAFT_SOURCE   "netcraft-api"
#define HOLT_NETCRAFT_ENDPOINT "https://mirror2.extension.netcraft.com/check_url/v4"

int holt_fp_netcraft_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_netcraft_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_netcraft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out);
int holt_fp_netcraft_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_NETCRAFT_H */
