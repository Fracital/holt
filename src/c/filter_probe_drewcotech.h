/*
 * src/c/filter_probe_drewcotech.h - DrewcoTech Horizon public URL check probe.
 *
 * Pure JSON parser + libcurl GET probe for DrewcoTech Horizon's public
 * categorization endpoint:
 *   GET https://drewcotech.com/hrzn.php?url=<percent-encoded URL>
 *   Headers:
 *     Accept: application/json
 *
 * No credentials required (CORS * public JSON endpoint).
 *
 * Exposed as a standalone header so the coordinator/wireup worker can wire it
 * into filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_DREWCOTECH_H
#define HOLT_FILTER_PROBE_DREWCOTECH_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DREWCOTECH_SLUG         "drewcotech-horizon"
#define HOLT_DREWCOTECH_DISPLAY_NAME "DrewcoTech Horizon"
#define HOLT_DREWCOTECH_ENDPOINT     "https://drewcotech.com/hrzn.php"
#define HOLT_DREWCOTECH_RESP_CAP     4096u

/*
 * Parse a DrewcoTech Horizon hrzn.php JSON response.
 *
 * Observed live response shapes (2026-12-20):
 *   Blocked:
 *     {"blocked":true,"category":"Adult content","code":"HRZN-POL-CAT","domain":"pornhub.com"}
 *   Allowed with suggestion:
 *     {"blocked":false,"category":null,"code":null,"domain":"wikipedia.org","suggested":"reference"}
 *   Allowed without category:
 *     {"blocked":false,"category":null,"code":null,"domain":"example.com","suggested":null}
 *   Missing URL (rejected):
 *     {"blocked":false,"status":"ready","message":"No URL supplied"}
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, missing required fields ("blocked" bool and non-empty "domain"
 * string), or malformed JSON.
 */
int holt_fp_drewcotech_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Performs the HTTP GET to hrzn.php and feeds the response to
 * holt_fp_drewcotech_parse_response().
 * Returns 0 on success, -1 on transport, HTTP, or parse error.
 */
int holt_fp_drewcotech_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Register the DrewcoTech Horizon probe with eng under slug "drewcotech-horizon".
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_drewcotech_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DREWCOTECH_H */
