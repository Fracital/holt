/*
 * src/c/filter_probe_barracuda.h - Barracuda Central web reputation probe.
 *
 * Pure HTML parser + libcurl POST probe for:
 *   POST https://www.barracudacentral.org/lookups/lookup-reputation
 *   Body: lookup_entry=<host>&cid=&submit=Check+Reputation
 *   Header: Referer: https://www.barracudacentral.org/lookups/lookup-reputation
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_BARRACUDA_H
#define HOLT_FILTER_PROBE_BARRACUDA_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_BARRACUDA_SLUG         "barracuda"
#define HOLT_BARRACUDA_DISPLAY_NAME "Barracuda Central"
#define HOLT_BARRACUDA_ENDPOINT     "https://www.barracudacentral.org/lookups/lookup-reputation"
#define HOLT_BARRACUDA_RESP_CAP     16384u

/*
 * Parse a Barracuda Central lookup-reputation HTML response.
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, missing result block, captcha/rate-limit page, or malformed HTML.
 */
int holt_fp_barracuda_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Performs the HTTP POST and feeds the response to holt_fp_barracuda_parse_response().
 * Returns 0 on success, -1 on transport, HTTP, or parse error.
 */
int holt_fp_barracuda_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/*
 * Register the Barracuda Central probe with eng under slug "barracuda".
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_barracuda_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_BARRACUDA_H */
