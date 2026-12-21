/*
 * src/c/filter_probe_mobileguardian.h - Mobile Guardian URL filter API probe.
 *
 * Endpoint recovered from the official Mobile Guardian client package
 * (com.mobiflock.mobileguardian v2.10.74, ApiServices.checkUrl / RestClient.checkUrl /
 * UrlCheck / DataHelp / BooleanTypeAdapterNew / UrlCheckDeserializer):
 *
 *   GET https://<api_host>/json?sig=<device_signature>&ver=2.0&action=urlIsAllowed&uri=<url>
 *
 * Production regional hosts (from client resources):
 *   https://api.mobileguardian.com     (default / global / ROW)
 *   https://us-api.mobileguardian.com  (United States)
 *   https://sg-api.mobileguardian.com  (Singapore)
 *   https://id-api.mobileguardian.com  (Indonesia)
 *
 * Required environment variable:
 *   HOLT_MOBILEGUARDIAN_DEVICE_SIG     Enrolled Mobile Guardian device signature (`sig`)
 *
 * Optional environment variable:
 *   HOLT_MOBILEGUARDIAN_API_BASE       Override regional API base
 *                                      (default "https://api.mobileguardian.com")
 *
 * Exposed as a standalone header so the coordinator / wireup worker can register
 * it in filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_MOBILEGUARDIAN_H
#define HOLT_FILTER_PROBE_MOBILEGUARDIAN_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_MOBILEGUARDIAN_SLUG             "mobileguardian"
#define HOLT_MOBILEGUARDIAN_DISPLAY_NAME     "Mobile Guardian"
#define HOLT_MOBILEGUARDIAN_DEFAULT_API_BASE "https://api.mobileguardian.com"
#define HOLT_MOBILEGUARDIAN_API_VERSION      "2.0"
#define HOLT_MOBILEGUARDIAN_API_ACTION       "urlIsAllowed"
#define HOLT_MOBILEGUARDIAN_RESP_CAP         8192u

/*
 * Return 1 if HOLT_MOBILEGUARDIAN_DEVICE_SIG is set and non-empty, else 0.
 */
int holt_fp_mobileguardian_is_configured(void);

/*
 * Build the Mobile Guardian urlIsAllowed GET URL.
 *
 * `api_base` may be NULL/empty (uses HOLT_MOBILEGUARDIAN_DEFAULT_API_BASE), a
 * bare hostname ("us-api.mobileguardian.com"), or an https:// base URL
 * ("https://us-api.mobileguardian.com/"). Non-HTTPS schemes and invalid host
 * characters are rejected. Both `sig` and `target_url` are percent-encoded.
 *
 * Returns 0 on success, -1 on invalid input or buffer overflow.
 */
int holt_fp_mobileguardian_build_url(const char *api_base, const char *sig,
                                     const char *target_url, char *out, size_t cap);

/*
 * Parse a Mobile Guardian /json?action=urlIsAllowed JSON response.
 *
 * Verified client semantics (BooleanTypeAdapterNew + UrlCheck + Browser.applyApiVerdict):
 *   - `status` != 0 (or true)  -> HOLT_VERDICT_BLOCK
 *   - `status` == 0 (or false) -> HOLT_VERDICT_ALLOW
 *   - `{"error":{...}}`        -> -1 (API error)
 *   - `message == "No Config"` or `data` containing "No webfilter configuration"
 *                              -> -1 (unenrolled or unconfigured device sig)
 *
 * Category selection:
 *   - `data.categories` joined with ", " when non-empty
 *   - else `data.full_message` when non-empty
 *   - else `message` when non-empty
 *   - else "Blocked" (for BLOCK) or "Allowed" (for ALLOW)
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, API error, unconfigured device response, or malformed JSON.
 */
int holt_fp_mobileguardian_parse_response(const char *body, size_t len,
                                          holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Reads HOLT_MOBILEGUARDIAN_DEVICE_SIG (and optional HOLT_MOBILEGUARDIAN_API_BASE),
 * performs GET /json?sig=...&ver=2.0&action=urlIsAllowed&uri=..., and parses
 * the verdict.
 * Returns 0 on success, -1 if unconfigured or on transport/HTTP/parse error.
 */
int holt_fp_mobileguardian_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out);

/*
 * Register the Mobile Guardian API probe with eng under slug "mobileguardian"
 * when HOLT_MOBILEGUARDIAN_DEVICE_SIG is set and libcurl is available.
 * Returns 0 if registered, 1 if skipped (unconfigured or no libcurl), or -1 on error.
 */
int holt_fp_mobileguardian_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_MOBILEGUARDIAN_H */
