/*
 * src/c/filter_probe_classlink.h - ClassLink Analytics+ credential-ready probe.
 *
 * ClassLink Analytics+ (ihidolefpgnimlmgfljonacidpkmbhcl, path-fallback
 * mjbokmgfdmggdiiledcgfcpfehdgfmgi) and ClassLink OneClick
 * (jgfbgkjjlonelmpenhpfeeljjlcgnkpe) are SSO and usage-telemetry extensions,
 * not web filters: neither declares webRequest, webRequestBlocking, or
 * declarativeNetRequest, and ClassLink exposes no public URL categorization
 * or blocking API.
 *
 * The Analytics+ extension posts domain time-tracking sessions to:
 *   1. Identified (LaunchPad GWS token):
 *        POST https://analytics-events.apis.classlink.com/launch/v1p1/url/launch
 *        Authorization: gws <gwsToken>
 *        X-A-Plus-Attribution: <optional signed attribution note>
 *        Content-Type: application/json;charset=UTF-8
 *        Body: {"domain":"<host>"}
 *
 *   2. Anonymous tenant token (managed schema `anon_token`):
 *        POST https://analytics-events.apis.classlink.com/anonLaunch/v1p0/launch?token=<anon_token>
 *        Content-Type: application/json;charset=UTF-8
 *        Body: {"domain":"<host>","IPAddress":"0.0.0.0"}
 *
 * Both ingest endpoints return {"domainToken":"...","sessionId":"..."} with no
 * URL category or block verdict. This module keeps the ClassLink provider slot
 * credential-ready so setting an env var activates the provider immediately.
 *
 * Environment variables (at least one token required to register):
 *   HOLT_CLASSLINK_GWS_TOKEN        LaunchPad gws session token (preferred if set)
 *   HOLT_CLASSLINK_ANON_TOKEN       Managed-storage tenant anon_token
 *
 * Optional environment variables:
 *   HOLT_CLASSLINK_API_URL          Override HTTPS API base (default
 *                                   "https://analytics-events.apis.classlink.com")
 *   HOLT_CLASSLINK_ATTRIBUTION_NOTE Optional X-A-Plus-Attribution header value
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_CLASSLINK_H
#define HOLT_FILTER_PROBE_CLASSLINK_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_CLASSLINK_SLUG             "classlink"
#define HOLT_CLASSLINK_DISPLAY_NAME     "ClassLink"
#define HOLT_CLASSLINK_DEFAULT_API_BASE "https://analytics-events.apis.classlink.com"
#define HOLT_CLASSLINK_URL_LAUNCH_PATH  "/launch/v1p1/url/launch"
#define HOLT_CLASSLINK_ANON_LAUNCH_PATH "/anonLaunch/v1p0/launch"
#define HOLT_CLASSLINK_RESP_CAP         4096u

/*
 * Return 1 if HOLT_CLASSLINK_GWS_TOKEN or HOLT_CLASSLINK_ANON_TOKEN is set and
 * non-empty, else 0.
 */
int holt_fp_classlink_is_configured(void);

/*
 * Build the ClassLink Analytics+ launch URL from api_base (or default when
 * NULL/empty). When anon_token is non-NULL and non-empty, builds the anonymous
 * ingest URL with percent-encoded ?token=<anon_token>; otherwise builds the
 * identified /launch/v1p1/url/launch URL.
 * Rejects non-https bases, control characters, or buffer overflow.
 * Returns 0 on success, -1 on error.
 */
int holt_fp_classlink_build_launch_url(const char *api_base, const char *anon_token,
                                       char *out, size_t cap);

/*
 * Parse a ClassLink Analytics+ JSON response.
 *
 * - Telemetry ingest response ({"domainToken":"...","sessionId":"..."}):
 *   populates out->verdict = HOLT_VERDICT_UNKNOWN and
 *   out->category = "Analytics telemetry only (no URL verdict)", returns 0.
 * - Future/custom verdict payload with "blocked":true / "action":"block" or
 *   "blocked":false / "action":"allow": populates out->verdict and
 *   out->category, returns 0.
 * - Error payload (statusCode >= 400 or "error" field) or malformed JSON:
 *   returns -1.
 */
int holt_fp_classlink_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Reads HOLT_CLASSLINK_GWS_TOKEN or HOLT_CLASSLINK_ANON_TOKEN, POSTs the domain
 * payload to ClassLink's Analytics+ endpoint, and parses the response.
 * Returns 0 on success, -1 if unconfigured or on transport/HTTP/parse error.
 */
int holt_fp_classlink_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/*
 * Register the ClassLink probe with eng under slug "classlink" when a token
 * environment variable is set and libcurl is available.
 * Returns 0 if registered, 1 if skipped (unconfigured or no libcurl), or -1 on error.
 */
int holt_fp_classlink_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_CLASSLINK_H */
