/*
 * src/c/filter_probe_netsupport.h - NetSupport (classroom.cloud & NetSupport School) probe.
 *
 * NetSupport School Student (catalog id gcjpefhffmcgplgklffgbebganmhffje, MV3 v15.0.3.0)
 * has no public URL categorization API and no webRequest/webRequestBlocking permissions.
 * It connects over WebSocket (ws://<managed_gateway>:<port>) to a school's on-prem
 * NetSupport Gateway, sends a base64 ASCII CMD=OPEN handshake with GSK=<gatewayKey>,
 * and filters tabs locally against tutor-pushed rules delivered inside NC PLUGIN (150)
 * frames (Tab.parseWebFilter / Tab.mustFilter in js/models/Tab.js).
 *
 * NetSupport's cloud sibling extension, classroom.cloud Student (Chrome Web Store id
 * mpkdoimpgkhjcicmhmlmgboelebflpla, mapped to slug "netsupport" in tools/extnav.mjs),
 * fetches tenant internet-restrictions policy over HTTPS JSON:
 *
 *   POST https://api-<region>.classroom.cloud/api/Devices/getInternetRestrictionsConfig
 *   Headers:
 *     Content-Type: application/json
 *     Accept: application/json
 *   Body:
 *     {"DeviceID":"<device_id>","AccountID":"<account_id>"}
 *
 * Required environment variables:
 *   HOLT_NETSUPPORT_ACCOUNT_ID  classroom.cloud organisation account ID (managed options.accountID)
 *   HOLT_NETSUPPORT_DEVICE_ID   classroom.cloud registered device ID
 *
 * Optional environment variable:
 *   HOLT_NETSUPPORT_REGION      Region slug (default "uksouth", or "nsclassroomapi", or
 *                               an https:// base URL override)
 *
 * Exposed as a standalone header so the wireup worker can register it in
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_NETSUPPORT_H
#define HOLT_FILTER_PROBE_NETSUPPORT_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_NETSUPPORT_SLUG           "netsupport"
#define HOLT_NETSUPPORT_DISPLAY_NAME   "NetSupport"
#define HOLT_NETSUPPORT_DEFAULT_REGION "uksouth"
#define HOLT_NETSUPPORT_IR_PATH        "/api/Devices/getInternetRestrictionsConfig"
#define HOLT_NETSUPPORT_RESP_CAP       65536u

/*
 * Return 1 if HOLT_NETSUPPORT_ACCOUNT_ID and HOLT_NETSUPPORT_DEVICE_ID are both
 * set and non-empty, else 0.
 */
int holt_fp_netsupport_is_configured(void);

/*
 * Build the classroom.cloud getInternetRestrictionsConfig endpoint URL from region.
 *   NULL / ""          -> https://api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig
 *   "uksouth"          -> https://api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig
 *   "nsclassroomapi"   -> https://nsclassroomapi.azurewebsites.net/api/Devices/getInternetRestrictionsConfig
 *   "https://host"     -> https://host/api/Devices/getInternetRestrictionsConfig
 * Rejects http://, unsafe characters, or buffer overflow. Returns 0 on success, -1 on error.
 */
int holt_fp_netsupport_build_endpoint(const char *region, char *out, size_t cap);

/*
 * Evaluate a URL or host against a classroom.cloud getInternetRestrictionsConfig
 * JSON response body (mirroring cicregistration.js shouldBlockSiteIternetRestrictions).
 * Returns 0 on success (populating out->verdict and out->category), or -1 on invalid
 * input or error/malformed JSON.
 */
int holt_fp_netsupport_eval_ir_config(const char *body, size_t len, const char *target_url,
                                      holt_filter_result *out);

/*
 * Evaluate a URL or host against a NetSupport School Student / DNA tutor-pushed
 * web filter payload (Tab.parseWebFilter + Tab.mustFilter wire format:
 *   <webflag_char>\r\nredirect:\r\n<url>\r\ninclude:\r\n...\r\nexclude:\r\n...).
 * Returns 0 on success (populating out->verdict and out->category), or -1 on error.
 */
int holt_fp_netsupport_eval_webfilter(const char *payload, size_t len, const char *target_url,
                                      holt_filter_result *out);

/*
 * Clear the in-process cached classroom.cloud internet restrictions config.
 */
void holt_fp_netsupport_cache_free(void);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Reads HOLT_NETSUPPORT_ACCOUNT_ID, HOLT_NETSUPPORT_DEVICE_ID and optional
 * HOLT_NETSUPPORT_REGION, fetches or reuses the cached getInternetRestrictionsConfig
 * response, and evaluates canonical_url (falling back to host).
 * Returns 0 on success, -1 if unconfigured or on transport/HTTP/parse error.
 */
int holt_fp_netsupport_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Register the NetSupport probe with eng under slug "netsupport" when
 * HOLT_NETSUPPORT_ACCOUNT_ID and HOLT_NETSUPPORT_DEVICE_ID are set and libcurl
 * is available.
 * Returns 0 if registered, 1 if skipped (unconfigured or no libcurl), or -1 on error.
 */
int holt_fp_netsupport_register(holt_filter_engine *eng);

/* ---- NetSupport CTIRU Offline Blocklist (Data/ctiru.txt) ------------------------------------- */

#define HOLT_NETSUPPORT_CTIRU_SLUG         "netsupport_ctiru"
#define HOLT_NETSUPPORT_CTIRU_PRIMARY_SLUG "netsupport"
#define HOLT_NETSUPPORT_CTIRU_DISPLAY_NAME "NetSupport (CTIRU Offline List)"
#define HOLT_NETSUPPORT_CTIRU_SOURCE       "netsupport-ctiru-offline"
#define HOLT_NETSUPPORT_CTIRU_ENV_PATH     "HOLT_NETSUPPORT_CTIRU_LIST_PATH"
#define HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH "/opt/holt/extensions/netsupport/Data/ctiru.txt"
#define HOLT_NETSUPPORT_CTIRU_STAGING_PATH \
	"/home/dev/.local/share/holt/extensions-staging/netsupport/Data/ctiru.txt"
#define HOLT_NETSUPPORT_CTIRU_BLOCK_LABEL  "NetSupport CTIRU List"
#define HOLT_NETSUPPORT_CTIRU_ALLOW_LABEL  "Not in NetSupport CTIRU List"

/*
 * Look up canonical_url / host in the loaded NetSupport CTIRU offline list
 * (UTF-16LE BOM or UTF-8 Data/ctiru.txt with URL/keyword header).
 * Host-only entries match host and parent suffixes; path/query entries match exact URL
 * (scheme-agnostic, case-insensitive) so shared hosts like youtube.com are never false-blocked.
 * Returns 1 when blocked, 0 when allowed (miss), or -1 when missing, unreadable, or malformed.
 */
int holt_fp_netsupport_ctiru_lookup(const char *canonical_url, const char *host);

/*
 * Copy the path that failed to load into out (empty string if loaded).
 * Returns 0 on success, -1 if out is NULL or cap is 0.
 */
int holt_fp_netsupport_ctiru_missing_path(char *out, size_t cap);

/*
 * Probe callback matching holt_filter_provider_ops.check for the NetSupport CTIRU list.
 * Missing or malformed list files return 0 with out->verdict = HOLT_VERDICT_ERROR.
 */
int holt_fp_netsupport_ctiru_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                         const char *canonical_url, const char *host,
                                         holt_filter_result *out);

/*
 * Register the NetSupport CTIRU offline probe with eng under slug "netsupport_ctiru".
 * Returns 0 on success, -1 on error.
 */
int holt_fp_netsupport_ctiru_register(holt_filter_engine *eng);

/*
 * Release cached CTIRU sets and reset loader state so the next lookup reloads
 * from HOLT_NETSUPPORT_CTIRU_LIST_PATH or the default/staging paths.
 */
void holt_fp_netsupport_ctiru_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_NETSUPPORT_H */
