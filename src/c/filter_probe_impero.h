/*
 * src/c/filter_probe_impero.h - Impero Backdrop MV3 classroom filter probe.
 *
 * Impero Backdrop MV3 (Chrome extension jjpmjccpemllnmgiaojaocgnakpmfgjg) does
 * not expose a public URL categorization API and ships no local blocklist.
 * Instead, it filters tabs via chrome.webNavigation.onBeforeNavigate and
 * chrome.webNavigation.onHistoryStateUpdated against tutor-pushed blockList,
 * allowList, and disableWeb policies delivered over the Backdrop Hub WebSocket
 * as "twin_desired" frames.
 *
 * Backdrop protocol (recovered from js/serviceWorker.js):
 *   1. Cluster discovery:
 *        POST https://api.global.backdrop.cloud/clusters
 *        Content-Type: application/json
 *        Body: {"device_id":"<uuid>","school_code":"<school_code>"}
 *        Reply: {"cluster_hostname":"<host>"}
 *
 *   2. Session login (shared client header Authorization: Bearer <client_token>,
 *      X-Impero-Api-Version: impero.v1, X-Device-Id: <device_id>):
 *      - Manual login (when HOLT_IMPERO_ACCESS_CODE is set):
 *          POST https://<cluster_hostname>/devices/sessions
 *          Body: {"device_id":"...","school_code":"...","username":"...",
 *                 "access_code":"...","operating_system":"chromeos"}
 *      - Automatic login (when HOLT_IMPERO_ACCESS_CODE is unset):
 *          GET  https://<cluster_hostname>/devices/automatic_login/key?school_code=...&automatic_login_username=...
 *          POST https://<cluster_hostname>/devices/automatic_login
 *          Body: {"school_code":"...","automatic_login_username":"...",
 *                 "automatic_login_hashed":"<sha256_hex(key + username)>",
 *                 "operating_system":"chromeos","dynamic_peer_server":true}
 *
 *   3. Device Twin policy:
 *        WSS <hub_url>?device_id=<device_id>&token=<hub_token>
 *        Frame: {"method":"twin_desired","payload":{"blockList":[...],
 *                "allowList":[...],"disableWeb":false}}
 *
 * Environment variables:
 *   HOLT_IMPERO_SCHOOL_CODE   Backdrop school code (required for live login)
 *   HOLT_IMPERO_USERNAME      Backdrop username (required for live login)
 *   HOLT_IMPERO_CLIENT_TOKEN  Backdrop login bearer token (required for live login;
 *                             shipped value lives in the vendor bundle at js/serviceWorker.js)
 *   HOLT_IMPERO_ACCESS_CODE   Optional manual login access code (if omitted, uses automatic_login)
 *   HOLT_IMPERO_DEVICE_ID     Optional device UUID (defaults to a fixed probe UUID)
 *   HOLT_IMPERO_TWIN_JSON     Optional pre-fetched twin_desired or ITwinSource JSON payload
 *
 * Exposed as a standalone header so the wireup worker can include it in
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_IMPERO_H
#define HOLT_FILTER_PROBE_IMPERO_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_IMPERO_SLUG           "impero"
#define HOLT_IMPERO_DISPLAY_NAME   "Impero"
#define HOLT_IMPERO_CLUSTERS_URL   "https://api.global.backdrop.cloud/clusters"
/*
 * Vendor-global Backdrop session login client bearer token, shipped identically
 * across every Impero Backdrop MV3 extension bundle at impero/js/serviceWorker.js
 * (byte offsets 36730, 427508, 428490, 455543, 456078). Not a customer secret
 * (same class as the vendor-global Qoria ContentAware key shipped across
 * linewizeConnect and smoothwall); can still be overridden at runtime via
 * HOLT_IMPERO_CLIENT_TOKEN.
 */
#define HOLT_IMPERO_CLIENT_TOKEN_ENV "HOLT_IMPERO_CLIENT_TOKEN"
#define HOLT_IMPERO_CLIENT_TOKEN     "0xBADC0FFEE"
#define HOLT_IMPERO_API_VERSION    "impero.v1"
#define HOLT_IMPERO_RESP_CAP       8192u
#define HOLT_IMPERO_MAX_LIST_ITEMS 128u
#define HOLT_IMPERO_MAX_ENTRY_LEN  256u

typedef struct holt_impero_twin {
	int disable_web;
	int has_disable_web;
	char block_list[HOLT_IMPERO_MAX_LIST_ITEMS][HOLT_IMPERO_MAX_ENTRY_LEN];
	size_t block_count;
	char allow_list[HOLT_IMPERO_MAX_LIST_ITEMS][HOLT_IMPERO_MAX_ENTRY_LEN];
	size_t allow_count;
} holt_impero_twin;

/*
 * Return 1 if either HOLT_IMPERO_TWIN_JSON is set and non-empty, or both
 * HOLT_IMPERO_SCHOOL_CODE and HOLT_IMPERO_USERNAME are set and non-empty.
 */
int holt_fp_impero_is_configured(void);

/*
 * Parse a POST https://api.global.backdrop.cloud/clusters JSON response.
 * Writes the validated cluster_hostname into host_out and returns 0 on success,
 * or -1 on error responses (e.g. {"error":true,"message":"School not found"})
 * or invalid hostnames.
 */
int holt_fp_impero_parse_cluster_response(const char *body, size_t len,
                                          char *host_out, size_t host_cap);

/*
 * Parse a Backdrop /devices/sessions or /devices/automatic_login JSON response.
 * Extracts session_id, hub_url, and hub_token. Returns 0 on success, -1 on error.
 */
int holt_fp_impero_parse_session_response(const char *body, size_t len,
                                          char *session_id_out, size_t session_id_cap,
                                          char *hub_url_out, size_t hub_url_cap,
                                          char *hub_token_out, size_t hub_token_cap);

/*
 * Parse a Backdrop Device Twin JSON message.
 * Accepts either a WebSocket envelope {"method":"twin_desired","payload":{...}}
 * or a bare ITwinSource JSON object {"blockList":...,"allowList":...,"disableWeb":...}.
 * Supports both JSON arrays and JSON objects for blockList and allowList.
 * Returns 0 on success, -1 on invalid input or non-twin WebSocket methods.
 */
int holt_fp_impero_parse_twin(const char *body, size_t len, holt_impero_twin *out);

/*
 * Evaluate a URL against a parsed Backdrop Device Twin policy using the exact
 * matching rules from Browser._evaluateUrl and Browser._matchList.
 * Returns 0 on success (populating out->verdict and out->category), -1 on invalid input.
 */
int holt_fp_impero_evaluate_url(const holt_impero_twin *twin, const char *url,
                                holt_filter_result *out);

/*
 * Clear any cached Backdrop session and Device Twin policy in memory.
 */
void holt_fp_impero_cache_free(void);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Evaluates canonical_url (or https://<host>/) against HOLT_IMPERO_TWIN_JSON or
 * a live Backdrop session fetched via HOLT_IMPERO_SCHOOL_CODE + HOLT_IMPERO_USERNAME.
 * Returns 0 on success, -1 if unconfigured or on transport/auth/parse error.
 */
int holt_fp_impero_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/*
 * Register the Impero Backdrop probe with eng under slug "impero" when
 * configured via environment variables.
 * Returns 0 if registered, 1 if skipped (unconfigured or missing libcurl for live mode),
 * or -1 on error.
 */
int holt_fp_impero_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_IMPERO_H */
