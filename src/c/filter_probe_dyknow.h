/*
 * src/c/filter_probe_dyknow.h - Dyknow Cloud blocking plan and OAuth session probe.
 *
 * Dyknow Cloud (Chrome extension kmpjlilnemjciohjckjadmgmicoldglf, v7.11.38;
 * re-signed as ehldjdeaoebgafllfobddbfbfpmammmc in Securly's Omaha feed) is a
 * classroom management extension with no global URL categorization API. Teachers
 * push per-session blocking plans ("whitelist" or "blacklist") over SignalR
 * cabra `dyknow.me/application_blocking` after authenticating to:
 *
 *   1. OAuth token exchange:
 *        POST https://oauth.dyknow.me/oauth/authenticate
 *        Authorization: Basic <base64(client_id:client_secret)>
 *        Content-Type: application/json
 *        Body: {"grant_type":"http://api.dyknow.com/grant_types/tacet",
 *               "username":"...","password":"...","vanity":"...",
 *               "customer_token":"...","device_token":"","mac_addresses":"",
 *               "hostname":"","os_type":"chrome","os_description":"Chrome OS",
 *               "domain":"","client_version":"7.11.38"}
 *
 *   2. User / tenant session check:
 *        GET https://api.dyknow.me/v1/users/get?id=me&access_token=<token>
 *
 * Configuration environment variables (any one mode activates the probe):
 *   Mode A (local blocking plan JSON, no network required):
 *     HOLT_DYKNOW_PLAN_JSON       Blocking plan JSON string, or "@/path/to/plan.json"
 *
 *   Mode B (pre-authenticated token or tenant OAuth credentials):
 *     HOLT_DYKNOW_ACCESS_TOKEN       Existing Dyknow access_token
 *     HOLT_DYKNOW_USERNAME           Dyknow account email / username
 *     HOLT_DYKNOW_CUSTOMER_TOKEN     School tenant customer_token
 *     HOLT_DYKNOW_CLIENT_BASIC_AUTH  OAuth client Basic auth header ("Basic <base64(client_id:client_secret)>";
 *                                    shipped value lives in the vendor bundle at js/mjs/clients/oauth.js)
 *     HOLT_DYKNOW_PASSWORD           Optional account password
 *     HOLT_DYKNOW_VANITY             Optional school vanity name
 *     HOLT_DYKNOW_OAUTH_URL          Optional OAuth endpoint override
 *     HOLT_DYKNOW_API_BASE           Optional Core API base override
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_DYKNOW_H
#define HOLT_FILTER_PROBE_DYKNOW_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DYKNOW_SLUG              "dyknow"
#define HOLT_DYKNOW_DISPLAY_NAME      "Dyknow Cloud"
#define HOLT_DYKNOW_DEFAULT_OAUTH_URL "https://oauth.dyknow.me/oauth/authenticate"
#define HOLT_DYKNOW_DEFAULT_API_BASE  "https://api.dyknow.me"
#define HOLT_DYKNOW_GRANT_TYPE        "http://api.dyknow.com/grant_types/tacet"
/*
 * Vendor-global OAuth client Basic auth header value ("Basic <base64(client_id:client_secret)>"),
 * shipped identically across every Dyknow Cloud extension bundle at
 * dyknowCloud/js/mjs/settings.js (byte offset 535) and dyknowCloud/js/amd/settings.js
 * (byte offset 622). Not a customer secret (same class as the vendor-global Qoria
 * ContentAware key shipped across linewizeConnect and smoothwall); can still be
 * overridden at runtime via HOLT_DYKNOW_CLIENT_BASIC_AUTH.
 */
#define HOLT_DYKNOW_CLIENT_BASIC_AUTH_ENV "HOLT_DYKNOW_CLIENT_BASIC_AUTH"
#define HOLT_DYKNOW_CLIENT_BASIC_AUTH                                                              \
	"Basic M1NOOHhDZmNMdlhBam5PYk8wYlI6RTR6czVvWkF6MXJ6QXZBeWVPaTM="
#define HOLT_DYKNOW_CLIENT_VERSION    "7.11.38"
#define HOLT_DYKNOW_RESP_CAP          16384u

/*
 * Return 1 if HOLT_DYKNOW_PLAN_JSON, HOLT_DYKNOW_ACCESS_TOKEN, or both
 * HOLT_DYKNOW_USERNAME and HOLT_DYKNOW_CUSTOMER_TOKEN are set and non-empty.
 */
int holt_fp_dyknow_is_configured(void);

/*
 * Build the JSON request body for POST https://oauth.dyknow.me/oauth/authenticate
 * matching js/mjs/clients/oauth.js and js/mjs/settings.js.
 * Returns 0 on success, -1 on invalid args or buffer overflow.
 */
int holt_fp_dyknow_build_oauth_body(const char *username, const char *password,
                                    const char *vanity, const char *customer_token,
                                    char *out, size_t cap);

/*
 * Extract access_token from a Dyknow OAuth JSON response.
 * Returns 0 on success, -1 on missing token, error payload, or overflow.
 */
int holt_fp_dyknow_parse_oauth_response(const char *body, size_t len,
                                        char *token_out, size_t token_cap);

/*
 * Evaluate canonical_url / host against a Dyknow Cloud blocking plan JSON
 * payload (either bare {"type":"whitelist"|"blacklist","bundles":[...]} or
 * wrapped {"payload":{...}}) using BlockingManager / UrlFilter semantics.
 *
 * Always allows Dyknow core whitelist entries (studentontask.com,
 * securly.com/blocked). Returns 0 on success (populating out->verdict and
 * out->category), or -1 on invalid input or malformed JSON.
 */
int holt_fp_dyknow_eval_plan(const char *plan_json, size_t plan_len,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out);

/*
 * Clear the in-process cached Dyknow OAuth access token.
 */
void holt_fp_dyknow_token_cache_free(void);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Evaluates HOLT_DYKNOW_PLAN_JSON when set, otherwise validates the configured
 * Dyknow OAuth / API session. Returns 0 on success, -1 if unconfigured or on error.
 */
int holt_fp_dyknow_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/*
 * Register the Dyknow Cloud probe with eng under slug "dyknow" when configured.
 * Returns 0 if registered, 1 if skipped (unconfigured), or -1 on error.
 */
int holt_fp_dyknow_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DYKNOW_H */
