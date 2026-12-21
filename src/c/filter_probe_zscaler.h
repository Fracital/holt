/*
 * src/c/filter_probe_zscaler.h - Zscaler Internet Access (ZIA) OneAPI URL lookup
 * probe, predefined 110-category vocabulary, per-tenant live urlCategories cache,
 * Site Review lookup parser (zurldblist/thirdPartyList), and Zulu report parser.
 *
 * Public unauthenticated surface (verified 2026-12-21 from 91.199.82.174):
 *   - POST https://sitereview.zscaler.com/api/lookup and GET /api/urlCategories
 *     return HTTP 403 (431 bytes, Server: Zscaler) even from real Chrome 158 (CDP).
 *     The SPA's own locale bundle (GET /locale/messages/en-US.json, HTTP 200,
 *     3216662 bytes) maps HTTP 403/404 to SITE_REVIEW_ACCESS_UNAVAILABLE_ERROR:
 *     "Site review service is available for Zscaler customers only. Ensure you
 *     go through Zscaler cloud to access this site."
 *   - GET https://zulu.zscaler.com/api/urlCategories returns HTTP 404 (12566 bytes).
 *     POST https://zulu.zscaler.com/ (form with url + session csrf_token -> 302
 *     /report/<uuid> -> 200 HTML) is live with no auth, but is a ThreatLabz
 *     malware/phishing risk analyzer (Benign on porn.com and casino.com; PHISHING
 *     and MALWARE on testsafebrowsing.appspot.com/s/malware.html and
 *     malware.wicar.org), not a ZIA URL content-category filter.
 *   - GET https://threatlibrary.zscaler.com/api/threats returns HTTP 200 (12176
 *     bytes) as a threat signature encyclopedia, not a per-host URL classifier.
 *
 * ChromeOS has no web-filter extension in the holt catalog (it uses the Android
 * Zscaler Client Connector app). Programmatic categorization requires a ZIA tenant
 * via OneAPI (ZIdentity):
 *
 *   1. OAuth2 Client Credentials token:
 *        POST https://<vanity_domain>.zslogin.net/oauth2/v1/token
 *        Content-Type: application/x-www-form-urlencoded
 *        Body: grant_type=client_credentials&client_id=...&client_secret=...
 *              &audience=https%3A%2F%2Fapi.zscaler.com
 *      (Legacy route POST https://api.zsapi.net/zia/api/v1/authenticate with JSON
 *       {"username","password","apiKey"} returns 401 without valid legacy creds.)
 *
 *   2. Optional live category table (IP-allowlisted; falls back to compiled-in table):
 *        GET https://api.zsapi.net/zia/api/v1/urlCategories
 *        Authorization: Bearer <access_token>
 *
 *   3. ZIA URL lookup:
 *        POST https://api.zsapi.net/zia/api/v1/urlLookup
 *        Authorization: Bearer <access_token>
 *        Content-Type: application/json
 *        Body: ["<host>"]
 *
 * Required environment variables:
 *   HOLT_ZSCALER_TENANT        ZIdentity vanity domain (e.g. "acme" or "acme.zslogin.net")
 *   HOLT_ZSCALER_CLIENT_ID     ZIdentity OneAPI OAuth2 client ID
 *   HOLT_ZSCALER_CLIENT_SECRET ZIdentity OneAPI OAuth2 client secret
 *
 * Optional environment variable:
 *   HOLT_ZSCALER_API_BASE      Override OneAPI gateway base (default "https://api.zsapi.net")
 */
#ifndef HOLT_FILTER_PROBE_ZSCALER_H
#define HOLT_FILTER_PROBE_ZSCALER_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_ZSCALER_SLUG             "zscaler"
#define HOLT_ZSCALER_DISPLAY_NAME     "Zscaler"
#define HOLT_ZSCALER_DEFAULT_API_BASE "https://api.zsapi.net"
#define HOLT_ZSCALER_LOOKUP_PATH      "/zia/api/v1/urlLookup"
#define HOLT_ZSCALER_CATS_PATH        "/zia/api/v1/urlCategories"
#define HOLT_ZSCALER_OAUTH_AUDIENCE   "https://api.zscaler.com"
#define HOLT_ZSCALER_RESP_CAP         8192u
#define HOLT_ZSCALER_CATS_RESP_CAP    (256u * 1024u)
#define HOLT_ZSCALER_CAT_COUNT        110u
#define HOLT_ZSCALER_LIVE_CAT_MAX     512u
#define HOLT_ZSCALER_CAT_TTL_MS       (3600u * 1000u)
#define HOLT_ZSCALER_CAT_FAIL_TTL_MS  (300u * 1000u)

typedef struct holt_zs_live_cat {
	int id;
	char name[64];
	char super_category[64];
} holt_zs_live_cat;

/*
 * Return the number of compiled-in predefined Zscaler ZIA leaf categories (110).
 */
size_t holt_fp_zscaler_cat_count(void);

/*
 * Map a numeric Zscaler ZIA category val (id) to its leaf category name.
 * Returns "Unknown" for any id not in the compiled-in table; never returns NULL.
 */
const char *holt_fp_zscaler_cat_name(int id);

/*
 * Map a numeric Zscaler ZIA category val (id) to its superCategory name.
 * Returns "Unknown" for any id not in the compiled-in table; never returns NULL.
 */
const char *holt_fp_zscaler_cat_super(int id);

/*
 * Map a Zscaler ZIA leaf category name (case-insensitive) to its superCategory.
 * Returns "Unknown" if the name is NULL, empty, or not in the compiled-in table;
 * never returns NULL.
 */
const char *holt_fp_zscaler_cat_super_by_name(const char *name);

/*
 * Map a Zscaler ZIA leaf category name (case-insensitive) to its numeric val.
 * Returns -1 if not found.
 */
int holt_fp_zscaler_cat_id_by_name(const char *name);

/*
 * Return 1 if super_cat (case-insensitive) is a block-worthy Zscaler ZIA
 * superCategory, else 0.
 */
int holt_fp_zscaler_super_is_blocked(const char *super_cat);

/*
 * Parse a JSON array returned by GET /zia/api/v1/urlCategories into out[0..max_out).
 * Extracts each entry's "id" (leaf name), "val" (numeric id), and "superCategory".
 * Returns 0 on success (with *count_out set), or -1 on malformed input.
 */
int holt_fp_zscaler_cat_parse_json(const char *json, size_t len,
                                   holt_zs_live_cat *out, size_t max_out,
                                   size_t *count_out);

/*
 * Store a parsed GET /zia/api/v1/urlCategories response in the per-tenant cache.
 * Returns the number of entries cached (>= 1), or -1 on error.
 */
int holt_fp_zscaler_cat_cache_load(const char *tenant, const char *json, size_t len);

/*
 * Record a failed live GET /zia/api/v1/urlCategories attempt for tenant so the
 * probe falls back to the compiled-in table without retrying on every lookup.
 */
void holt_fp_zscaler_cat_cache_note_failure(const char *tenant);

/*
 * Return 1 if the per-tenant cache already has a fresh live table or an active
 * failure backoff for tenant, else 0.
 */
int holt_fp_zscaler_cat_cache_is_fresh(const char *tenant);

/*
 * Tenant-aware lookups: check the per-tenant live cache first when tenant matches,
 * then fall back to the compiled-in 110-entry table. Writes "Unknown" when unmapped.
 */
const char *holt_fp_zscaler_cat_name_for_tenant(const char *tenant, int id,
                                                char *out, size_t cap);
const char *holt_fp_zscaler_cat_super_by_name_for_tenant(const char *tenant, const char *name,
                                                         char *out, size_t cap);

/*
 * Clear and free the in-memory per-tenant live category cache.
 */
void holt_fp_zscaler_cat_cache_free(void);

/*
 * Return 1 if HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID and
 * HOLT_ZSCALER_CLIENT_SECRET are all set and non-empty, else 0.
 */
int holt_fp_zscaler_is_configured(void);

/*
 * Build the ZIdentity OAuth2 token endpoint URL from HOLT_ZSCALER_TENANT.
 * Accepts either a bare vanity domain ("acme" -> "https://acme.zslogin.net/oauth2/v1/token")
 * or a full hostname ("acme.zslogin.net" -> "https://acme.zslogin.net/oauth2/v1/token"),
 * stripping an optional "https://" prefix and trailing slashes.
 * Returns 0 on success, -1 on invalid tenant characters or buffer overflow.
 */
int holt_fp_zscaler_build_token_url(const char *tenant, char *out, size_t cap);

/*
 * Parse a Zscaler ZIA /zia/api/v1/urlLookup JSON response.
 *
 * Handles `urlClassificationsWithSecurityAlert` (authoritative BLOCK when non-empty
 * with a non-sentinel alert) and `urlClassifications` as separate JSON string arrays.
 * An empty `urlClassifications` array (with no security alert) yields
 * HOLT_VERDICT_UNKNOWN ("Uncategorized"), never a false BLOCK.
 * Returns 0 on success (populating out->verdict and out->category), or -1 on error.
 */
int holt_fp_zscaler_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Tenant-aware variant of holt_fp_zscaler_parse_response() that resolves leaf
 * superCategories through the per-tenant live cache before falling back to the
 * compiled-in table.
 */
int holt_fp_zscaler_parse_response_for_tenant(const char *tenant, const char *body,
                                              size_t len, holt_filter_result *out);

/*
 * Compatibility alias for the old inline parser name, so existing callers and
 * the shared parser test keep working after the probe moved to its own file.
 */
int holt_fp_zscaler_parse_lookup(const char *body, size_t len, holt_filter_result *out);

/*
 * Parse a Zscaler Site Review POST /api/lookup JSON response:
 *   {"https://porn.com":{"zurldblist":["PORNOGRAPHY"],"thirdPartyList":[],"application":null}}
 * Mirrors the SPA consumer (bundlee48378984e5e.js): prefers zurldblist when non-empty,
 * else falls back to thirdPartyList. Rejects error objects carrying "code".
 * Returns 0 on success (populating out->verdict and out->category), or -1 on error.
 */
int holt_fp_zscaler_parse_sitereview(const char *body, size_t len, holt_filter_result *out);

/*
 * Parse a Zscaler Zulu URL Risk Analyzer HTML report (GET /report/<uuid>).
 * Extracts "Zscaler Malicious URL" and "Zscaler Inline" threat categories (e.g.
 * PHISHING, MALWARE) and the overall Malicious/Benign banner. Returns BLOCK on a
 * Zscaler threat match or Malicious banner, UNKNOWN ("Benign (Zulu risk only)") on
 * Benign with no threat match (never false ALLOW for content-filter categories), or
 * -1 / HOLT_VERDICT_ERROR on incomplete/queued/malformed HTML.
 */
int holt_fp_zscaler_parse_zulu_report(const char *html, size_t len, holt_filter_result *out);

/*
 * Clear the in-process cached OAuth2 access token and per-tenant category cache.
 */
void holt_fp_zscaler_token_cache_free(void);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Reads HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID and HOLT_ZSCALER_CLIENT_SECRET,
 * fetches or reuses a cached ZIdentity Bearer token, opportunistically refreshes
 * /zia/api/v1/urlCategories (falling back to the compiled-in table on error),
 * POSTs ["<host>"] to /zia/api/v1/urlLookup, and parses the response.
 * Returns 0 on success, -1 if unconfigured or on transport/OAuth/HTTP/parse error.
 */
int holt_fp_zscaler_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);

/*
 * Register the Zscaler ZIA OneAPI probe with eng under slug "zscaler" when all
 * three required environment variables are set and libcurl is available.
 * Returns 0 if registered, 1 if skipped (unconfigured or no libcurl), or -1 on error.
 */
int holt_fp_zscaler_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_ZSCALER_H */
