/*
 * src/c/filter_probe_prisma.h - Prisma Access Browser (Talon / PANW AUF) URL lookup probe.
 *
 * Reversed from the shipped Prisma Browser Extension v1.9387.0
 * (id dbpnkcjkchadgbgihmmolkjcgjkodoaf, background.js).
 *
 * The extension supports two URL categorization backends:
 *   1. PANW AUF (primary, gated by feature flag extension.tw-10568.ff-889.enabled):
 *        GET https://classifier-auf.talon-sec.com/url/lookup/talon?url=<encoded-url>
 *        Headers:
 *          Content-Type: application/json
 *          X-Talon-Signature: <JWT>
 *          X-Talon-TraceId: <uuid>
 *          X-Talon-Integrity: false
 *      The JWT is minted by the tenant IDM service:
 *        GET https://idm.talon-sec.com/api/v1/auf/jwt  -> {"token":"<jwt>"}
 *      or locally signed (HS256, iss="pab-extension", aud="pab-cdn", 4-day exp)
 *      with the HMAC key from:
 *        GET https://idm.talon-sec.com/api/v1/auf/key  -> {"key":"<secret>"}
 *      Both IDM endpoints require an authenticated Prisma Access Browser tenant
 *      session and return HTTP 403 without one.
 *
 *   2. Legacy Webroot/BrightCloud proxy (fallback):
 *        GET https://classifier.talon-sec.com/getinfo?url=<encoded-url>
 *      No client auth headers; the server-side credential
 *      (<vendor-account#tenant#user>) is inactive (HTTP 200 with
 *      JSON status 401, error_code 1042 InactiveUserCredentials).
 *
 * Required environment variables (at least one):
 *   HOLT_PRISMA_AUF_JWT   Pre-minted X-Talon-Signature JWT for classifier-auf.talon-sec.com
 *   HOLT_PRISMA_AUF_KEY   HS256 signing key from /api/v1/auf/key (used to mint a local JWT)
 *
 * Optional environment variable:
 *   HOLT_PRISMA_AUF_URL   Override lookup endpoint
 *                         (default "https://classifier-auf.talon-sec.com/url/lookup/talon")
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_PRISMA_H
#define HOLT_FILTER_PROBE_PRISMA_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_PRISMA_SLUG             "prisma"
#define HOLT_PRISMA_DISPLAY_NAME     "Prisma Browser"
#define HOLT_PRISMA_DEFAULT_AUF_URL  "https://classifier-auf.talon-sec.com/url/lookup/talon"
#define HOLT_PRISMA_RESP_CAP         16384u

/*
 * PANW Recommended URL Filtering Action from the official PAN-DB category table.
 */
typedef enum {
	HOLT_PANDB_ACTION_ALERT = 0,
	HOLT_PANDB_ACTION_BLOCK = 1,
} holt_pandb_action;

/* Flags distinguishing dynamic, deprecated-parent, meta, and unknown PAN-DB entries. */
#define HOLT_PANDB_FLAG_NONE              0u
#define HOLT_PANDB_FLAG_DYNAMIC_RISK      (1u << 0) /* Dynamically assigned by PAN-DB; cannot be recategorized */
#define HOLT_PANDB_FLAG_DEPRECATED_PARENT (1u << 1) /* Deprecated parent category; granular leaves take precedence */
#define HOLT_PANDB_FLAG_META              (1u << 2) /* Inline/risk tag skipped when selecting primary content category */
#define HOLT_PANDB_FLAG_UNKNOWN           (1u << 3) /* Uncategorized or unresolved lookup state */

/* Sentinel ID for canonical PAN-DB categories without a published numeric ID. */
#define HOLT_PANDB_ID_NONE (-1)

typedef struct {
	int               id;
	const char       *name;
	const char       *slug;
	holt_pandb_action recommended_action;
	unsigned int      flags;
} holt_pandb_cat_info;

/*
 * Return 1 if HOLT_PRISMA_AUF_JWT or HOLT_PRISMA_AUF_KEY is set and non-empty, else 0.
 */
int holt_fp_prisma_is_configured(void);

/*
 * Return the full canonical PAN-DB category table (90 entries matching PANW's
 * Advanced URL Filtering documentation). If out_count is non-NULL, writes the
 * entry count there.
 */
const holt_pandb_cat_info *holt_fp_prisma_pandb_table(size_t *out_count);

/*
 * Look up a PAN-DB category entry by numeric ID, or NULL if not found.
 * Never matches name-only entries (id == HOLT_PANDB_ID_NONE).
 */
const holt_pandb_cat_info *holt_fp_prisma_pandb_lookup(int cat_id);

/*
 * Look up a PAN-DB category entry by canonical display name, PAN-OS slug, or
 * compact alphanumeric alias (for example "Browser Runtime Attack",
 * "browser-runtime-attack", "Not-Resolved", "not-resolved", or
 * "newly-registered-domain"). Returns NULL if unrecognized.
 */
const holt_pandb_cat_info *holt_fp_prisma_pandb_lookup_by_name(const char *name_or_slug);

/*
 * Map a numeric PAN-DB category ID to its exact PANW display name, or "Unknown"
 * if the ID is unrecognized. Never returns NULL.
 */
const char *holt_fp_prisma_pandb_cat_name(int cat_id);

/*
 * Return 1 if entry is a blockable leaf category per PANW's recommended action
 * (Block, and not a deprecated parent, dynamic risk, or meta tag), else 0.
 */
int holt_fp_prisma_pandb_entry_is_blockable(const holt_pandb_cat_info *entry);

/*
 * Return 1 if cat_id resolves to a blockable leaf category, else 0.
 */
int holt_fp_prisma_pandb_is_blockable(int cat_id);

/*
 * Mint an HS256 X-Talon-Signature JWT from a signing key (from /api/v1/auf/key)
 * using the bundle's exact claims: alg="HS256", iss="pab-extension", aud="pab-cdn",
 * iat=now_sec, exp=now_sec + 4*86400.
 * Returns 0 on success, -1 on invalid input or buffer overflow.
 */
int holt_fp_prisma_mint_auf_jwt(const char *key, int64_t now_sec, char *out, size_t cap);

/*
 * Parse a Prisma Access Browser categorization response (either PANW AUF JSON from
 * classifier-auf.talon-sec.com/url/lookup/talon or legacy Webroot JSON from
 * classifier.talon-sec.com/getinfo).
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, unsuccessful status (including status 401 / InactiveUserCredentials),
 * or missing category fields.
 */
int holt_fp_prisma_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Reads HOLT_PRISMA_AUF_JWT (or mints an HS256 JWT from HOLT_PRISMA_AUF_KEY),
 * queries classifier-auf.talon-sec.com/url/lookup/talon?url=https://<host>,
 * and parses the JSON response.
 * Returns 0 on success, -1 if unconfigured or on transport/HTTP/parse error.
 */
int holt_fp_prisma_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/*
 * Register the Prisma Access Browser AUF probe with eng under slug "prisma"
 * when HOLT_PRISMA_AUF_JWT or HOLT_PRISMA_AUF_KEY is set and libcurl is available.
 * Returns 0 if registered, 1 if skipped (unconfigured or no libcurl), or -1 on error.
 */
int holt_fp_prisma_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_PRISMA_H */
