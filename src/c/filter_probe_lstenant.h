/*
 * src/c/filter_probe_lstenant.h - Per-tenant Lightspeed taxonomy and policy cache.
 *
 * Lightspeed tenants do not share a single category vocabulary or block policy:
 * the same numeric category ID maps to different labels across tenants (for
 * example, ID 85 is "search" in 62-2124-A000 and "SafeSearch" in 62-2201-A000),
 * and each tenant defines its own blocked category list via the Relay policy
 * endpoint. This module caches both per customer_id so hot-path lookups never
 * block on network I/O or mix labels across tenants.
 */
#ifndef HOLT_FILTER_PROBE_LSTENANT_H
#define HOLT_FILTER_PROBE_LSTENANT_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_LSTENANT_DEFAULT_CUSTOMER_ID "62-2124-A000"
#define HOLT_LSTENANT2_CUSTOMER_ID        "62-2201-A000"
#define HOLT_LSTENANT3_CUSTOMER_ID        "60-4811-A000"
#define HOLT_LSTENANT_DEFAULT_AGENT_ID    "0ef9b862-b74f-4e8d-8aad-be549c5f452a"
#define HOLT_LSTENANT_DEFAULT_API_KEY     "Yw5wQkjKOp8dKs8Xqwouy2M02IMEXpla5MfLcQwq"
#define HOLT_LSTENANT_PUBKEY_B64          "EL37vf6CEFtOP+141jvhQhNmHTQtQovjLxdTPBlZYTw="
#define HOLT_LSTENANT_AGENT_VERSION       "4.4.12.1796693097"

#define HOLT_LSTENANT2_SLUG               "lightspeed_b"
#define HOLT_LSTENANT2_PRIMARY_SLUG       "lightspeed"
#define HOLT_LSTENANT2_DISPLAY_NAME       "Lightspeed (Tenant B)"

#define HOLT_LSTENANT3_SLUG               "lightspeed_c"
#define HOLT_LSTENANT3_PRIMARY_SLUG       "lightspeed"
#define HOLT_LSTENANT3_DISPLAY_NAME       "Lightspeed (Tenant C)"

#define HOLT_LSTENANT_RELAY_URL           "wss://production-gc.lsfilter.com"
#define HOLT_LSTENANT_TAX_BASE            "https://lsrelay-config-production.s3.amazonaws.com"
#define HOLT_LSTENANT_POLICY_URL          "https://devices.filter.relay.school/filter/chrome/v2/user_policy"
#define HOLT_LSTENANT_TAX_MAX_CAP         (256u * 1024u)
#define HOLT_LSTENANT_POLICY_MAX_CAP      (1024u * 1024u)
#define HOLT_LSTENANT_MAX_CATS            512u
#define HOLT_LSTENANT_MAX_TENANTS         8u
#define HOLT_LSTENANT_DISTRICT_MAX        128u
#define HOLT_LSTENANT_TTL_MS              (6u * 3600u * 1000u)
#define HOLT_LSTENANT_FAIL_BACKOFF_MS     (60u * 1000u)

/* Validate customer_id characters so untrusted input cannot inject URLs. */
int holt_fp_lstenant_valid_customer_id(const char *customer_id);

/*
 * Derive the S3 taxonomy URL for customer_id:
 *   https://lsrelay-config-production.s3.amazonaws.com/<sha256(customer_id)>/categories.json
 * Returns 0 on success, -1 on invalid customer_id or insufficient buffer.
 */
int holt_fp_lstenant_taxonomy_url(const char *customer_id, char *out, size_t out_cap);

/*
 * Parse a tenant's categories.json payload (either the flat {"id":"label"} map
 * or an array of {"id":N,"name":"..."} objects) and cache it under customer_id.
 * Returns the number of cached entries (>= 0) on success, -1 on invalid input.
 */
int holt_fp_lstenant_parse_taxonomy(const char *customer_id, const char *json, size_t len);

/*
 * Build the block_page_settings.json URL for a tenant. It lives under the same
 * sha256(customer_id) prefix as categories.json and carries the tenant's own
 * block-page branding, so its block_screen_name is the district name.
 * Returns 0 on success, -1 on invalid customer_id or insufficient buffer.
 */
int holt_fp_lstenant_blockpage_url(const char *customer_id, char *out, size_t out_cap);

/*
 * Parse a block_page_settings.json payload and cache the district name
 * (block_screen_name) under customer_id.
 * Returns 0 on success, -1 when the payload has no usable name.
 */
int holt_fp_lstenant_parse_blockpage(const char *customer_id, const char *json, size_t len);

/*
 * Copy the cached district name for customer_id into out.
 * Returns 0 on success, -1 when the tenant was never fetched or out is too
 * small. The name is copied rather than returned as a pointer because the
 * cache slot can be evicted and reused while the caller still holds it.
 */
int holt_fp_lstenant_district_copy(const char *customer_id, char *out, size_t out_cap);

/*
 * Fetch and cache block_page_settings.json for an explicitly configured
 * customer_id. A failure is not fatal: the taxonomy and policy paths work
 * without the district label. Returns 0 when cached, -1 on error.
 */
int holt_fp_lstenant_load_blockpage(const char *customer_id);

/*
 * Fetch and cache categories.json for an explicitly configured customer_id.
 * Bounded in size and time, with TTL caching and failure backoff so concurrent
 * or repeated calls do not stampede S3. Returns 0 when cached, -1 on error.
 */
int holt_fp_lstenant_load_taxonomy(const char *customer_id);

/*
 * Look up a category ID strictly in the cached taxonomy for customer_id.
 * Never performs network I/O and never falls back to another tenant.
 * Returns scratch on hit, NULL on miss.
 */
const char *holt_fp_lstenant_lookup_cached(const char *customer_id, int id,
                                           char *scratch, size_t cap);

/*
 * Resolve a category ID for customer_id without network I/O.
 * Uses the cached taxonomy for customer_id when loaded. When not loaded, falls
 * back to the compiled-in default tenant (62-2124-A000) table only for the
 * default tenant; unloaded non-default tenants return "Unknown" rather than a
 * wrong tenant's label. Always returns "Unknown" for ID 0; never returns NULL.
 */
const char *holt_fp_lstenant_cat_name(const char *customer_id, int id,
                                      char *scratch, size_t cap);

/*
 * Parse a Relay user_policy JSON body and cache content_filter.categories.blocked
 * under customer_id. Returns the number of blocked IDs (>= 0) on success, -1 on
 * invalid input or missing blocked array.
 */
int holt_fp_lstenant_parse_policy(const char *customer_id, const char *json, size_t len);

/*
 * Fetch and cache the tenant's blocked category list from the Relay policy API.
 * Uses HOLT_LIGHTSPEED_API_KEY when set, otherwise the vendor-shared default key.
 * Bounded in size and time with TTL caching and failure backoff.
 * Returns 0 when a policy is cached, -1 on error.
 */
int holt_fp_lstenant_load_policy(const char *customer_id);

/*
 * Test whether id is blocked under the cached policy for customer_id.
 * Never performs network I/O.
 * Returns 1 if blocked, 0 if allowed, or -1 if no non-empty policy is cached
 * (signaling the caller to fall back to the static block table).
 */
int holt_fp_lstenant_policy_is_blocked(const char *customer_id, int id);

/* Static fallback block decision used only when a tenant's live policy is unavailable. */
int holt_fp_lstenant_static_is_blocked(int id);

/*
 * Decode HOLT_LSTENANT_PUBKEY_B64 into raw Ed25519 public key bytes.
 * Returns 0 iff the literal decodes to exactly 32 bytes, -1 otherwise.
 */
int holt_fp_lstenant_pubkey_bytes(uint8_t out[32], size_t *out_len);

/*
 * Build the canonical JSON signed payload for a Lightspeed relay reply:
 * removes the top-level "signature" member, recursively sorts all object keys
 * lexicographically, and emits compact JSON without extraneous whitespace.
 * Returns 0 on success (writing a NUL-terminated string to out), -1 on
 * malformed JSON or insufficient buffer capacity.
 */
int holt_fp_lstenant_canonical_signed_json(const char *body, size_t len,
                                           char *out, size_t out_cap, size_t *out_len);

/*
 * Check whether a Lightspeed relay reply has action "host_lookup" and a
 * "nonce" member matching expected_nonce. Returns 1 on match, 0 otherwise.
 */
int holt_fp_lstenant_reply_matches_nonce(const char *body, size_t len,
                                         const char *expected_nonce);

/*
 * Parse a Lightspeed relay reply for customer_id using the tenant's cached
 * taxonomy and cached policy (falling back to the static block table if the
 * policy is absent or empty). Sets out->verdict to HOLT_VERDICT_ERROR and
 * returns -1 if the reply carries no category.
 */
int holt_fp_lstenant_parse_reply(const char *customer_id, const char *body, size_t len,
                                 holt_filter_result *out);

/*
 * Same as holt_fp_lstenant_parse_reply, but first verifies that the reply
 * matches expected_nonce. Rejects mismatched or missing nonces with
 * HOLT_VERDICT_ERROR and returns -1.
 */
int holt_fp_lstenant_parse_reply_checked(const char *customer_id, const char *expected_nonce,
                                         const char *body, size_t len,
                                         holt_filter_result *out);

/* Clear all cached taxonomies and policies (used on shutdown and in tests). */
void holt_fp_lstenant_cache_clear(void);

/*
 * Execute a live Lightspeed Relay WebSocket check for an explicit tenant.
 * Defined in filter_vendor_probes.c so primary and secondary tenants share one
 * wire implementation.
 */
int holt_fp_lightspeed_check_tenant(const char *customer_id, const char *agent_id,
                                    const char *host, holt_filter_result *out);

/* Second- and third-tenant probe callbacks registered in filter_probe_secondtenant. */
int holt_fp_lightspeed2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);
int holt_fp_lightspeed3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_LSTENANT_H */
