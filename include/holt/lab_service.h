/*
 * holt/lab_service.h - C11 holt-lab.service (1:1 port of lab/server.mjs) and holt.service
 * embed/iframe HTTP route handlers (/holt-embed.js, /embed, OPTIONS /api/..., POST /api/session,
 * GET /api/me).
 *
 * Threading:
 *   - holt_lab_new() / holt_lab_free() run on the main thread during startup/shutdown.
 *   - holt_lab_on_http() is thread-safe (internal mutex around bounded user/session tables;
 *     PBKDF2-HMAC-SHA256 runs outside the lock).
 *   - holt_embed_handle_http() is thread-safe provided the caller's holt_ctx and holt_jti_cache
 *     are shared safely (both are thread-safe).
 */
#ifndef HOLT_LAB_SERVICE_H
#define HOLT_LAB_SERVICE_H

#include "holt/embed_policy.h"
#include "holt/holt.h"
#include "holt/identity_token.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Lab Service Constants & Configuration ---------------------------------------------------

#define HOLT_LAB_MAX_BODY           4096u
#define HOLT_LAB_MIN_USERNAME       3u
#define HOLT_LAB_MAX_USERNAME       24u
#define HOLT_LAB_MIN_PASSWORD       8u
#define HOLT_LAB_MAX_PASSWORD       256u
#define HOLT_LAB_SALT_BYTES         16u
#define HOLT_LAB_HASH_BYTES         32u
#define HOLT_LAB_SESSION_BYTES      24u
#define HOLT_LAB_DEFAULT_ROUNDS     10000u
#define HOLT_LAB_DEFAULT_MAX_USERS  256u
#define HOLT_LAB_DEFAULT_MAX_SESS   1024u

typedef struct holt_lab_config {
	size_t max_users;       // 0 = HOLT_LAB_DEFAULT_MAX_USERS
	size_t max_sessions;    // 0 = HOLT_LAB_DEFAULT_MAX_SESS
	uint32_t pbkdf2_rounds; // 0 = HOLT_LAB_DEFAULT_ROUNDS (10000)
} holt_lab_config;

typedef struct holt_lab_ctx holt_lab_ctx;

// Allocate a thread-safe holt-lab service context. Pass cfg == NULL for defaults.
holt_lab_ctx *holt_lab_new(const holt_lab_config *cfg);
void holt_lab_free(holt_lab_ctx *lab);

/*
 * Handle holt-lab HTTP requests under /lab/:
 *   GET  /lab/                 Sign-in / sign-up test page (HTML)
 *   GET  /lab/account          Account status test page (HTML)
 *   GET  /lab/healthz          Health check ({"ok":true})
 *   POST /lab/api/auth/signup  Create user + session -> 201 {sessionToken, user}
 *   POST /lab/api/auth/login   Verify password + create session -> 200 {sessionToken, user}
 *   POST /lab/api/auth/logout  Revoke X-Lab-Session -> 200 {ok:true}
 *   GET  /lab/api/auth/me      Resolve X-Lab-Session -> 200 {authenticated, user?}
 *
 * Returns 1 if handled (path starts with "/lab/" or equals "/lab"), 0 if not owned by lab,
 * or -1 on invalid arguments or internal error.
 */
int holt_lab_on_http(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp);

// Pure RFC 8018 PBKDF2-HMAC-SHA256 helper used by holt-lab password hashing.
// Returns 0 on success, -1 on invalid arguments (iterations == 0 or dk_len == 0).
int holt_pbkdf2_hmac_sha256(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations,
                            uint8_t *dk_out, size_t dk_len);

// ---- Holt Embed / Iframe HTTP Route Handler --------------------------------------------------

typedef struct holt_embed_service_cfg {
	holt_ctx *holt;                             // Required: license check, sessions, wall clock
	const holt_embed_platform *platforms;       // Array of `platform_count` embed platforms
	const holt_identity_platform *id_platforms; // Parallel array of `platform_count` identity configs
	size_t platform_count;
	holt_jti_cache *jti_cache;                  // Optional replay cache for HS256 identity tokens
	const char *public_origin;                  // Optional Holt origin allowed for same-origin API calls
	const char *loader_js;                      // Optional holt-embed.js source (NULL = built-in stub)
	size_t loader_js_len;                       // 0 with non-NULL loader_js uses strlen(loader_js)
	const char *embed_html;                     // Optional built index.html shell (NULL = minimal shell)
	size_t embed_html_len;                      // 0 with non-NULL embed_html uses strlen(embed_html)
	const holt_embed_hashes *script_hashes;     // Optional precomputed CSP hashes; NULL = compute from embed_html
	uint32_t session_ttl_s;                     // Session TTL in seconds (0 = default 43200)
} holt_embed_service_cfg;

/*
 * Handle holt.service embed/iframe HTTP routes:
 *   GET     /holt-embed.js                  Partner loader script (X-Content-Type-Options: nosniff)
 *   GET     /embed?platform=<id>&license=   Framed embed page (license check, strict CSP, platform JSON block)
 *   OPTIONS /api/...                        CORS preflight via holt_embed_cors_apply
 *   POST    /api/session                    Origin check + license + HS256 identity token -> Holt Bearer session
 *   GET     /api/me                         Origin CORS + Bearer session -> {principal, links}
 *
 * Returns 1 if handled, 0 if path is not owned by embed routes, or -1 on internal error.
 */
int holt_embed_handle_http(const holt_embed_service_cfg *svc, const holt_http_req *req,
                           holt_http_resp *resp);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_LAB_SERVICE_H */
