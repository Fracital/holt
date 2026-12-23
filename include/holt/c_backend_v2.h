/*
 * include/holt/c_backend_v2.h - Feature-flagged C11 backend own-accounts slice
 * (migrated from main/src/server/holt-service.ts handleOwnAccounts and
 * holt-account-api.ts, backed by holt_shm_region).
 */
#ifndef HOLT_C_BACKEND_V2_H
#define HOLT_C_BACKEND_V2_H

#include "holt/holt.h"
#include "holt/shm_region.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct holt_c_backend_v2_cfg {
	int enabled;               /* Feature flag: 1 = active (HOLT_C_BACKEND_V2=1), 0 = pass-through */
	holt_ctx *holt;            /* Core holt context for license & session verification */
	holt_shm_region *shm;      /* Shared memory region for presence, guildFolders, and WASM cache */
	const char *loader_js;     /* Optional preloaded main/loader/holt-embed.js bytes */
	size_t loader_js_len;
	const char *embed_html;    /* Optional preloaded main/dist/index.html bytes */
	size_t embed_html_len;
	const char *public_origin; /* Optional public origin for 308 redirect Location (e.g. https://holt.example) */
	const char *dist_dir;      /* Optional main/dist directory for static distFile serving */
} holt_c_backend_v2_cfg;

/* Return 1 if HOLT_C_BACKEND_V2=1 is set in the environment, else 0. */
int holt_c_backend_v2_env_enabled(void);

/*
 * Filter a Cookie header against an allowlist (NULL = keep all), matching
 * main/src/server/forward-auth.ts forwardedCookies(). Returns bytes written, or 0 if none kept.
 */
size_t holt_c_backend_v2_forwarded_cookies(const char *cookie_hdr,
                                           const char *const *allow_names,
                                           size_t allow_count,
                                           char *out, size_t out_cap);

/*
 * Parse a platform user-state JSON object into a holt_principal, matching
 * main/src/server/forward-auth.ts principalFromUserState().
 * Only trusted platforms may assert admin or discord_id.
 * Returns 1 if a signed-in principal was parsed, 0 if signed out (no id), -1 on invalid input.
 */
int holt_c_backend_v2_principal_from_user_state(const char *platform_id,
                                                const char *identity_namespace,
                                                int trusted,
                                                const char *json, size_t json_len,
                                                holt_principal *out);

/*
 * Handle HOLT_C_BACKEND_V2 routes:
 *   GET  /healthz
 *   GET  /holt-embed.js
 *   GET  /embed
 *   OPTIONS /api/...
 *   GET  /api/me
 *   POST /api/session
 *   POST /api/holt-account/presence
 *   GET/POST /api/holt-account/guild-folders
 *   GET/HEAD /avatars/<64hex>.webp
 *   GET  /_holt/api/c-backend/status
 *   GET  /_holt/api/health
 *   GET  /_holt/api/filter/vendors
 *   GET  /_holt/api/filter/check
 *   POST /_holt/api/filter/bulkcheck
 *   GET/POST /_holt/api/t/... and /_holt/api/filter/detect (client guard routes)
 *   GET  /<platform>               (308 redirect to /<platform>/)
 *   GET/HEAD /<platform>/          (proxy embed page with CSP + COEP + platform block)
 *   GET  /<platform>/_holt/api/byod/status
 *   GET  /<platform>/_holt/api/byod/resolve
 *   POST /<platform>/_holt/api/byod/invalidate
 *   GET  /<platform>/_holt/api/captcha/config
 *   POST /<platform>/_holt/api/captcha/verify
 *   GET  /<platform>/_holt/api/discord/bridge/onboarding
 *   POST /<platform>/_holt/api/discord/bridge/onboarding/responses
 *   POST /<platform>/_holt/api/discord/bridge/channel-optin
 *   POST /<platform>/_holt/api/discord/bridge/channel-optin/show-all
 *   GET  /<platform>/_holt/api/discord/bridge/presence
 *   POST /<platform>/_holt/api/discord/bridge/typing
 *   GET  /<platform>/_holt/api/discord/bridge/self-profile
 *   GET  /<platform>/_holt/api/discord/bridge/channels
 *   GET  /<platform>/_holt/api/discord/bridge/history
 *   POST /<platform>/_holt/api/discord/bridge/send
 *   GET  /<platform>/_holt/api/discord/bridge/guilds
 *   GET  /<platform>/_holt/api/discord/bridge/perms
 *   GET  /<platform>/_holt/api/discord/bridge/members
 *   GET  /<platform>/_holt/api/discord/bridge/expressions
 *   GET  /<platform>/_holt/api/discord/bridge/authors
 *   GET  /<platform>/_holt/api/discord/bridge/pins
 *   POST /<platform>/_holt/api/discord/bridge/react
 *   POST /<platform>/_holt/api/discord/bridge/edit
 *   POST /<platform>/_holt/api/discord/bridge/delete
 *   GET  /<platform>/_holt/api/discord/bridge/profile
 *   GET  /<platform>/_holt/api/discord/bridge/search
 *   GET  /<platform>/_holt/api/discord/bridge/reactors
 *   GET  /<platform>/_holt/api/discord/bridge/guild-tag
 *   GET  /<platform>/_holt/api/discord/bridge/webhook-profile
 *   GET  /<platform>/_holt/api/discord/bridge/target
 *   POST /<platform>/_holt/api/discord/bridge/forward
 *   POST /<platform>/_holt/api/discord/bridge/suppress-embeds
 *   POST /<platform>/_holt/api/discord/bridge/moderate
 *   POST /<platform>/_holt/api/discord/bridge/pin
 *   GET  /<platform>/_holt/api/discord/bridge/role-members
 *   GET  /<platform>/_holt/api/discord/bridge/posts
 *   POST /<platform>/_holt/api/discord/bridge/post
 *   POST /<platform>/_holt/api/discord/bridge/post-moderate
 *   GET/HEAD /<path> and /<platform>/<path> (static distFile serving when dist_dir is set)
 *   GET  /<platform>/_holt/me
 *   POST /<platform>/_holt/session
 *   GET  /<platform>/_holt/api/auth/me
 *   POST /<platform>/_holt/api/auth/presence
 *   POST /<platform>/_holt/api/auth/logout
 *   GET  /<platform>/_holt/api/account/profile
 *   GET  /<platform>/_holt/api/account/guild-folders
 *   POST /<platform>/_holt/api/account/guild-folders
 *   POST /<platform>/_holt/api/auth/resend-verification
 *   GET  /<platform>/_holt/api/avatars/me
 *   POST /api/platform/<id>/identities
 *   POST /api/platform/<id>/forget
 *
 * Returns 1 if handled, 0 to pass through, -1 on internal error.
 */
int holt_c_backend_v2_handle_http(const holt_c_backend_v2_cfg *cfg,
                                  const holt_http_req *req,
                                  holt_http_resp *resp);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_C_BACKEND_V2_H */
