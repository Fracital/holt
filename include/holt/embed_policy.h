/*
 * holt/embed_policy.h - Embed page CSP, inline script SHA-256 hashing, CORS, and platform
 * bootstrap JSON block serialization.
 *
 * Mirrors main/src/server/holt-service.ts (loadEmbedShell, platformBlock, pageHtml, embedCsp,
 * cors) and main/src/server/platforms.ts (platformForOrigin, frameAncestors) 1:1.
 *
 * Deliberately pure: performs no filesystem or network I/O and holds no global mutable state.
 */
#ifndef HOLT_EMBED_POLICY_H
#define HOLT_EMBED_POLICY_H

#include "holt/holt.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_EMBED_MAX_SCRIPT_HASHES 32
/* "'sha256-" (8) + 44 standard base64 chars + "'" (1) + NUL (1) = 54 bytes. */
#define HOLT_EMBED_HASH_LEN          64

typedef enum holt_embed_mode {
	HOLT_EMBED_IFRAME = 0,
	HOLT_EMBED_PROXY = 1
} holt_embed_mode;

typedef struct holt_embed_links {
	const char *account;      /* Required account URL or proxy-only path. */
	const char *settings;     /* Required settings URL or proxy-only path. */
	const char *verify_email; /* Optional; NULL or "" serializes as JSON null. */
	const char *sign_in;      /* Optional; NULL or "" serializes as JSON null. */
} holt_embed_links;

typedef struct holt_embed_platform {
	const char *id;
	const char *name;
	const char *const *allowed_origins;
	size_t allowed_origin_count;
	holt_embed_links links;
	const char *token_storage_key; /* Optional; emitted only in proxy mode. */
	int chat;                      /* Non-zero when platform.chat is enabled. */
} holt_embed_platform;

typedef struct holt_embed_hashes {
	char hashes[HOLT_EMBED_MAX_SCRIPT_HASHES][HOLT_EMBED_HASH_LEN];
	size_t count;
} holt_embed_hashes;

/*
 * Scan built embed HTML for inline <script> blocks (skipping tags with a `src=` attribute,
 * `type="application/json"`, or an empty body) and compute `'sha256-<base64>'` CSP hashes
 * using holt_sha256.
 *
 * Returns 0 on success, or -1 on invalid arguments or more than HOLT_EMBED_MAX_SCRIPT_HASHES
 * inline scripts.
 */
int holt_embed_script_hashes(const char *html, size_t html_len, holt_embed_hashes *out);

/*
 * Build the strict embed Content-Security-Policy header value:
 *   - frame-ancestors: `'self'` in proxy mode, platform allowed_origins in iframe mode
 *   - script-src: `'self'` plus the inline script hashes (never `'unsafe-inline'`/`'unsafe-eval'`)
 *   - base-uri 'none'; form-action 'none'; object-src 'none'
 *   - chat-mode extensions (img-src blob:, connect-src klipy, media-src, frame-src, font-src)
 *     only when mode == HOLT_EMBED_PROXY && platform->chat != 0.
 *
 * Returns the length written (excluding NUL) on success, or -1 on error/overflow.
 */
int holt_embed_csp(const holt_embed_platform *platform, const holt_embed_hashes *hashes,
                   holt_embed_mode mode, char *out, size_t out_cap);

/*
 * Find the platform whose allowed_origins contains `origin` (ASCII case-insensitive).
 * Returns NULL if origin is empty/absent or does not match any platform.
 */
const holt_embed_platform *holt_embed_platform_for_origin(const holt_embed_platform *platforms,
                                                          size_t platform_count,
                                                          const char *origin);

/*
 * Match `origin` against platforms' allowed_origins (case-insensitive) and apply CORS headers:
 *   Access-Control-Allow-Origin: <origin>
 *   Access-Control-Allow-Methods: GET, POST, OPTIONS
 *   Access-Control-Allow-Headers: Authorization, Content-Type
 *   Access-Control-Max-Age: 600
 *   Vary: Origin
 *
 * Returns the matched platform on success, or NULL if no platform matched or resp ran out of
 * header slots (leaving resp untouched on failure).
 */
const holt_embed_platform *holt_embed_cors_apply(const holt_embed_platform *platforms,
                                                 size_t platform_count,
                                                 const char *origin,
                                                 holt_http_resp *resp);

/*
 * Emit `<script type="application/json" id="holt-platform">...</script>` with `<` escaped as
 * `\u003c` so JSON values can never break out of the script tag.
 *
 * Returns the length written (excluding NUL) on success, or -1 on error/overflow.
 */
int holt_embed_platform_block(const holt_embed_platform *platform, holt_embed_mode mode,
                              const char *home_guild, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_EMBED_POLICY_H */
