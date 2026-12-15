/*
 * holt/identity_token.h - HS256 identity token verification and bounded jti replay cache.
 *
 * Mirrors main/src/server/identity-token.ts 1:1. Verifies short-lived platform-signed HS256
 * JWTs and mints a holt_principal while enforcing the platform.trusted boundary:
 *   - Trusted platforms (operator-run): validated HTTPS avatar goes into principal.avatar.
 *   - Untrusted partner platforms: validated HTTPS avatar goes into principal.avatar_source
 *     only (principal.avatar stays empty).
 *   - Identity tokens never populate discord_id or admin (those come only from forward-auth
 *     on trusted platforms).
 */
#ifndef HOLT_IDENTITY_TOKEN_H
#define HOLT_IDENTITY_TOKEN_H

#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_ID_TOKEN_MAX_TTL_SECONDS      600
#define HOLT_ID_TOKEN_CLOCK_SKEW_SECONDS   60
#define HOLT_ID_TOKEN_NAME_MAX             80
#define HOLT_ID_TOKEN_SUB_MAX              128
#define HOLT_ID_TOKEN_JTI_MAX              128
#define HOLT_ID_TOKEN_TIER_MAX             32
#define HOLT_ID_TOKEN_DEFAULT_JTI_CAP      4096

enum holt_id_token_status {
	HOLT_ID_OK = 0,
	HOLT_ID_ERR_INVALID_ARG,
	HOLT_ID_ERR_DISABLED,
	HOLT_ID_ERR_BAD_TOKEN,
	HOLT_ID_ERR_WRONG_ISSUER,
	HOLT_ID_ERR_WRONG_AUDIENCE,
	HOLT_ID_ERR_IAT_REQUIRED,
	HOLT_ID_ERR_EXP_REQUIRED,
	HOLT_ID_ERR_FUTURE,
	HOLT_ID_ERR_EXPIRED,
	HOLT_ID_ERR_TTL_TOO_LONG,
	HOLT_ID_ERR_SUB_REQUIRED,
	HOLT_ID_ERR_SUB_MALFORMED,
	HOLT_ID_ERR_NAME_REQUIRED,
	HOLT_ID_ERR_AVATAR_MALFORMED,
	HOLT_ID_ERR_AVATAR_NOT_HTTPS,
	HOLT_ID_ERR_TIER_MALFORMED,
	HOLT_ID_ERR_JTI_MALFORMED,
	HOLT_ID_ERR_REPLAY
};

typedef struct holt_identity_platform {
	const char *id;                 // Platform slug (e.g. "partner")
	const char *identity_namespace; // Principal key namespace (e.g. "partner")
	const char *issuer;             // Expected JWT `iss` (NULL or "" disables identity tokens)
	const char *secret;             // HS256 shared secret (NULL or "" disables identity tokens)
	int trusted;                    // 1 only for operator-run platforms; 0 for partners
} holt_identity_platform;

typedef struct holt_jti_cache holt_jti_cache;

// Allocate a thread-safe bounded jti single-use replay cache.
// Pass max_entries == 0 to use HOLT_ID_TOKEN_DEFAULT_JTI_CAP.
holt_jti_cache *holt_jti_cache_new(size_t max_entries);
void holt_jti_cache_free(holt_jti_cache *cache);
size_t holt_jti_cache_size(holt_jti_cache *cache);
void holt_jti_cache_clear(holt_jti_cache *cache);

// Return a static error string matching identity-token.ts error messages.
const char *holt_id_token_status_str(enum holt_id_token_status status);

// Verify an HS256 platform identity token at wall-clock time `now_sec` (Unix seconds).
// Populates `out` on HOLT_ID_OK; zeroes `out` on error.
enum holt_id_token_status holt_verify_identity_token(const char *token,
                                                     const holt_identity_platform *platform,
                                                     holt_jti_cache *jti_cache,
                                                     int64_t now_sec,
                                                     holt_principal *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_IDENTITY_TOKEN_H */
