/*
 * tests/c/test_identity_token.c - unit tests for HS256 identity token verification,
 * claim validation, platform.trusted boundary, and thread-safe bounded jti replay cache.
 */
#include "holt/identity_token.h"
#include "internal.h"
#include "test.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

static const char TEST_SECRET[] = "ssssssssssssssssssssssssssssssssssssssss";
static const int64_t TEST_NOW = 1800000000LL;

static holt_identity_platform make_platform(int trusted) {
	holt_identity_platform p;
	p.id = "partner";
	p.identity_namespace = "partner";
	p.issuer = "https://partner.example";
	p.secret = TEST_SECRET;
	p.trusted = trusted;
	return p;
}

static void sign_payload(const char *payload, const char *secret, char *out, size_t out_cap) {
	CHECK_EQ(holt_jwt_sign_hs256(payload, secret, out, out_cap), 0);
}

static void test_valid_untrusted_and_trusted_boundary(void) {
	holt_jti_cache *cache = holt_jti_cache_new(64);
	CHECK(cache != NULL, "jti cache alloc failed");

	char payload[1024];
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u_42\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"  Reed  \",\"email_verified\":true,"
	         "\"avatar\":\"https://cdn.partner.example/a.webp\",\"tier\":\"plus\","
	         "\"admin\":true,\"discord_id\":\"123456789012345678\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));

	char tok[2048];
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));

	// Untrusted partner: avatar goes to avatar_source only; discord_id/admin stay cleared.
	holt_identity_platform untrusted = make_platform(0);
	holt_principal out;
	CHECK_EQ(holt_verify_identity_token(tok, &untrusted, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_STR(out.key, "partner:u_42");
	CHECK_STR(out.platform_id, "partner");
	CHECK_STR(out.name, "Reed");
	CHECK_EQ(out.email_verified, 1);
	CHECK_STR(out.avatar, "");
	CHECK_STR(out.avatar_source, "https://cdn.partner.example/a.webp");
	CHECK_STR(out.tier, "plus");
	CHECK_STR(out.discord_id, "");
	CHECK_EQ(out.admin, 0);
	CHECK_EQ(out.issued_at, TEST_NOW);
	CHECK_EQ(out.expires_at, TEST_NOW + 120);

	// Trusted platform: avatar goes to avatar; avatar_source stays empty;
	// identity tokens never carry discord_id or admin.
	holt_identity_platform trusted = make_platform(1);
	CHECK_EQ(holt_verify_identity_token(tok, &trusted, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_STR(out.avatar, "https://cdn.partner.example/a.webp");
	CHECK_STR(out.avatar_source, "");
	CHECK_STR(out.discord_id, "");
	CHECK_EQ(out.admin, 0);

	holt_jti_cache_free(cache);
}

static void test_aud_array_and_defaults(void) {
	holt_jti_cache *cache = holt_jti_cache_new(64);
	holt_identity_platform plat = make_platform(0);

	char payload[1024];
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":[\"other\",\"holt\"],"
	         "\"sub\":\"u-1.a\",\"iat\":%lld,\"exp\":%lld,"
	         "\"name\":\"Ada\",\"avatar\":null,\"tier\":null}",
	         (long long)(TEST_NOW + HOLT_ID_TOKEN_CLOCK_SKEW_SECONDS),
	         (long long)(TEST_NOW + HOLT_ID_TOKEN_CLOCK_SKEW_SECONDS + HOLT_ID_TOKEN_MAX_TTL_SECONDS));

	char tok[2048];
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));

	holt_principal out;
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_STR(out.key, "partner:u-1.a");
	CHECK_STR(out.name, "Ada");
	CHECK_EQ(out.email_verified, 0);
	CHECK_STR(out.avatar, "");
	CHECK_STR(out.avatar_source, "");
	CHECK_STR(out.tier, "");

	holt_jti_cache_free(cache);
}

static void test_claim_rejections(void) {
	holt_jti_cache *cache = holt_jti_cache_new(64);
	holt_identity_platform plat = make_platform(0);
	holt_principal out;
	char payload[1024];
	char tok[2048];

	// Disabled platform (no secret or issuer).
	holt_identity_platform disabled = plat;
	disabled.secret = NULL;
	CHECK_EQ(holt_verify_identity_token("a.b.c", &disabled, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_DISABLED);

	// Wrong secret.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_BAD_TOKEN);

	// Wrong issuer.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://evil.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_WRONG_ISSUER);

	// Wrong audience (string and array).
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"other\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_WRONG_AUDIENCE);

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":[\"a\",\"b\"],\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_WRONG_AUDIENCE);

	// Expired token.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)(TEST_NOW - 10), (long long)(TEST_NOW - 1));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_EXPIRED);

	// TTL too long (> 600s).
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + HOLT_ID_TOKEN_MAX_TTL_SECONDS + 1));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_TTL_TOO_LONG);

	// Token from the future (> 60s skew).
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)(TEST_NOW + HOLT_ID_TOKEN_CLOCK_SKEW_SECONDS + 1),
	         (long long)(TEST_NOW + 200));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_FUTURE);

	// Missing sub and malformed sub.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_SUB_REQUIRED);

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"has space\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_SUB_MALFORMED);

	// Empty / whitespace-only name.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"   \"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_NAME_REQUIRED);

	// Avatar non-https and malformed URLs.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\","
	         "\"avatar\":\"http://cdn.partner.example/a.webp\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_AVATAR_NOT_HTTPS);

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\","
	         "\"avatar\":\"javascript:alert(1)\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_AVATAR_NOT_HTTPS);

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\","
	         "\"avatar\":\"https://\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_AVATAR_MALFORMED);

	// Tier malformed.
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\",\"tier\":\"King Proxy\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_TIER_MALFORMED);

	// Null jti is malformed (identity-token.ts checks claims.jti !== undefined).
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"Reed\",\"jti\":null}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));
	CHECK_EQ(holt_verify_identity_token(tok, &plat, cache, TEST_NOW, &out),
	         HOLT_ID_ERR_JTI_MALFORMED);

	holt_jti_cache_free(cache);
}

static void test_jti_replay_sweep_and_bound(void) {
	holt_jti_cache *cache = holt_jti_cache_new(2);
	holt_identity_platform plat = make_platform(0);
	holt_principal out;
	char payload[1024];
	char tok1[2048];
	char tok2[2048];
	char tok3[2048];

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"A\",\"jti\":\"once-1\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 100));
	sign_payload(payload, TEST_SECRET, tok1, sizeof(tok1));

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"A\",\"jti\":\"once-2\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 200));
	sign_payload(payload, TEST_SECRET, tok2, sizeof(tok2));

	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"A\",\"jti\":\"once-3\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 300));
	sign_payload(payload, TEST_SECRET, tok3, sizeof(tok3));

	CHECK_EQ(holt_verify_identity_token(tok1, &plat, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_EQ(holt_verify_identity_token(tok1, &plat, cache, TEST_NOW, &out), HOLT_ID_ERR_REPLAY);
	CHECK_EQ(holt_jti_cache_size(cache), 1u);

	CHECK_EQ(holt_verify_identity_token(tok2, &plat, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_EQ(holt_jti_cache_size(cache), 2u);

	// Inserting a 3rd entry evicts earliest-expiring ("once-1") to keep cache bounded at 2.
	CHECK_EQ(holt_verify_identity_token(tok3, &plat, cache, TEST_NOW, &out), HOLT_ID_OK);
	CHECK_EQ(holt_jti_cache_size(cache), 2u);
	CHECK_EQ(holt_verify_identity_token(tok2, &plat, cache, TEST_NOW, &out), HOLT_ID_ERR_REPLAY);
	CHECK_EQ(holt_verify_identity_token(tok3, &plat, cache, TEST_NOW, &out), HOLT_ID_ERR_REPLAY);

	holt_jti_cache_free(cache);
}

typedef struct race_args {
	holt_jti_cache *cache;
	const holt_identity_platform *plat;
	const char *token;
	int ok_count;
	int replay_count;
} race_args;

static void *race_worker(void *arg) {
	race_args *ra = (race_args *)arg;
	holt_principal out;
	enum holt_id_token_status st =
		holt_verify_identity_token(ra->token, ra->plat, ra->cache, TEST_NOW, &out);
	if (st == HOLT_ID_OK) {
		ra->ok_count = 1;
	} else if (st == HOLT_ID_ERR_REPLAY) {
		ra->replay_count = 1;
	}
	return NULL;
}

static void test_jti_thread_safety(void) {
	holt_jti_cache *cache = holt_jti_cache_new(64);
	holt_identity_platform plat = make_platform(0);

	char payload[1024];
	char tok[2048];
	snprintf(payload, sizeof(payload),
	         "{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\","
	         "\"iat\":%lld,\"exp\":%lld,\"name\":\"A\",\"jti\":\"race-1\"}",
	         (long long)TEST_NOW, (long long)(TEST_NOW + 120));
	sign_payload(payload, TEST_SECRET, tok, sizeof(tok));

	pthread_t tids[8];
	race_args args[8];
	for (int i = 0; i < 8; i++) {
		args[i].cache = cache;
		args[i].plat = &plat;
		args[i].token = tok;
		args[i].ok_count = 0;
		args[i].replay_count = 0;
		CHECK_EQ(pthread_create(&tids[i], NULL, race_worker, &args[i]), 0);
	}
	int total_ok = 0;
	int total_replay = 0;
	for (int i = 0; i < 8; i++) {
		CHECK_EQ(pthread_join(tids[i], NULL), 0);
		total_ok += args[i].ok_count;
		total_replay += args[i].replay_count;
	}
	CHECK_EQ(total_ok, 1);
	CHECK_EQ(total_replay, 7);

	holt_jti_cache_free(cache);
}

int main(void) {
	RUN_CASE(test_valid_untrusted_and_trusted_boundary);
	RUN_CASE(test_aud_array_and_defaults);
	RUN_CASE(test_claim_rejections);
	RUN_CASE(test_jti_replay_sweep_and_bound);
	RUN_CASE(test_jti_thread_safety);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
