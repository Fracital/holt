/*
 * tests/c/test_auth_license.c - unit tests for X-BYOD-Token, X-Holt-License (HS256 JWT +
 * malformed exp + nested JSON protection), all 11 session claims, and X-Holt-Principal.
 */
#include "holt/holt.h"
#include "internal.h"
#include "test.h"

#include <string.h>

static int64_t g_wall_sec = 1765000000LL;

static int64_t test_wall_clock(void *ud) {
	(void)ud;
	return g_wall_sec;
}

static void test_byod_token_and_license(void) {
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = NULL,
		.pg = NULL,
		.now_ms = NULL,
		.wall_sec = test_wall_clock,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.byod_token, sizeof(cfg.byod_token), "super-secret-byod-token-1234567890");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret),
	         "license-secret-at-least-32-chars-long-0001");
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "session-secret-at-least-32-chars-long-0001");
	snprintf(cfg.revoked_lids[0], sizeof(cfg.revoked_lids[0]), "revoked_lid_999");
	cfg.revoked_lid_count = 1;

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	CHECK_EQ(holt_verify_byod_token(h, "super-secret-byod-token-1234567890"), 1);
	CHECK_EQ(holt_verify_byod_token(h, "wrong-token"), 0);
	CHECK_EQ(holt_verify_byod_token(h, NULL), 0);

	// Missing vs whitespace-only (INVALID, matching license.ts:92-94).
	CHECK_EQ(holt_check_license(h, "systemya", NULL, NULL), HOLT_LIC_MISSING);
	CHECK_EQ(holt_check_license(h, "systemya", "   \t\n", NULL), HOLT_LIC_INVALID);

	// Valid license with note.
	char tok[1024];
	const char *valid_payload =
		"{\"typ\":\"holt-license\",\"lid\":\"valid_lid_12345\",\"platform\":\"systemya\","
		"\"iat\":1764999000,\"exp\":1765099000,\"note\":\"prod\"}";
	CHECK_EQ(holt_jwt_sign_hs256(valid_payload, cfg.license_secret, tok, sizeof(tok)), 0);

	holt_license_info info;
	CHECK_EQ(holt_check_license(h, "systemya", tok, &info), HOLT_LIC_OK);
	CHECK_STR(info.lid, "valid_lid_12345");
	CHECK_STR(info.platform, "systemya");
	CHECK_STR(info.note, "prod");

	// Malformed exp ("bad" or float) MUST be rejected as INVALID (never non-expiring).
	const char *bad_exp =
		"{\"typ\":\"holt-license\",\"lid\":\"valid_lid_12345\",\"platform\":\"systemya\","
		"\"iat\":1764999000,\"exp\":\"bad\"}";
	CHECK_EQ(holt_jwt_sign_hs256(bad_exp, cfg.license_secret, tok, sizeof(tok)), 0);
	CHECK_EQ(holt_check_license(h, "systemya", tok, NULL), HOLT_LIC_INVALID);

	// Nested object cannot shadow top-level exp.
	const char *nested_exp =
		"{\"x\":{\"exp\":1999999999},\"typ\":\"holt-license\",\"lid\":\"valid_lid_12345\","
		"\"platform\":\"systemya\",\"iat\":1764000000,\"exp\":1764999999}";
	CHECK_EQ(holt_jwt_sign_hs256(nested_exp, cfg.license_secret, tok, sizeof(tok)), 0);
	CHECK_EQ(holt_check_license(h, "systemya", tok, NULL), HOLT_LIC_EXPIRED);

	// Wrong platform.
	CHECK_EQ(holt_jwt_sign_hs256(valid_payload, cfg.license_secret, tok, sizeof(tok)), 0);
	CHECK_EQ(holt_check_license(h, "abulxt", tok, NULL), HOLT_LIC_WRONG_PLATFORM);

	// Revoked lid.
	const char *revoked_payload =
		"{\"typ\":\"holt-license\",\"lid\":\"revoked_lid_999\",\"platform\":\"systemya\","
		"\"iat\":1764999000}";
	CHECK_EQ(holt_jwt_sign_hs256(revoked_payload, cfg.license_secret, tok, sizeof(tok)), 0);
	CHECK_EQ(holt_check_license(h, "systemya", tok, NULL), HOLT_LIC_REVOKED);

	holt_free(h);
}

static void test_session_and_principal_roundtrip(void) {
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = NULL,
		.pg = NULL,
		.now_ms = NULL,
		.wall_sec = test_wall_clock,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "session-secret-at-least-32-chars-long-0002");

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	holt_principal in;
	memset(&in, 0, sizeof(in));
	snprintf(in.key, sizeof(in.key), "abulxt:42");
	snprintf(in.platform_id, sizeof(in.platform_id), "abulxt");
	snprintf(in.name, sizeof(in.name), "vida");
	snprintf(in.avatar, sizeof(in.avatar), "https://cdn.example/a.webp");
	snprintf(in.tier, sizeof(in.tier), "pro");
	snprintf(in.discord_id, sizeof(in.discord_id), "123456789012345678");
	in.email_verified = 1;
	in.admin = 1;

	char session[2048];
	CHECK_EQ(holt_issue_session(h, &in, 600, session, sizeof(session)), 0);

	holt_principal out;
	CHECK_EQ(holt_verify_session(h, session, &out), 0);
	CHECK_STR(out.key, "abulxt:42");
	CHECK_STR(out.platform_id, "abulxt");
	CHECK_STR(out.name, "vida");
	CHECK_STR(out.avatar, "https://cdn.example/a.webp");
	CHECK_STR(out.tier, "pro");
	CHECK_STR(out.discord_id, "123456789012345678");
	CHECK_EQ(out.email_verified, 1);
	CHECK_EQ(out.admin, 1);

	// X-Holt-Principal signed header roundtrip.
	char xhp[2048];
	CHECK_EQ(holt_sign_principal(h, &in, xhp, sizeof(xhp)), 0);
	holt_principal pout;
	CHECK_EQ(holt_verify_principal(h, xhp, &pout), 0);
	CHECK_STR(pout.key, "abulxt:42");
	// Session JWT cannot be passed off as X-Holt-Principal (different derived key + typ).
	CHECK_EQ(holt_verify_principal(h, session, &pout), -1);

	// Advance wall clock past 600s TTL -> must fail verification.
	g_wall_sec += 601;
	CHECK_EQ(holt_verify_session(h, session, &out), -1);

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_byod_token_and_license);
	RUN_CASE(test_session_and_principal_roundtrip);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
