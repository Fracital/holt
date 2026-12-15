/*
 * tests/c/test_lab_service.c - Unit tests for holt-lab.service (holt_lab_ctx) and
 * holt.service embed/iframe HTTP routes (holt_embed_handle_http).
 */
#include "holt/embed_policy.h"
#include "holt/holt.h"
#include "holt/identity_token.h"
#include "holt/lab_service.h"
#include "internal.h"
#include "test.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int64_t g_fake_wall_sec = 1770000000;

static int64_t fake_wall_sec(void *ud) {
	(void)ud;
	return g_fake_wall_sec;
}

static uint64_t fake_now_ms(void *ud) {
	(void)ud;
	return (uint64_t)g_fake_wall_sec * 1000u;
}

static const char *find_resp_header(const holt_http_resp *resp, const char *name) {
	size_t nlen = strlen(name);
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		const char *line = resp->extra_headers[i];
		if (strncmp(line, name, nlen) == 0 && line[nlen] == ':' && line[nlen + 1u] == ' ') {
			return line + nlen + 2u;
		}
	}
	return NULL;
}

static void make_license(const char *secret, const char *lid, const char *platform,
                         int64_t iat, int64_t exp, char *out, size_t out_cap) {
	char payload[512];
	if (exp > 0) {
		snprintf(payload, sizeof(payload),
		         "{\"typ\":\"holt-license\",\"lid\":\"%s\",\"platform\":\"%s\","
		         "\"iat\":%lld,\"exp\":%lld}",
		         lid, platform, (long long)iat, (long long)exp);
	} else {
		snprintf(payload, sizeof(payload),
		         "{\"typ\":\"holt-license\",\"lid\":\"%s\",\"platform\":\"%s\",\"iat\":%lld}",
		         lid, platform, (long long)iat);
	}
	CHECK_EQ(holt_jwt_sign_hs256(payload, secret, out, out_cap), 0);
}

static void make_id_token(const char *secret, const char *iss, const char *sub,
                          const char *name, const char *jti, const char *avatar,
                          int64_t iat, int64_t exp, char *out, size_t out_cap) {
	char payload[1024];
	int pos = snprintf(payload, sizeof(payload),
	                   "{\"iss\":\"%s\",\"aud\":\"holt\",\"iat\":%lld,\"exp\":%lld,"
	                   "\"sub\":\"%s\",\"name\":\"%s\",\"email_verified\":true",
	                   iss, (long long)iat, (long long)exp, sub, name);
	if (jti && jti[0]) {
		pos += snprintf(payload + pos, sizeof(payload) - (size_t)pos, ",\"jti\":\"%s\"", jti);
	}
	if (avatar && avatar[0]) {
		pos += snprintf(payload + pos, sizeof(payload) - (size_t)pos, ",\"avatar\":\"%s\"", avatar);
	}
	snprintf(payload + pos, sizeof(payload) - (size_t)pos, "}");
	CHECK_EQ(holt_jwt_sign_hs256(payload, secret, out, out_cap), 0);
}

// ---- 1. PBKDF2-HMAC-SHA256 RFC test vectors --------------------------------------------------

static void test_pbkdf2_vectors(void) {
	// Standard PBKDF2-HMAC-SHA256 vector: P="password", S="salt", c=1, dkLen=32
	// Expected: 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
	static const uint8_t exp1[32] = {
		0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
		0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
		0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
		0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b
	};
	// Standard PBKDF2-HMAC-SHA256 vector: P="password", S="salt", c=2, dkLen=32
	// Expected: ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
	static const uint8_t exp2[32] = {
		0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3,
		0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
		0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf,
		0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43
	};

	uint8_t dk[32];
	CHECK_EQ(holt_pbkdf2_hmac_sha256((const uint8_t *)"password", 8,
	                                 (const uint8_t *)"salt", 4, 1, dk, sizeof(dk)), 0);
	CHECK(memcmp(dk, exp1, 32) == 0, "PBKDF2 c=1 mismatch");

	CHECK_EQ(holt_pbkdf2_hmac_sha256((const uint8_t *)"password", 8,
	                                 (const uint8_t *)"salt", 4, 2, dk, sizeof(dk)), 0);
	CHECK(memcmp(dk, exp2, 32) == 0, "PBKDF2 c=2 mismatch");

	// Reject invalid arguments.
	CHECK_EQ(holt_pbkdf2_hmac_sha256((const uint8_t *)"p", 1,
	                                 (const uint8_t *)"s", 1, 0, dk, sizeof(dk)), -1);
	CHECK_EQ(holt_pbkdf2_hmac_sha256((const uint8_t *)"p", 1,
	                                 (const uint8_t *)"s", 1, 1, dk, 0), -1);
}

// ---- 2. holt-lab HTML pages & routing --------------------------------------------------------

static void test_lab_pages_and_routing(void) {
	holt_lab_ctx *lab = holt_lab_new(NULL);
	CHECK(lab != NULL, "holt_lab_new");

	holt_http_resp resp;
	holt_http_resp_init(&resp);

	// GET /lab/
	holt_http_req req = { .method = "GET", .path = "/lab/", .query = "" };
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp.content_type, "text/html; charset=utf-8");
	CHECK(strstr((const char *)resp.body, "<title>holt lab</title>") != NULL, "index html");
	CHECK_STR(find_resp_header(&resp, "X-Content-Type-Options"), "nosniff");
	holt_http_resp_free(&resp);

	// GET /lab/account
	holt_http_resp_init(&resp);
	req.path = "/lab/account";
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp.content_type, "text/html; charset=utf-8");
	CHECK(strstr((const char *)resp.body, "holt lab account") != NULL, "account html");
	holt_http_resp_free(&resp);

	// GET /lab/healthz
	holt_http_resp_init(&resp);
	req.path = "/lab/healthz";
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"ok\":true}");
	holt_http_resp_free(&resp);

	// Unknown /lab/ route -> 404
	holt_http_resp_init(&resp);
	req.path = "/lab/nope";
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 404);
	holt_http_resp_free(&resp);

	// Non-lab path -> 0 (unhandled)
	holt_http_resp_init(&resp);
	req.path = "/embed";
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 0);
	holt_http_resp_free(&resp);

	holt_lab_free(lab);
}

// ---- 3. holt-lab auth lifecycle (default 10000 PBKDF2 rounds) --------------------------------

static void test_lab_auth_lifecycle(void) {
	// Use NULL config to exercise the default 10,000 PBKDF2 rounds.
	holt_lab_ctx *lab = holt_lab_new(NULL);
	CHECK(lab != NULL, "holt_lab_new");

	holt_http_resp resp;

	// Unauthenticated /lab/api/auth/me
	holt_http_resp_init(&resp);
	holt_http_req me_req = { .method = "GET", .path = "/lab/api/auth/me", .query = "" };
	CHECK_EQ(holt_lab_on_http(lab, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"authenticated\":false}");
	holt_http_resp_free(&resp);

	// Invalid username (too short)
	const char *bad_user = "{\"username\":\"ab\",\"password\":\"password123\"}";
	holt_http_resp_init(&resp);
	holt_http_req signup_req = {
		.method = "POST",
		.path = "/lab/api/auth/signup",
		.query = "",
		.body = (const uint8_t *)bad_user,
		.body_len = strlen(bad_user),
	};
	CHECK_EQ(holt_lab_on_http(lab, &signup_req, &resp), 1);
	CHECK_EQ(resp.status, 400);
	holt_http_resp_free(&resp);

	// Invalid username (illegal character)
	const char *bad_chars = "{\"username\":\"alice!\",\"password\":\"password123\"}";
	holt_http_resp_init(&resp);
	signup_req.body = (const uint8_t *)bad_chars;
	signup_req.body_len = strlen(bad_chars);
	CHECK_EQ(holt_lab_on_http(lab, &signup_req, &resp), 1);
	CHECK_EQ(resp.status, 400);
	holt_http_resp_free(&resp);

	// Short password (<8 chars)
	const char *short_pw = "{\"username\":\"Alice_01\",\"password\":\"1234567\"}";
	holt_http_resp_init(&resp);
	signup_req.body = (const uint8_t *)short_pw;
	signup_req.body_len = strlen(short_pw);
	CHECK_EQ(holt_lab_on_http(lab, &signup_req, &resp), 1);
	CHECK_EQ(resp.status, 400);
	holt_http_resp_free(&resp);

	// Valid signup (with whitespace around username)
	const char *good_signup = "{\"username\":\"  Alice_01  \",\"password\":\"hunter2222\"}";
	holt_http_resp_init(&resp);
	signup_req.body = (const uint8_t *)good_signup;
	signup_req.body_len = strlen(good_signup);
	CHECK_EQ(holt_lab_on_http(lab, &signup_req, &resp), 1);
	CHECK_EQ(resp.status, 201);
	char signup_tok[64];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "sessionToken",
	                              signup_tok, sizeof(signup_tok)), 0);
	CHECK(strlen(signup_tok) == 32u, "24-byte base64url session token");
	CHECK(strstr((const char *)resp.body, "\"username\":\"Alice_01\"") != NULL, "trimmed username");
	CHECK(strstr((const char *)resp.body, "\"id\":\"1\"") != NULL, "id 1");
	CHECK(strstr((const char *)resp.body, "\"emailNotice\":null") != NULL, "emailNotice null");
	holt_http_resp_free(&resp);

	// Duplicate signup (case-insensitive) -> 409
	const char *dup_signup = "{\"username\":\"alice_01\",\"password\":\"anotherpass\"}";
	holt_http_resp_init(&resp);
	signup_req.body = (const uint8_t *)dup_signup;
	signup_req.body_len = strlen(dup_signup);
	CHECK_EQ(holt_lab_on_http(lab, &signup_req, &resp), 1);
	CHECK_EQ(resp.status, 409);
	holt_http_resp_free(&resp);

	// Authenticated /lab/api/auth/me
	holt_http_header sess_hdr = { .name = "X-Lab-Session", .value = signup_tok };
	me_req.headers = &sess_hdr;
	me_req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"authenticated\":true") != NULL, "authed true");
	CHECK(strstr((const char *)resp.body, "\"username\":\"Alice_01\"") != NULL, "authed user");
	holt_http_resp_free(&resp);

	// Login with wrong password -> 401
	const char *wrong_pw = "{\"username\":\"Alice_01\",\"password\":\"wrongpass123\"}";
	holt_http_req login_req = {
		.method = "POST",
		.path = "/lab/api/auth/login",
		.query = "",
		.body = (const uint8_t *)wrong_pw,
		.body_len = strlen(wrong_pw),
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &login_req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	holt_http_resp_free(&resp);

	// Login with correct password (case-insensitive username) -> 200
	const char *good_login = "{\"username\":\"ALICE_01\",\"password\":\"hunter2222\"}";
	login_req.body = (const uint8_t *)good_login;
	login_req.body_len = strlen(good_login);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &login_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	char login_tok[64];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "sessionToken",
	                              login_tok, sizeof(login_tok)), 0);
	CHECK(strcmp(signup_tok, login_tok) != 0, "fresh session token on login");
	holt_http_resp_free(&resp);

	// Logout revokes signup_tok
	holt_http_req logout_req = {
		.method = "POST",
		.path = "/lab/api/auth/logout",
		.query = "",
		.headers = &sess_hdr,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &logout_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"ok\":true}");
	holt_http_resp_free(&resp);

	// Revoked signup_tok is no longer authenticated
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR((const char *)resp.body, "{\"authenticated\":false}");
	holt_http_resp_free(&resp);

	// login_tok is still valid
	sess_hdr.value = login_tok;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"authenticated\":true") != NULL, "login_tok valid");
	holt_http_resp_free(&resp);

	holt_lab_free(lab);
}

// ---- 4. holt-lab bounded tables & multithreaded concurrency ----------------------------------

typedef struct lab_worker_arg {
	holt_lab_ctx *lab;
	int id;
} lab_worker_arg;

static void *lab_worker_fn(void *arg) {
	lab_worker_arg *wa = (lab_worker_arg *)arg;
	char body[128];
	snprintf(body, sizeof(body),
	         "{\"username\":\"worker_%d\",\"password\":\"secretpass_%d\"}", wa->id, wa->id);

	holt_http_resp resp;
	holt_http_resp_init(&resp);
	holt_http_req req = {
		.method = "POST",
		.path = "/lab/api/auth/signup",
		.query = "",
		.body = (const uint8_t *)body,
		.body_len = strlen(body),
	};
	CHECK_EQ(holt_lab_on_http(wa->lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 201);
	char tok[64];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "sessionToken", tok, sizeof(tok)), 0);
	holt_http_resp_free(&resp);

	holt_http_header hdr = { .name = "X-Lab-Session", .value = tok };
	holt_http_req me_req = {
		.method = "GET",
		.path = "/lab/api/auth/me",
		.query = "",
		.headers = &hdr,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(wa->lab, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr((const char *)resp.body, "\"authenticated\":true") != NULL, "worker authed");
	holt_http_resp_free(&resp);
	return NULL;
}

static void test_lab_bounds_and_concurrency(void) {
	// Bounded user table (max_users = 2) and session table (max_sessions = 2)
	holt_lab_config small_cfg = { .max_users = 2, .max_sessions = 2, .pbkdf2_rounds = 100 };
	holt_lab_ctx *lab = holt_lab_new(&small_cfg);
	CHECK(lab != NULL, "holt_lab_new small");

	holt_http_resp resp;
	const char *u1 = "{\"username\":\"user_one\",\"password\":\"password123\"}";
	const char *u2 = "{\"username\":\"user_two\",\"password\":\"password123\"}";
	const char *u3 = "{\"username\":\"user_thr\",\"password\":\"password123\"}";

	holt_http_req req = { .method = "POST", .path = "/lab/api/auth/signup", .query = "" };

	req.body = (const uint8_t *)u1;
	req.body_len = strlen(u1);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 201);
	char tok1[64];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "sessionToken", tok1, sizeof(tok1)), 0);
	holt_http_resp_free(&resp);

	req.body = (const uint8_t *)u2;
	req.body_len = strlen(u2);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 201);
	holt_http_resp_free(&resp);

	// 3rd user rejected with 503
	req.body = (const uint8_t *)u3;
	req.body_len = strlen(u3);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 503);
	holt_http_resp_free(&resp);

	// 3rd session (via login) evicts oldest session (tok1)
	req.path = "/lab/api/auth/login";
	req.body = (const uint8_t *)u1;
	req.body_len = strlen(u1);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	holt_http_resp_free(&resp);

	holt_http_header hdr1 = { .name = "X-Lab-Session", .value = tok1 };
	holt_http_req me_req = {
		.method = "GET",
		.path = "/lab/api/auth/me",
		.query = "",
		.headers = &hdr1,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_lab_on_http(lab, &me_req, &resp), 1);
	CHECK_STR((const char *)resp.body, "{\"authenticated\":false}");
	holt_http_resp_free(&resp);
	holt_lab_free(lab);

	// Concurrency test (4 threads)
	holt_lab_config mt_cfg = { .max_users = 32, .max_sessions = 64, .pbkdf2_rounds = 200 };
	holt_lab_ctx *mt_lab = holt_lab_new(&mt_cfg);
	CHECK(mt_lab != NULL, "holt_lab_new mt");

	pthread_t tids[4];
	lab_worker_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].lab = mt_lab;
		args[i].id = i;
		CHECK_EQ(pthread_create(&tids[i], NULL, lab_worker_fn, &args[i]), 0);
	}
	for (int i = 0; i < 4; i++) {
		CHECK_EQ(pthread_join(tids[i], NULL), 0);
	}
	holt_lab_free(mt_lab);
}

// ---- 5. holt.service embed / iframe routes ---------------------------------------------------

static void test_embed_loader_and_page(void) {
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "test-session-secret-at-least-32-bytes-long-0001");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret),
	         "test-license-secret-at-least-32-bytes-long-0001");
	cfg.licensing_enabled = 1;
	cfg.platform_count = 2;
	snprintf(cfg.platforms[0].id, sizeof(cfg.platforms[0].id), "partner");
	snprintf(cfg.platforms[1].id, sizeof(cfg.platforms[1].id), "proxyonly");

	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	app.now_ms = fake_now_ms;
	app.wall_sec = fake_wall_sec;

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new");

	static const char *const partner_origins[] = { "https://partner.example" };
	static const char *const proxy_origins[] = { "https://proxy.example" };
	holt_embed_platform platforms[2] = {
		{
			.id = "partner",
			.name = "Partner Site",
			.allowed_origins = partner_origins,
			.allowed_origin_count = 1,
			.links = {
				.account = "https://partner.example/account",
				.settings = "https://partner.example/settings",
				.verify_email = NULL,
				.sign_in = "https://partner.example/login",
			},
			.token_storage_key = NULL,
			.chat = 0,
		},
		{
			.id = "proxyonly",
			.name = "Proxy Only",
			.allowed_origins = proxy_origins,
			.allowed_origin_count = 1,
			.links = {
				.account = "/account",
				.settings = "/settings",
				.verify_email = NULL,
				.sign_in = NULL,
			},
			.token_storage_key = "lab-session",
			.chat = 1,
		},
	};
	holt_identity_platform id_platforms[2] = {
		{
			.id = "partner",
			.identity_namespace = "partner",
			.issuer = "https://partner.example",
			.secret = "partner-identity-secret-32-bytes-minimum",
			.trusted = 0,
		},
		{
			.id = "proxyonly",
			.identity_namespace = "proxyonly",
			.issuer = NULL,
			.secret = NULL,
			.trusted = 0,
		},
	};

	const char *shell_html =
		"<!doctype html><html><head><title>embed</title>"
		"<script>window.__BOOT=1;</script></head><body></body></html>";
	const char *loader_src = "/* partner loader */\nexport function mount(){}\n";

	holt_embed_service_cfg svc = {
		.holt = h,
		.platforms = platforms,
		.id_platforms = id_platforms,
		.platform_count = 2,
		.jti_cache = NULL,
		.public_origin = "https://holt.example",
		.loader_js = loader_src,
		.loader_js_len = strlen(loader_src),
		.embed_html = shell_html,
		.embed_html_len = strlen(shell_html),
		.script_hashes = NULL,
		.session_ttl_s = 3600,
	};

	holt_http_resp resp;

	// GET /holt-embed.js
	holt_http_req req = { .method = "GET", .path = "/holt-embed.js", .query = "" };
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp.content_type, "text/javascript; charset=utf-8");
	CHECK_STR(find_resp_header(&resp, "X-Content-Type-Options"), "nosniff");
	CHECK_STR(find_resp_header(&resp, "Access-Control-Allow-Origin"), "*");
	CHECK_STR((const char *)resp.body, loader_src);
	holt_http_resp_free(&resp);

	// POST /holt-embed.js -> 405
	req.method = "POST";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 405);
	holt_http_resp_free(&resp);

	// GET /embed?platform=partner without license -> 403
	req.method = "GET";
	req.path = "/embed";
	req.query = "platform=partner";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	holt_http_resp_free(&resp);

	// GET /embed?platform=partner&license=<valid> -> 200 with strict CSP + platform block
	char lic[512];
	make_license(cfg.license_secret, "lic_partner_01", "partner",
	             g_fake_wall_sec - 60, g_fake_wall_sec + 3600, lic, sizeof(lic));
	char query[768];
	snprintf(query, sizeof(query), "platform=partner&license=%s", lic);
	req.query = query;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp.content_type, "text/html; charset=utf-8");

	const char *csp = find_resp_header(&resp, "Content-Security-Policy");
	CHECK(csp != NULL, "CSP header present");
	CHECK(strstr(csp, "frame-ancestors https://partner.example") != NULL, "frame-ancestors");
	CHECK(strstr(csp, "script-src 'self' 'sha256-") != NULL, "script-src sha256 hash");
	CHECK(strstr(csp, "base-uri 'none'") != NULL, "base-uri none");
	CHECK_STR(find_resp_header(&resp, "Referrer-Policy"), "strict-origin-when-cross-origin");
	CHECK_STR(find_resp_header(&resp, "X-Content-Type-Options"), "nosniff");

	const char *body_s = (const char *)resp.body;
	const char *blk = strstr(body_s, "<script type=\"application/json\" id=\"holt-platform\">");
	const char *head_end = strstr(body_s, "</head>");
	CHECK(blk != NULL && head_end != NULL && blk < head_end, "platform block before </head>");
	CHECK(strstr(blk, "\"id\":\"partner\"") != NULL, "platform id in block");
	CHECK(strstr(blk, "\"mode\":\"iframe\"") != NULL, "iframe mode in block");
	holt_http_resp_free(&resp);

	// Proxy-only platform with valid license -> 404 "this platform embeds by proxy"
	make_license(cfg.license_secret, "lic_proxy_01", "proxyonly",
	             g_fake_wall_sec - 60, g_fake_wall_sec + 3600, lic, sizeof(lic));
	snprintf(query, sizeof(query), "platform=proxyonly&license=%s", lic);
	req.query = query;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 1);
	CHECK_EQ(resp.status, 404);
	CHECK_STR((const char *)resp.body, "this platform embeds by proxy");
	holt_http_resp_free(&resp);

	// Unrelated path -> 0
	req.path = "/unrelated";
	req.query = "";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &req, &resp), 0);
	holt_http_resp_free(&resp);

	holt_free(h);
}

// ---- 6. holt.service OPTIONS /api/*, POST /api/session, GET /api/me --------------------------

static void test_embed_api_cors_session_me(void) {
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "test-session-secret-at-least-32-bytes-long-0002");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret),
	         "test-license-secret-at-least-32-bytes-long-0002");
	cfg.licensing_enabled = 1;
	cfg.platform_count = 2;
	snprintf(cfg.platforms[0].id, sizeof(cfg.platforms[0].id), "alpha");
	snprintf(cfg.platforms[1].id, sizeof(cfg.platforms[1].id), "beta");

	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	app.now_ms = fake_now_ms;
	app.wall_sec = fake_wall_sec;

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new");
	holt_jti_cache *jti = holt_jti_cache_new(64);
	CHECK(jti != NULL, "holt_jti_cache_new");

	static const char *const alpha_origins[] = { "https://alpha.example" };
	static const char *const beta_origins[] = { "https://beta.example" };
	holt_embed_platform platforms[2] = {
		{
			.id = "alpha",
			.name = "Alpha",
			.allowed_origins = alpha_origins,
			.allowed_origin_count = 1,
			.links = {
				.account = "https://alpha.example/account",
				.settings = "https://alpha.example/settings",
				.verify_email = NULL,
				.sign_in = "https://alpha.example/signin",
			},
		},
		{
			.id = "beta",
			.name = "Beta",
			.allowed_origins = beta_origins,
			.allowed_origin_count = 1,
			.links = {
				.account = "https://beta.example/account",
				.settings = "https://beta.example/settings",
				.verify_email = NULL,
				.sign_in = NULL,
			},
		},
	};
	holt_identity_platform id_platforms[2] = {
		{
			.id = "alpha",
			.identity_namespace = "alpha",
			.issuer = "https://alpha.example",
			.secret = "alpha-shared-secret-32-bytes-long-0001",
			.trusted = 0,
		},
		{
			.id = "beta",
			.identity_namespace = "beta",
			.issuer = "https://beta.example",
			.secret = "beta-shared-secret-32-bytes-long-00001",
			.trusted = 0,
		},
	};

	holt_embed_service_cfg svc = {
		.holt = h,
		.platforms = platforms,
		.id_platforms = id_platforms,
		.platform_count = 2,
		.jti_cache = jti,
		.public_origin = "https://holt.example",
		.session_ttl_s = 1800,
	};

	holt_http_resp resp;

	// OPTIONS /api/session with allowed origin -> 204 + CORS headers
	holt_http_header origin_alpha = { .name = "Origin", .value = "https://alpha.example" };
	holt_http_req opt_req = {
		.method = "OPTIONS",
		.path = "/api/session",
		.query = "",
		.headers = &origin_alpha,
		.header_count = 1,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &opt_req, &resp), 1);
	CHECK_EQ(resp.status, 204);
	CHECK_STR(find_resp_header(&resp, "Access-Control-Allow-Origin"), "https://alpha.example");
	CHECK_STR(find_resp_header(&resp, "Access-Control-Allow-Methods"), "GET, POST, OPTIONS");
	CHECK_STR(find_resp_header(&resp, "Vary"), "Origin");
	holt_http_resp_free(&resp);

	// OPTIONS /api/session with disallowed origin -> 403
	holt_http_header origin_evil = { .name = "Origin", .value = "https://evil.example" };
	opt_req.headers = &origin_evil;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &opt_req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK(find_resp_header(&resp, "Access-Control-Allow-Origin") == NULL, "no ACAO on 403");
	holt_http_resp_free(&resp);

	// Prepare valid license and HS256 identity token for alpha
	char lic[512];
	make_license(cfg.license_secret, "lic_alpha_01", "alpha",
	             g_fake_wall_sec - 30, g_fake_wall_sec + 3600, lic, sizeof(lic));
	char id_tok[1024];
	make_id_token(id_platforms[0].secret, id_platforms[0].issuer,
	              "u42", "Ada", "jti-unique-001", "https://alpha.example/avatar.png",
	              g_fake_wall_sec - 10, g_fake_wall_sec + 120, id_tok, sizeof(id_tok));

	char sess_body[2048];
	snprintf(sess_body, sizeof(sess_body),
	         "{\"platform\":\"alpha\",\"license\":\"%s\",\"token\":\"%s\"}", lic, id_tok);

	// POST /api/session from evil origin -> 403
	holt_http_req sess_req = {
		.method = "POST",
		.path = "/api/session",
		.query = "",
		.headers = &origin_evil,
		.header_count = 1,
		.body = (const uint8_t *)sess_body,
		.body_len = strlen(sess_body),
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK(strstr((const char *)resp.body, "origin not allowed") != NULL, "evil origin rejected");
	holt_http_resp_free(&resp);

	// POST /api/session from beta origin targeting alpha -> 403 cross-platform
	holt_http_header origin_beta = { .name = "Origin", .value = "https://beta.example" };
	sess_req.headers = &origin_beta;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK(strstr((const char *)resp.body, "origin belongs to another platform") != NULL,
	      "cross-platform origin rejected");
	holt_http_resp_free(&resp);

	// POST /api/session from alpha origin -> 200 + Bearer session token
	sess_req.headers = &origin_alpha;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(find_resp_header(&resp, "Access-Control-Allow-Origin"), "https://alpha.example");
	char session_tok[1024];
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "session",
	                              session_tok, sizeof(session_tok)), 0);
	CHECK(strstr((const char *)resp.body, "\"key\":\"alpha:u42\"") != NULL, "principal key");
	// Untrusted partner avatar must NOT be exposed in public principal.avatar!
	CHECK(strstr((const char *)resp.body, "\"avatar\":null") != NULL,
	      "untrusted partner avatar stays null");
	CHECK(strstr((const char *)resp.body, "https://alpha.example/account") != NULL, "links");
	holt_http_resp_free(&resp);

	// Replaying the same jti -> 401
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &sess_req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	holt_http_resp_free(&resp);

	// GET /api/me with valid Bearer session + alpha origin -> 200
	char auth_val[1100];
	snprintf(auth_val, sizeof(auth_val), "Bearer %s", session_tok);
	holt_http_header me_hdrs[2] = {
		{ .name = "Origin", .value = "https://alpha.example" },
		{ .name = "Authorization", .value = auth_val },
	};
	holt_http_req me_req = {
		.method = "GET",
		.path = "/api/me",
		.query = "",
		.headers = me_hdrs,
		.header_count = 2,
	};
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(find_resp_header(&resp, "Access-Control-Allow-Origin"), "https://alpha.example");
	CHECK(strstr((const char *)resp.body, "\"key\":\"alpha:u42\"") != NULL, "me principal key");
	CHECK(strstr((const char *)resp.body, "\"name\":\"Ada\"") != NULL, "me principal name");
	holt_http_resp_free(&resp);

	// GET /api/me with expired session -> 401 token-expired
	g_fake_wall_sec += 3600;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	CHECK(strstr((const char *)resp.body, "\"code\":\"token-expired\"") != NULL, "expired code");
	holt_http_resp_free(&resp);
	g_fake_wall_sec -= 3600;

	// GET /api/me without Authorization -> 401
	me_req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_embed_handle_http(&svc, &me_req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	holt_http_resp_free(&resp);

	holt_jti_cache_free(jti);
	holt_free(h);
}

int main(void) {
	RUN_CASE(test_pbkdf2_vectors);
	RUN_CASE(test_lab_pages_and_routing);
	RUN_CASE(test_lab_auth_lifecycle);
	RUN_CASE(test_lab_bounds_and_concurrency);
	RUN_CASE(test_embed_loader_and_page);
	RUN_CASE(test_embed_api_cors_session_me);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
