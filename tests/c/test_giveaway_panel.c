/*
 * tests/c/test_giveaway_panel.c - Offline unit tests for Holt Roblox Giveaway Management Panel,
 * proxy routes, Discord announcement embeds, and Redis-cached guild membership checks.
 */
#include "holt/giveaway_panel.h"
#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Mock HTTP transport ---- */

typedef struct mock_http_state {
	int call_count;
	char last_method[16];
	char last_url[512];
	char last_headers[8][512];
	size_t last_header_count;
	char last_body[4096];
	/* Queue of up to 4 responses */
	long resp_status[4];
	const char *resp_body[4];
	int resp_idx;
	int resp_count;
	int fail_next;
} mock_http_state;

static mock_http_state g_mock;

static void mock_reset(void) {
	memset(&g_mock, 0, sizeof(g_mock));
}

static void mock_push(long status, const char *body) {
	int idx = g_mock.resp_count++;
	g_mock.resp_status[idx] = status;
	g_mock.resp_body[idx] = body;
}

static int mock_http_cb(const char *method,
                        const char *url,
                        const char *const *headers,
                        size_t header_count,
                        const char *body,
                        size_t body_len,
                        holt_giveaway_http_resp *out) {
	g_mock.call_count++;
	snprintf(g_mock.last_method, sizeof(g_mock.last_method), "%s", method ? method : "");
	snprintf(g_mock.last_url, sizeof(g_mock.last_url), "%s", url ? url : "");
	g_mock.last_header_count = header_count > 8 ? 8 : header_count;
	for (size_t i = 0; i < g_mock.last_header_count; i++) {
		snprintf(g_mock.last_headers[i], sizeof(g_mock.last_headers[i]), "%s",
		         headers[i] ? headers[i] : "");
	}
	size_t bl = body_len < sizeof(g_mock.last_body) - 1u ? body_len : sizeof(g_mock.last_body) - 1u;
	if (body && bl > 0) memcpy(g_mock.last_body, body, bl);
	g_mock.last_body[bl] = '\0';

	if (g_mock.fail_next) {
		g_mock.fail_next = 0;
		return -1;
	}
	int idx = g_mock.resp_idx < g_mock.resp_count ? g_mock.resp_idx++ : (g_mock.resp_count - 1);
	if (idx < 0) {
		out->status = 200;
		out->body = strdup("{}");
		out->body_len = 2;
		return 0;
	}
	const char *rb = g_mock.resp_body[idx] ? g_mock.resp_body[idx] : "";
	size_t rl = strlen(rb);
	out->status = g_mock.resp_status[idx];
	out->body = malloc(rl + 1u);
	if (!out->body) return -1;
	memcpy(out->body, rb, rl + 1u);
	out->body_len = rl;
	return 0;
}

static int mock_has_header(const char *exact) {
	for (size_t i = 0; i < g_mock.last_header_count; i++) {
		if (strcmp(g_mock.last_headers[i], exact) == 0) return 1;
	}
	return 0;
}

static int resp_has_header(const holt_http_resp *resp, const char *needle) {
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		if (strcmp(resp->extra_headers[i], needle) == 0) return 1;
	}
	return 0;
}

/* ---- Mock Redis backend ---- */

typedef struct mock_redis {
	char keys[8][128];
	char vals[8][64];
	uint64_t ttls[8];
	size_t count;
	int get_hits;
	int set_calls;
} mock_redis;

static int mock_redis_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	mock_redis *mr = (mock_redis *)impl;
	for (size_t i = 0; i < mr->count; i++) {
		if (strcmp(mr->keys[i], key) == 0) {
			mr->get_hits++;
			size_t l = strlen(mr->vals[i]);
			char *cp = malloc(l + 1u);
			if (!cp) return -1;
			memcpy(cp, mr->vals[i], l + 1u);
			*val_out = cp;
			if (len_out) *len_out = l;
			return 1;
		}
	}
	return 0;
}

static int mock_redis_set(void *impl, const char *key, const void *val, size_t len, uint64_t ttl_ms) {
	mock_redis *mr = (mock_redis *)impl;
	mr->set_calls++;
	for (size_t i = 0; i < mr->count; i++) {
		if (strcmp(mr->keys[i], key) == 0) {
			size_t cl = len < sizeof(mr->vals[i]) - 1u ? len : sizeof(mr->vals[i]) - 1u;
			memcpy(mr->vals[i], val, cl);
			mr->vals[i][cl] = '\0';
			mr->ttls[i] = ttl_ms;
			return 0;
		}
	}
	if (mr->count >= 8) return -1;
	snprintf(mr->keys[mr->count], sizeof(mr->keys[0]), "%s", key);
	size_t cl = len < sizeof(mr->vals[0]) - 1u ? len : sizeof(mr->vals[0]) - 1u;
	memcpy(mr->vals[mr->count], val, cl);
	mr->vals[mr->count][cl] = '\0';
	mr->ttls[mr->count] = ttl_ms;
	mr->count++;
	return 0;
}

static int mock_redis_hmget(void *impl, const char *key, const char *const *fields,
                            size_t field_count, char **vals_out, size_t *lens_out) {
	(void)impl; (void)key; (void)fields;
	for (size_t i = 0; i < field_count; i++) {
		vals_out[i] = NULL;
		if (lens_out) lens_out[i] = 0;
	}
	return 0;
}

static int mock_redis_del(void *impl, const char *key) {
	(void)impl; (void)key;
	return 0;
}

static int mock_redis_publish(void *impl, const char *channel, const void *msg, size_t len) {
	(void)impl; (void)channel; (void)msg; (void)len;
	return 0;
}

static const hw_redis_ops g_mock_redis_ops = {
	.hmget = mock_redis_hmget,
	.get = mock_redis_get,
	.set = mock_redis_set,
	.del = mock_redis_del,
	.publish = mock_redis_publish,
	.subscribe = NULL,
	.unsubscribe = NULL,
	.destroy = NULL,
};

/* ---- Fixture helpers ---- */

static holt_ctx *make_ctx(hw_app_ctx *app, hw_redis_client *rc) {
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.byod_token, sizeof(cfg.byod_token), "test-byod-secret-12345");
	snprintf(cfg.session_secret, sizeof(cfg.session_secret),
	         "0123456789abcdef0123456789abcdef");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret),
	         "fedcba9876543210fedcba9876543210");
	cfg.licensing_enabled = 1;

	memset(app, 0, sizeof(*app));
	app->abi_version = HOLT_ABI_VERSION;
	app->redis = rc;
	holt_ctx *h = holt_new(&cfg, app);
	CHECK(h != NULL, "holt_new failed");
	return h;
}

static int dispatch(holt_ctx *h, const char *method, const char *path, const char *query,
                    const holt_http_header *hdrs, size_t hdr_count,
                    const char *body, holt_http_resp *resp) {
	holt_http_req req;
	memset(&req, 0, sizeof(req));
	req.method = method;
	req.path = path;
	req.query = query ? query : "";
	req.host = "fracit.al";
	req.client_ip = "127.0.0.1";
	req.headers = hdrs;
	req.header_count = hdr_count;
	req.body = (const uint8_t *)body;
	req.body_len = body ? strlen(body) : 0;
	holt_http_resp_init(resp);
	return holt_on_http(h, &req, resp);
}

/* ---- Test cases ---- */

static void test_panel_html_and_options_cors(void) {
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&app, NULL);
	holt_http_resp resp;

	CHECK_EQ(dispatch(h, "GET", "/_holt/giveaways", "", NULL, 0, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(strstr(resp.content_type, "text/html") != NULL, "expected text/html");
	CHECK(resp_has_header(&resp, "Access-Control-Allow-Origin: *"), "missing CORS header");
	CHECK(resp_has_header(&resp, "Cache-Control: private, no-store"), "missing no-store header");
	CHECK(resp_has_header(&resp, "X-Robots-Tag: noindex, nofollow"), "missing noindex header");
	CHECK(strstr((const char *)resp.body, "sessionStorage") != NULL, "missing sessionStorage");
	CHECK(strstr((const char *)resp.body, "id=\"app\" style=\"display:none") != NULL, "panel not locked by default");
	CHECK(strstr((const char *)resp.body, "roblox.in.net/giveaways?id=") != NULL,
	      "missing advert link");
	holt_http_resp_free(&resp);

	CHECK_EQ(dispatch(h, "GET", "/_holt/giveaways/", "", NULL, 0, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	holt_http_resp_free(&resp);

	CHECK_EQ(dispatch(h, "OPTIONS", "/_holt/api/giveaways", "", NULL, 0, NULL, &resp), 1);
	CHECK_EQ(resp.status, 204);
	CHECK(resp_has_header(&resp, "Access-Control-Allow-Origin: *"), "missing CORS on OPTIONS");
	holt_http_resp_free(&resp);

	holt_free(h);
}

static void test_auth_headers_and_rejection(void) {
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&app, NULL);
	holt_http_resp resp;
	const char *create_body = "{\"title\":\"1k Robux\",\"rewardType\":\"robux\",\"rewardAmount\":1000}";

	unsetenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	unsetenv("HOLT_BYOD_TOKEN");
	setenv("HOLT_ROBLOX_BASE_URL", "https://roblox.in.net/", 1);
	holt_giveaway_set_http_fn(mock_http_cb);

	/* Missing auth -> 403 */
	mock_reset();
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", NULL, 0, create_body, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	/* Wrong secret -> 403 */
	mock_reset();
	holt_http_header bad_hdr[1] = {{ "X-Holt-Giveaway-Secret", "wrong-secret" }};
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", bad_hdr, 1, create_body, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	/* Fallback h->cfg.byod_token via X-BYOD-Token -> 200 */
	mock_reset();
	mock_push(201, "{\"ok\":true,\"id\":\"gw-101\"}");
	holt_http_header byod_hdr[1] = {{ "X-BYOD-Token", "test-byod-secret-12345" }};
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", byod_hdr, 1, create_body, &resp), 1);
	CHECK_EQ(resp.status, 201);
	CHECK_EQ(g_mock.call_count, 1);
	CHECK_STR(g_mock.last_url, "https://roblox.in.net/roblox/giveaways");
	CHECK(mock_has_header("X-Holt-Giveaway-Secret: test-byod-secret-12345"),
	      "upstream secret header missing");
	CHECK(strstr((const char *)resp.body,
	             "\"advertUrl\":\"https://roblox.in.net/giveaways?id=gw-101&ref=discord\"") != NULL,
	      "advertUrl injection missing");
	holt_http_resp_free(&resp);

	/* HOLT_ROBLOX_GIVEAWAY_SECRET via Authorization: Bearer -> 200 */
	setenv("HOLT_ROBLOX_GIVEAWAY_SECRET", "gw-env-secret-999", 1);
	mock_reset();
	mock_push(200, "{\"ok\":true,\"giveaway\":{\"id\":\"gw-202\"}}");
	holt_http_header bearer_hdr[1] = {{ "Authorization", "Bearer gw-env-secret-999" }};
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", bearer_hdr, 1, create_body, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK(mock_has_header("X-Holt-Giveaway-Secret: gw-env-secret-999"),
	      "env secret header missing");
	CHECK(strstr((const char *)resp.body,
	             "\"advertUrl\":\"https://roblox.in.net/giveaways?id=gw-202&ref=discord\"") != NULL,
	      "nested id advertUrl injection missing");
	holt_http_resp_free(&resp);

	/* X-Holt-Giveaway-Secret header -> 200 */
	mock_reset();
	mock_push(200, "{\"ok\":true,\"id\":\"gw-303\"}");
	holt_http_header gw_hdr[1] = {{ "X-Holt-Giveaway-Secret", "gw-env-secret-999" }};
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", gw_hdr, 1, create_body, &resp), 1);
	CHECK_EQ(resp.status, 200);
	holt_http_resp_free(&resp);

	/* Validation error on bad rewardType -> 400 */
	mock_reset();
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways", "", gw_hdr, 1,
	                  "{\"title\":\"Bad\",\"rewardType\":\"coins\"}", &resp), 1);
	CHECK_EQ(resp.status, 400);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	unsetenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	holt_giveaway_set_http_fn(NULL);
	holt_free(h);
}

static void test_list_signup_bonus_and_draw_proxy(void) {
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&app, NULL);
	holt_http_resp resp;

	setenv("HOLT_ROBLOX_BASE_URL", "https://roblox.in.net", 1);
	setenv("HOLT_ROBLOX_GIVEAWAY_SECRET", "draw-secret", 1);
	holt_giveaway_set_http_fn(mock_http_cb);
	holt_http_header hdr[1] = {{ "X-Holt-Giveaway-Secret", "draw-secret" }};

	/* Unauthenticated list and signup-bonus -> 403 */
	mock_reset();
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "", NULL, 0, NULL, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	mock_reset();
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways/signup-bonus", "", NULL, 0, NULL, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	/* Signed Holt session JWT: admin allowed (200), non-admin rejected (403) */
	holt_principal admin_p;
	memset(&admin_p, 0, sizeof(admin_p));
	snprintf(admin_p.key, sizeof(admin_p.key), "fracital:admin1");
	snprintf(admin_p.platform_id, sizeof(admin_p.platform_id), "fracital");
	snprintf(admin_p.name, sizeof(admin_p.name), "Admin");
	admin_p.admin = 1;
	char admin_tok[1024];
	CHECK_EQ(holt_issue_session(h, &admin_p, 600, admin_tok, sizeof(admin_tok)), 0);
	char admin_bearer[1040];
	snprintf(admin_bearer, sizeof(admin_bearer), "Bearer %s", admin_tok);
	holt_http_header admin_jwt_hdr[1] = {{ "Authorization", admin_bearer }};
	mock_reset();
	mock_push(200, "{\"giveaways\":[{\"id\":\"gw-jwt\"}]}");
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "", admin_jwt_hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	holt_http_resp_free(&resp);

	holt_principal user_p = admin_p;
	user_p.admin = 0;
	char user_tok[1024];
	CHECK_EQ(holt_issue_session(h, &user_p, 600, user_tok, sizeof(user_tok)), 0);
	char user_bearer[1040];
	snprintf(user_bearer, sizeof(user_bearer), "Bearer %s", user_tok);
	holt_http_header user_jwt_hdr[1] = {{ "Authorization", user_bearer }};
	mock_reset();
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "", user_jwt_hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 403);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	/* List all */
	mock_reset();
	mock_push(200, "{\"giveaways\":[{\"id\":\"gw-1\"}]}");
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(g_mock.last_method, "GET");
	CHECK_STR(g_mock.last_url, "https://roblox.in.net/roblox/giveaways");
	holt_http_resp_free(&resp);

	/* List by id */
	mock_reset();
	mock_push(200, "{\"id\":\"gw-1\"}");
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "id=gw-1", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(g_mock.last_url, "https://roblox.in.net/roblox/giveaways?id=gw-1");
	holt_http_resp_free(&resp);

	/* List by invalid id (%00 injection and >64 chars) -> 400 */
	mock_reset();
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways", "id=a%00b", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 400);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	mock_reset();
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways",
	                  "id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	                  hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 400);
	CHECK_EQ(g_mock.call_count, 0);
	holt_http_resp_free(&resp);

	/* Signup bonus */
	mock_reset();
	mock_push(200, "{\"tiers\":[{\"label\":\"New Player\",\"tix\":100}]}");
	CHECK_EQ(dispatch(h, "GET", "/_holt/api/giveaways/signup-bonus", "", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(g_mock.last_url, "https://roblox.in.net/roblox/rewards/signup-bonus");
	holt_http_resp_free(&resp);

	/* Draw winner */
	mock_reset();
	mock_push(200, "{\"ok\":true,\"winner\":\"Builderman\"}");
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways/gw-1/draw", "", hdr, 1, "{}", &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(g_mock.last_method, "POST");
	CHECK_STR(g_mock.last_url, "https://roblox.in.net/roblox/giveaways/gw-1/draw");
	CHECK(mock_has_header("X-Holt-Giveaway-Secret: draw-secret"), "missing draw secret header");
	holt_http_resp_free(&resp);

	unsetenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	holt_giveaway_set_http_fn(NULL);
	holt_free(h);
}

static void test_discord_announce_embed(void) {
	hw_app_ctx app;
	holt_ctx *h = make_ctx(&app, NULL);
	holt_http_resp resp;

	setenv("HOLT_ROBLOX_BASE_URL", "https://roblox.in.net", 1);
	setenv("HOLT_ROBLOX_GIVEAWAY_SECRET", "ann-secret", 1);
	setenv("COMMUNITY_DISCORD_BOT_TOKEN", "bot-tok-test", 1);
	holt_giveaway_set_http_fn(mock_http_cb);

	mock_reset();
	/* 1st call: upstream fetch for giveaway details; 2nd call: Discord messages POST */
	mock_push(200, "{\"giveaway\":{\"id\":\"gw-99\",\"title\":\"Weekend Robux\","
	               "\"rewardType\":\"robux\",\"rewardAmount\":500,\"endsAt\":\"2026-12-31T00:00:00Z\"}}");
	mock_push(200, "{\"id\":\"123456789012345678\"}");

	holt_http_header hdr[1] = {{ "X-Holt-Giveaway-Secret", "ann-secret" }};
	const char *body = "{\"channelId\":\"123456789012345678\",\"note\":\"Good luck!\"}";
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways/gw-99/announce", "", hdr, 1, body, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_EQ(g_mock.call_count, 2);
	CHECK_STR(g_mock.last_method, "POST");
	CHECK_STR(g_mock.last_url, "https://discord.com/api/v10/channels/123456789012345678/messages");
	CHECK(mock_has_header("Authorization: Bot bot-tok-test"), "missing Bot auth header");
	CHECK(strstr(g_mock.last_body, "Weekend Robux") != NULL, "missing fetched title");
	CHECK(strstr(g_mock.last_body, "500 robux") != NULL, "missing reward text");
	CHECK(strstr(g_mock.last_body, "100 Tix signup bonus") != NULL, "missing 100 Tix bonus callout");
	CHECK(strstr(g_mock.last_body, "https://roblox.in.net/giveaways?id=gw-99&ref=discord") != NULL,
	      "missing advert link in embed");
	CHECK(strstr(g_mock.last_body, "Good luck!") != NULL, "missing note in embed");
	CHECK(strstr((const char *)resp.body, "\"ok\":true") != NULL, "missing ok:true");
	holt_http_resp_free(&resp);

	/* Announce when upstream metadata fetch returns 404 (verifies no leak in LSan) */
	mock_reset();
	mock_push(404, "{\"ok\":false,\"error\":\"not found\"}");
	mock_push(200, "{\"id\":\"123456789012345679\"}");
	CHECK_EQ(dispatch(h, "POST", "/_holt/api/giveaways/gw-404/announce", "", hdr, 1,
	                  "{\"channelId\":\"123456789012345678\"}", &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_EQ(g_mock.call_count, 2);
	CHECK(strstr(g_mock.last_body, "Roblox Giveaway") != NULL, "missing default title on 404 fetch");
	holt_http_resp_free(&resp);

	unsetenv("COMMUNITY_DISCORD_BOT_TOKEN");
	unsetenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	holt_giveaway_set_http_fn(NULL);
	holt_free(h);
}

static void test_guild_member_check_and_redis_cache(void) {
	mock_redis mr;
	memset(&mr, 0, sizeof(mr));
	hw_redis_client *rc = hw_redis_client_wrap(&mr, &g_mock_redis_ops, 0);
	CHECK(rc != NULL, "hw_redis_client_wrap failed");

	hw_app_ctx app;
	holt_ctx *h = make_ctx(&app, rc);
	holt_http_resp resp;

	setenv("HOLT_ROBLOX_GIVEAWAY_SECRET", "guild-secret", 1);
	setenv("DISCORD_BOT_TOKEN", "fallback-bot-tok", 1);
	unsetenv("COMMUNITY_DISCORD_BOT_TOKEN");
	holt_giveaway_set_http_fn(mock_http_cb);

	holt_http_header hdr[1] = {{ "Authorization", "Bearer guild-secret" }};
	const char *path_in = "/_holt/api/discord/guild/111111111111111111/member/222222222222222222";
	const char *path_out = "/_holt/api/discord/guild/111111111111111111/member/333333333333333333";

	/* 200 -> inGuild=true, cached for 60s */
	mock_reset();
	mock_push(200, "{\"user\":{\"id\":\"222222222222222222\"}}");
	CHECK_EQ(dispatch(h, "GET", path_in, "", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_EQ(g_mock.call_count, 1);
	CHECK_STR(g_mock.last_url,
	          "https://discord.com/api/v10/guilds/111111111111111111/members/222222222222222222");
	CHECK(mock_has_header("Authorization: Bot fallback-bot-tok"), "missing fallback bot token");
	CHECK_STR((const char *)resp.body,
	          "{\"ok\":true,\"inGuild\":true,\"guildId\":\"111111111111111111\",\"userId\":\"222222222222222222\"}");
	CHECK_EQ(mr.set_calls, 1);
	CHECK_EQ(mr.ttls[0], 60000);
	CHECK_STR(mr.keys[0], "holt:dguild:v1:111111111111111111:222222222222222222");
	holt_http_resp_free(&resp);

	/* Repeat -> Redis cache hit, zero HTTP calls */
	mock_reset();
	CHECK_EQ(dispatch(h, "GET", path_in, "", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_EQ(g_mock.call_count, 0);
	CHECK_EQ(mr.get_hits, 1);
	CHECK_STR((const char *)resp.body,
	          "{\"ok\":true,\"inGuild\":true,\"guildId\":\"111111111111111111\",\"userId\":\"222222222222222222\"}");
	holt_http_resp_free(&resp);

	/* 404 -> inGuild=false */
	mock_reset();
	mock_push(404, "{\"message\":\"Unknown Member\"}");
	CHECK_EQ(dispatch(h, "GET", path_out, "", hdr, 1, NULL, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_EQ(g_mock.call_count, 1);
	CHECK_STR((const char *)resp.body,
	          "{\"ok\":true,\"inGuild\":false,\"guildId\":\"111111111111111111\",\"userId\":\"333333333333333333\"}");
	CHECK_EQ(mr.set_calls, 2);
	holt_http_resp_free(&resp);

	unsetenv("DISCORD_BOT_TOKEN");
	unsetenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	holt_giveaway_set_http_fn(NULL);
	holt_free(h);
	hw_redis_client_free(rc);
}

int main(void) {
	RUN_CASE(test_panel_html_and_options_cors);
	RUN_CASE(test_auth_headers_and_rejection);
	RUN_CASE(test_list_signup_bonus_and_draw_proxy);
	RUN_CASE(test_discord_announce_embed);
	RUN_CASE(test_guild_member_check_and_redis_cache);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
