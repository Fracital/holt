/*
 * tests/c/test_filter_hapara.c - Unit tests for Hapara Highlights probe, config,
 * session state, WhiteList regex, and HLBus WebSocket frame parsers.
 */
#define _POSIX_C_SOURCE 200809L

#include "filter_probe_hapara.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(cond)) {                                                                             \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_EQ(a, b, msg)                                                                        \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((a) != (b)) {                                                                          \
			fprintf(stderr, "FAIL %s:%d: %s (got %ld, want %ld)\n", __FILE__, __LINE__, (msg),     \
			        (long)(a), (long)(b));                                                         \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void test_whitelist_regex(void) {
	CHECK_EQ(holt_fp_hapara_match_whitelist("^https://clever.com/.*", "https://clever.com/in/acme",
	                                        "clever.com"),
	         1, "whitelist regex exact match");
	CHECK_EQ(holt_fp_hapara_match_whitelist("^https://clever.com/.*", "https://evil.com/clever.com",
	                                        "evil.com"),
	         0, "whitelist regex rejects non-anchored host");
	CHECK_EQ(holt_fp_hapara_match_whitelist("^https://learning.amplify.com.*",
	                                        "https://learning.amplify.com/app",
	                                        "learning.amplify.com"),
	         1, "whitelist amplify match");
	CHECK_EQ(holt_fp_hapara_match_whitelist("", "https://example.com/", "example.com"), 0,
	         "empty whitelist pattern");
}

static void test_parse_config(void) {
	/* Real /admin/config/highlights response shape for an inactive domain. */
	static const char inactive_cfg[] =
	    "[{\"Email\":\"student@example.invalid\",\"PrimaryEmail\":\"\","
	    "\"ID\":\"\",\"HLBusURL\":\"wss://hl.hapara.com/lithium/watch/hl/student/\","
	    "\"Valid\":false,\"InvalidCode\":\"domain_not_active\","
	    "\"Classes\":null,\"WhiteList\":[\"^https://clever.com/.*\",\"^chrome://camera-app/.*\"]}]";

	holt_hapara_config cfg;
	CHECK_EQ(holt_fp_hapara_parse_config(inactive_cfg, sizeof(inactive_cfg) - 1u,
	                                     "https://clever.com/login", "clever.com", &cfg),
	         0, "parse inactive config");
	CHECK_EQ(cfg.valid, 0, "inactive valid=0");
	CHECK_STR(cfg.invalid_code, "domain_not_active", "invalid_code");
	CHECK_STR(cfg.hl_bus_url, "wss://hl.hapara.com/lithium/watch/hl/student/", "hl_bus_url");
	CHECK_EQ(cfg.whitelisted, 1, "whitelisted clever.com");
	CHECK_STR(cfg.classes_json, "[]", "null classes fallback");

	/* Active student config with classes and non-whitelisted URL. */
	static const char active_cfg[] =
	    "[{\"Email\":\"s@school.edu\",\"PrimaryEmail\":\"s@school.edu\","
	    "\"ID\":\"stu-42\",\"HLBusURL\":\"wss://hl.hapara.com/watch/hl/student/\","
	    "\"Valid\":true,\"InvalidCode\":\"\","
	    "\"Classes\":[\"math-101\",\"sci-202\"],\"WhiteList\":[\"^https://clever.com/.*\"]}]";

	CHECK_EQ(holt_fp_hapara_parse_config(active_cfg, sizeof(active_cfg) - 1u,
	                                     "https://porn.com/", "porn.com", &cfg),
	         0, "parse active config");
	CHECK_EQ(cfg.valid, 1, "active valid=1");
	CHECK_STR(cfg.user_id, "stu-42", "user_id");
	CHECK_STR(cfg.classes_json, "[\"math-101\",\"sci-202\"]", "classes_json");
	CHECK_EQ(cfg.whitelisted, 0, "porn.com not whitelisted");

	CHECK_EQ(holt_fp_hapara_parse_config("", 0, "https://example.com/", "example.com", &cfg), -1,
	         "empty config fails");
}

static void test_eval_state(void) {
	holt_filter_result r;
	int had = 0;

	/* Filter session blocks matching domain and allows non-matching domain. */
	static const char filter_state[] =
	    "{\"Messages\":[],\"CurrentSessions\":[{"
	    "\"ID\":\"sess-1\",\"Type\":\"filter\",\"End\":2000000000000,"
	    "\"Links\":[\"https://porn.com\",\"https://casino.com\"]}]}";

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(filter_state, sizeof(filter_state) - 1u,
	                                   "https://porn.com/video", "porn.com", 1700000000000, &r,
	                                   &had),
	         0, "filter block parse");
	CHECK_EQ(had, 1, "filter had_session");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "filter blocks porn.com");
	CHECK_STR(r.category, "Filter Session Block", "filter block category");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(filter_state, sizeof(filter_state) - 1u,
	                                   "https://example.com/", "example.com", 1700000000000, &r,
	                                   &had),
	         0, "filter allow parse");
	CHECK_EQ(had, 1, "filter allow had_session");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "filter allows example.com");
	CHECK_STR(r.category, "Allowed by session", "filter allow category");

	/* Expired filter session is ignored when now_ms >= End. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(filter_state, sizeof(filter_state) - 1u,
	                                   "https://porn.com/", "porn.com", 2000000000001, &r, &had),
	         0, "expired session parse");
	CHECK_EQ(had, 0, "expired session ignored");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "expired session allows");

	/* Focus session (whole_site) allows listed host and blocks unlisted host. */
	static const char focus_state[] =
	    "{\"CurrentSessions\":[{\"ID\":\"sess-2\",\"Type\":\"focus\","
	    "\"FocusSessionDetails\":{\"FocusType\":\"whole_site\"},"
	    "\"Links\":[\"https://khanacademy.org\"]}]}";

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(focus_state, sizeof(focus_state) - 1u,
	                                   "https://www.khanacademy.org/math", "www.khanacademy.org", 0,
	                                   &r, &had),
	         0, "focus allow parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "focus allows khanacademy.org");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(focus_state, sizeof(focus_state) - 1u,
	                                   "https://casino.com/", "casino.com", 0, &r, &had),
	         0, "focus block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "focus blocks casino.com");
	CHECK_STR(r.category, "Focus Session Block", "focus block category");

	/* Focus session (links mode) requires exact URL or Google Docs alias match. */
	static const char focus_links[] =
	    "{\"CurrentSessions\":[{\"ID\":\"sess-3\",\"Type\":\"focus\","
	    "\"FocusSessionDetails\":{\"FocusType\":\"links\"},"
	    "\"Links\":[\"https://docs.google.com/document/d/abc123/edit\"]}]}";

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(focus_links, sizeof(focus_links) - 1u,
	                                   "https://docs.google.com/document/d/abc123/view",
	                                   "docs.google.com", 0, &r, &had),
	         0, "focus links google alias");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "google doc alias allowed");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(focus_links, sizeof(focus_links) - 1u,
	                                   "https://docs.google.com/document/d/other999/edit",
	                                   "docs.google.com", 0, &r, &had),
	         0, "focus links other doc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "other google doc blocked");

	/* Lock and pausescreen sessions. */
	static const char lock_state[] = "{\"CurrentSessions\":[{\"ID\":\"4\",\"Type\":\"lock\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(lock_state, sizeof(lock_state) - 1u, "https://example.com/",
	                                   "example.com", 0, &r, &had),
	         0, "lock parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "lock blocks");

	static const char pause_state[] =
	    "{\"CurrentSessions\":[{\"ID\":\"5\",\"Type\":\"pausescreen\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_state(pause_state, sizeof(pause_state) - 1u,
	                                   "https://example.com/", "example.com", 0, &r, &had),
	         0, "pause parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN, "pause warns");
}

static void test_ws_protocol(void) {
	char hs[256];
	CHECK_EQ(holt_fp_hapara_build_ws_handshake("stu-42", "inst-1", "s@school.edu", hs, sizeof(hs)),
	         0, "ws handshake build");
	CHECK_STR(hs, "{\"students\":[\"stu-42\"],\"instance_id\":\"inst-1\",\"domain\":\"school.edu\"}",
	          "ws handshake json");

	holt_filter_result r;
	int handled = 0;

	/* Control frame -> handled=0. */
	static const char pong[] = "{\"type\":\"connection.pong\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_parse_ws_message(pong, sizeof(pong) - 1u, "https://porn.com/",
	                                         "porn.com", 0, &r, &handled),
	         0, "pong parse");
	CHECK_EQ(handled, 0, "pong not session");

	/* system.guidebrowsing session.state.create -> BLOCK. */
	static const char gb_create[] =
	    "{\"type\":\"system.guidebrowsing\",\"channel\":\"stu-42\","
	    "\"data\":{\"type\":\"session.state.create\",\"Session\":{"
	    "\"ID\":\"ws-1\",\"Type\":\"filter\",\"Links\":[\"https://porn.com\"]}}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_parse_ws_message(gb_create, sizeof(gb_create) - 1u, "https://porn.com/",
	                                         "porn.com", 0, &r, &handled),
	         0, "ws guidebrowsing create");
	CHECK_EQ(handled, 1, "ws guidebrowsing handled");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ws guidebrowsing blocks porn.com");

	/* system.guidebrowsing session.state.release -> ALLOW. */
	static const char gb_rel[] =
	    "{\"type\":\"system.guidebrowsing\",\"data\":{\"type\":\"session.state.release\",\"ID\":\"ws-1\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_parse_ws_message(gb_rel, sizeof(gb_rel) - 1u, "https://porn.com/",
	                                         "porn.com", 0, &r, &handled),
	         0, "ws guidebrowsing release");
	CHECK_EQ(handled, 1, "ws release handled");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ws release allows");

	/* system.pausesession pausescreen.state.create -> WARN. */
	static const char pause_ws[] =
	    "{\"type\":\"system.pausesession\",\"data\":{\"type\":\"pausescreen.state.create\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_parse_ws_message(pause_ws, sizeof(pause_ws) - 1u,
	                                         "https://example.com/", "example.com", 0, &r,
	                                         &handled),
	         0, "ws pause create");
	CHECK_EQ(handled, 1, "ws pause handled");
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN, "ws pause warns");
}

static void test_filter_deledao_verdicts(void) {
	holt_filter_result r;

	/* BLOCK host (porn.com live raw response): blocked verdict with non-empty category. */
	static const char porn_body[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"porn.com\",\"Cats\":[105],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_filter_http(200L, porn_body, sizeof(porn_body) - 1u, &r), 0,
	         "hapara filter porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "hapara filter porn.com verdict");
	CHECK(r.category[0] != '\0', "hapara filter porn.com non-empty category");
	CHECK_STR(r.category, "Adult Content", "hapara filter porn.com category");
	CHECK_STR(r.source, "hapara-deledao", "hapara filter porn.com source");

	/* BLOCK host (casino.com live raw response): blocked verdict with Gambling category. */
	static const char casino_body[] =
	    "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Domain\":\"casino.com\",\"Cats\":[109],"
	    "\"Exp\":\"1d\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_filter_http(200L, casino_body, sizeof(casino_body) - 1u, &r), 0,
	         "hapara filter casino.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "hapara filter casino.com verdict");
	CHECK(r.category[0] != '\0', "hapara filter casino.com non-empty category");
	CHECK_STR(r.category, "Gambling", "hapara filter casino.com category");
	CHECK_STR(r.source, "hapara-deledao", "hapara filter casino.com source");

	/* Known ALLOW host (example.com live raw response): empty DomainCategoryList -> ALLOW. */
	static const char example_body[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_filter_http(200L, example_body, sizeof(example_body) - 1u, &r), 0,
	         "hapara filter example.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "hapara filter example.com verdict");
	CHECK_STR(r.category, "Allowed", "hapara filter example.com category");
	CHECK_STR(r.source, "hapara-deledao", "hapara filter example.com source");

	/* Unknown host (nonexistent-holt-test-xyz123.example live raw response): Deledao returns
	 * empty DomainCategoryList, which maps to ALLOW ("Allowed"). */
	static const char unknown_body[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_hapara_eval_filter_http(200L, unknown_body, sizeof(unknown_body) - 1u, &r), 0,
	         "hapara filter unknown host rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "hapara filter unknown host verdict");
	CHECK_STR(r.category, "Allowed", "hapara filter unknown host category");

	/* HTTP 401 yields HOLT_VERDICT_ERROR and never ALLOW. */
	static const char unauth_body[] = "{\"error\":\"unauthorized\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_eval_filter_http(401L, unauth_body, sizeof(unauth_body) - 1u, &r), -1,
	         "hapara filter 401 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "hapara filter 401 verdict");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara filter 401 must never allow");

	/* HTTP 403 yields HOLT_VERDICT_ERROR and never ALLOW. */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_eval_filter_http(403L, "Forbidden", 9u, &r), -1,
	         "hapara filter 403 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "hapara filter 403 verdict");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara filter 403 must never allow");

	/* Transport failure (status 0) yields HOLT_VERDICT_ERROR and never ALLOW. */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_eval_filter_http(0L, "", 0u, &r), -1,
	         "hapara filter transport failure rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "hapara filter transport failure verdict");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara filter transport failure must never allow");

	/* Malformed JSON on 200 yields HOLT_VERDICT_ERROR and never ALLOW. */
	static const char bad_json[] = "{\"Version\":\"1.2\",\"DomainCategoryList\":[{\"Cats\":[105";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_eval_filter_http(200L, bad_json, sizeof(bad_json) - 1u, &r), -1,
	         "hapara filter malformed json rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "hapara filter malformed json verdict");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara filter malformed json must never allow");
}

static void test_registration_and_error_paths(void) {
	unsetenv("HOLT_HAPARA_EMAIL");
	CHECK_EQ(holt_fp_hapara_is_configured(), 0, "highlights email unconfigured when env unset");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine create");
	if (eng) {
#ifdef HOLT_HAVE_CURL
		CHECK_EQ(holt_fp_hapara_register(eng), 0, "register succeeds via Deledao without email");
#else
		CHECK_EQ(holt_fp_hapara_register(eng), 1, "register skips without libcurl");
#endif
		holt_filter_engine_free(eng);
	}

	/* Invalid host yields HOLT_VERDICT_ERROR and never ALLOW. */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_probe_check(NULL, NULL, "https://bad host/", "bad host", &r), -1,
	         "probe_check rejects invalid host");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "invalid host verdict is ERROR");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "invalid host must never allow");

	/* Invalid HOLT_DELEDAO_AUTH yields HOLT_VERDICT_ERROR without hitting network. */
	const char *saved_auth = getenv("HOLT_DELEDAO_AUTH");
	char saved_copy[128] = { 0 };
	int had_saved = 0;
	if (saved_auth) {
		snprintf(saved_copy, sizeof(saved_copy), "%s", saved_auth);
		had_saved = 1;
	}
	setenv("HOLT_DELEDAO_AUTH", "invalid\"token", 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_hapara_probe_check(NULL, NULL, "https://example.com/", "example.com", &r), -1,
	         "probe_check rejects unsafe auth token");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "unsafe auth verdict is ERROR");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "unsafe auth must never allow");
	if (had_saved) {
		setenv("HOLT_DELEDAO_AUTH", saved_copy, 1);
	} else {
		unsetenv("HOLT_DELEDAO_AUTH");
	}
}

int main(void) {
	test_whitelist_regex();
	test_parse_config();
	test_eval_state();
	test_ws_protocol();
	test_filter_deledao_verdicts();
	test_registration_and_error_paths();

	if (g_failures > 0) {
		fprintf(stderr, "%d of %d HAPARA CHECKS FAILED\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d HAPARA CHECKS PASSED\n", g_checks);
	return 0;
}
