/*
 * tests/c/test_filter_impero.c - Unit tests for Impero Backdrop MV3 probe.
 */
#include "filter_probe_impero.h"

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

static void test_cluster_parser(void) {
	char host[128];

	static const char ok_json[] = "{\"cluster_hostname\":\"api.us-east.backdrop.cloud\"}";
	CHECK_EQ(holt_fp_impero_parse_cluster_response(ok_json, sizeof(ok_json) - 1u, host, sizeof(host)),
	         0, "valid cluster parse");
	CHECK_STR(host, "api.us-east.backdrop.cloud", "cluster hostname");

	static const char not_found[] = "{\"error\":true,\"message\":\"School not found\"}";
	CHECK_EQ(holt_fp_impero_parse_cluster_response(not_found, sizeof(not_found) - 1u,
	                                               host, sizeof(host)),
	         -1, "School not found must fail");

	static const char bad_host[] = "{\"cluster_hostname\":\"evil.com/path\"}";
	CHECK_EQ(holt_fp_impero_parse_cluster_response(bad_host, sizeof(bad_host) - 1u,
	                                               host, sizeof(host)),
	         -1, "unsafe cluster hostname must fail");
}

static void test_session_parser(void) {
	char sid[64];
	char hub_url[256];
	char hub_tok[128];

	static const char ok_sess[] =
		"{\"session_id\":\"sess-123\",\"person_id\":\"p-1\",\"person_type\":\"student\","
		"\"hub_url\":\"wss://hub.us-east.backdrop.cloud/ws\",\"hub_token\":\"tok-xyz\"}";
	CHECK_EQ(holt_fp_impero_parse_session_response(ok_sess, sizeof(ok_sess) - 1u,
	                                               sid, sizeof(sid),
	                                               hub_url, sizeof(hub_url),
	                                               hub_tok, sizeof(hub_tok)),
	         0, "valid session parse");
	CHECK_STR(sid, "sess-123", "session_id");
	CHECK_STR(hub_url, "wss://hub.us-east.backdrop.cloud/ws", "hub_url");
	CHECK_STR(hub_tok, "tok-xyz", "hub_token");

	static const char bad_scheme[] =
		"{\"session_id\":\"s\",\"hub_url\":\"https://hub.example/ws\",\"hub_token\":\"t\"}";
	CHECK_EQ(holt_fp_impero_parse_session_response(bad_scheme, sizeof(bad_scheme) - 1u,
	                                               sid, sizeof(sid),
	                                               hub_url, sizeof(hub_url),
	                                               hub_tok, sizeof(hub_tok)),
	         -1, "non-ws hub_url must fail");
}

static void test_twin_parser_and_eval(void) {
	holt_impero_twin twin;
	holt_filter_result r;

	/* WebSocket twin_desired envelope with array blockList */
	static const char ws_block[] =
		"{\"method\":\"twin_desired\",\"payload\":{"
		"\"disableWeb\":false,"
		"\"blockList\":[\"porn.com\",\"*casino*\"],"
		"\"allowList\":[]}}";
	CHECK_EQ(holt_fp_impero_parse_twin(ws_block, sizeof(ws_block) - 1u, &twin), 0,
	         "twin_desired array parse");
	CHECK_EQ(twin.disable_web, 0, "disableWeb false");
	CHECK_EQ(twin.block_count, 2, "block_count 2");
	CHECK_EQ(twin.allow_count, 0, "allow_count 0");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://porn.com/", &r), 0, "eval porn.com");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "porn.com blocked");
	CHECK_STR(r.category, "Tutor Block List", "porn.com category");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://MYCASINO.example.org/play", &r), 0,
	         "eval wildcard case-insensitive");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "wildcard casino blocked");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://example.com/", &r), 0, "eval example.com");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com allowed");
	CHECK_STR(r.category, "Allowed", "example.com category");

	/* Object-shaped allowList (matching Object.values(e.allowList) in ClassroomManager) */
	static const char obj_allow[] =
		"{\"allowList\":{\"0\":\"khanacademy.org\",\"1\":\"*wikipedia.org*\"}}";
	CHECK_EQ(holt_fp_impero_parse_twin(obj_allow, sizeof(obj_allow) - 1u, &twin), 0,
	         "bare object allowList parse");
	CHECK_EQ(twin.allow_count, 2, "allow_count 2");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://en.wikipedia.org/wiki/C", &r), 0,
	         "eval whitelisted");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wikipedia allowed");
	CHECK_STR(r.category, "Tutor Allow List", "wikipedia category");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://example.com/", &r), 0,
	         "eval not in allowList");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "example.com blocked by allowList");
	CHECK_STR(r.category, "Not in Tutor Allow List", "allowList block category");

	/* disableWeb blocks everything except chrome:// and chrome-extension:// */
	static const char dw_json[] = "{\"disableWeb\":true}";
	CHECK_EQ(holt_fp_impero_parse_twin(dw_json, sizeof(dw_json) - 1u, &twin), 0,
	         "disableWeb parse");
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "https://example.com/", &r), 0, "eval disableWeb");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "disableWeb blocks web");
	CHECK_STR(r.category, "Web Disabled", "disableWeb category");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_evaluate_url(&twin, "chrome://settings", &r), 0, "eval chrome url");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "chrome:// allowed");

	/* Non-twin WebSocket method must be rejected */
	static const char dm_json[] = "{\"method\":\"direct_message\",\"payload\":{\"url\":\"https://a.test\"}}";
	CHECK_EQ(holt_fp_impero_parse_twin(dm_json, sizeof(dm_json) - 1u, &twin), -1,
	         "direct_message rejected");
}

static void test_env_and_probe_check(void) {
	unsetenv("HOLT_IMPERO_TWIN_JSON");
	unsetenv("HOLT_IMPERO_SCHOOL_CODE");
	unsetenv("HOLT_IMPERO_USERNAME");
	unsetenv("HOLT_IMPERO_ACCESS_CODE");
	CHECK_STR(HOLT_IMPERO_CLIENT_TOKEN, "0xBADC0FFEE", "vendor-global Backdrop bearer constant");
	CHECK_EQ(holt_fp_impero_is_configured(), 0, "unconfigured when env unset");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "unconfigured probe fails");

	setenv("HOLT_IMPERO_TWIN_JSON", "{\"blockList\":[\"blocked.test\"]}", 1);
	CHECK_EQ(holt_fp_impero_is_configured(), 1, "configured with HOLT_IMPERO_TWIN_JSON");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_probe_check(NULL, NULL, "https://blocked.test/", "blocked.test", &r),
	         0, "twin json probe block rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "twin json probe block verdict");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_impero_probe_check(NULL, NULL, "https://ok.test/", "ok.test", &r),
	         0, "twin json probe allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "twin json probe allow verdict");

	unsetenv("HOLT_IMPERO_TWIN_JSON");
	holt_fp_impero_cache_free();
}

int main(void) {
	test_cluster_parser();
	test_session_parser();
	test_twin_parser_and_eval();
	test_env_and_probe_check();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d IMPERO CHECKS PASSED\n", g_checks);
	return 0;
}
