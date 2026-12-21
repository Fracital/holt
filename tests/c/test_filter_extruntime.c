/*
 * tests/c/test_filter_extruntime.c - Offline fixture tests for filter_probe_extruntime.
 *
 * Covers all five extension-runtime error cases plus happy-path verdicts and
 * provider registration via an injectable fixture runner (zero network).
 */
#include "filter_probe_extruntime.h"

#include <stdio.h>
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

#define CHECK_STR_CONTAINS(hay, needle, msg)                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(hay) || strstr((hay), (needle)) == NULL) {                                           \
			fprintf(stderr, "FAIL %s:%d: %s (\"%s\" missing \"%s\")\n", __FILE__, __LINE__,        \
			        (msg), (hay) ? (hay) : "(null)", (needle));                                    \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

/* Error case 1: install failed ("ok":false) and malformed/empty JSON. */
static void test_err1_install_failed_and_malformed(void) {
	holt_filter_result r;

	static const char install_fail_json[] =
	    "{\"ok\":false,\"v8_attached\":true,\"error\":\"manifest.json missing\"}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(install_fail_json, sizeof(install_fail_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err1 install fail rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err1 install fail verdict");
	CHECK_STR_CONTAINS(r.category, "Probe error:", "err1 prefix");
	CHECK_STR_CONTAINS(r.category, "manifest.json missing", "err1 reason");

	static const char malformed_json[] = "{truncated";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(malformed_json, sizeof(malformed_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err1 malformed rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err1 malformed verdict");
	CHECK_STR_CONTAINS(r.category, "Probe error:", "err1 malformed prefix");

	CHECK_EQ(holt_fp_extruntime_parse_probe_json("", 0, "https://porn.com/", &r), 0, "err1 empty rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err1 empty verdict");
}

/* Error case 2: V8 runtime not attached and no static DNR rules. */
static void test_err2_v8_unavailable(void) {
	holt_filter_result r;

	static const char no_v8_json[] =
	    "{\"ok\":true,\"v8_attached\":false,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"matches\":[{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(no_v8_json, sizeof(no_v8_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err2 no v8 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err2 no v8 verdict");
	CHECK_STR_CONTAINS(r.category, "V8 runtime unavailable", "err2 reason");
}

/*
 * Error case 3: JS init exception in v8_init_err even though hw_ext_install_dir returned 0
 * ("ok":true). Must NEVER report ALLOW.
 */
static void test_err3_js_init_exception_on_rc0(void) {
	holt_filter_result r;

	static const char js_err_json[] =
	    "{\"ok\":true,\"v8_attached\":true,"
	    "\"v8_init_err\":\"ReferenceError: indexedDB is not defined\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"matches\":[{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(js_err_json, sizeof(js_err_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err3 js init err rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err3 js init err verdict");
	CHECK_STR_CONTAINS(r.category, "JS init failed", "err3 prefix");
	CHECK_STR_CONTAINS(r.category, "indexedDB", "err3 detail");
}

/*
 * Error case 4: non-deciding or unseeded bundle (0 rules, 0 blocking webRequest listeners,
 * e.g. impero / dyknowCloud / unseeded goguardian). Must NEVER report ALLOW.
 */
static void test_err4_non_deciding_or_unseeded(void) {
	holt_filter_result r;

	static const char impero_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0},"
	    "{\"url\":\"https://example.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(impero_json, sizeof(impero_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err4 non-deciding rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err4 non-deciding verdict");
	CHECK_STR_CONTAINS(r.category, "no active blocking rules or listeners", "err4 reason");
}

/*
 * Error case 5: hardcoded catch-all rule (interclass rules/guard.json redirects every URL
 * including example.com with rule_id 1) AND missing target URL in matches[].
 */
static void test_err5_catch_all_and_missing_target(void) {
	holt_filter_result r;

	static const char interclass_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":1,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":true,\"action\":\"redirect\",\"rule_id\":1,"
	    "\"redirect_url\":\"chrome-extension://id/pages/blocked-page.html\"},"
	    "{\"url\":\"https://casino.com/\",\"matched\":true,\"action\":\"redirect\",\"rule_id\":1,"
	    "\"redirect_url\":\"chrome-extension://id/pages/blocked-page.html\"},"
	    "{\"url\":\"https://example.com/\",\"matched\":true,\"action\":\"redirect\",\"rule_id\":1,"
	    "\"redirect_url\":\"chrome-extension://id/pages/blocked-page.html\"}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(interclass_json, sizeof(interclass_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err5 catch-all rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err5 catch-all verdict");
	CHECK_STR_CONTAINS(r.category, "catch-all rule", "err5 catch-all reason");

	static const char missing_target_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":1,"
	    "\"matches\":["
	    "{\"url\":\"https://example.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(missing_target_json, sizeof(missing_target_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err5 missing target rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err5 missing target verdict");
	CHECK_STR_CONTAINS(r.category, "target URL missing", "err5 missing target reason");
}

/* Happy paths: seeded pre-init webRequest block/allow, DNR block/allow, and injectable runner. */
typedef struct mock_runner_ctx {
	const char *fixture_json;
	int fail_runner;
} mock_runner_ctx;

static int mock_runner(void *ud, const char *bundle_dir, const char *canonical_url,
                       char *json_out, size_t json_cap, size_t *json_len_out) {
	(void)bundle_dir;
	(void)canonical_url;
	const mock_runner_ctx *ctx = (const mock_runner_ctx *)ud;
	if (!ctx || ctx->fail_runner || !ctx->fixture_json) return -1;
	size_t len = strlen(ctx->fixture_json);
	if (len >= json_cap) return -1;
	memcpy(json_out, ctx->fixture_json, len + 1u);
	*json_len_out = len;
	return 0;
}

static void test_happy_paths_and_provider_seam(void) {
	holt_filter_result r;

	/* Seeded extension blocks porn.com via webRequest and allows example.com. */
	static const char seeded_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":1,"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":true,\"action\":\"block\",\"rule_id\":0},"
	    "{\"url\":\"https://example.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";

	CHECK_EQ(holt_fp_extruntime_parse_probe_json(seeded_json, sizeof(seeded_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "seeded block rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "seeded block verdict");
	CHECK_STR_CONTAINS(r.category, "Blocked by extension webRequest", "seeded block cat");

	CHECK_EQ(holt_fp_extruntime_parse_probe_json(seeded_json, sizeof(seeded_json) - 1u,
	                                             "https://example.com/", &r),
	         0, "seeded allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "seeded allow verdict");

	/* Explicit DNR allow rule */
	static const char dnr_allow_json[] =
	    "{\"ok\":true,\"v8_attached\":false,\"v8_init_err\":\"\","
	    "\"static_rule_count\":2,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"matches\":["
	    "{\"url\":\"https://example.com/\",\"matched\":true,\"action\":\"allow\",\"rule_id\":42}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(dnr_allow_json, sizeof(dnr_allow_json) - 1u,
	                                             "https://example.com/", &r),
	         0, "dnr allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "dnr allow verdict");
	CHECK_STR_CONTAINS(r.category, "#42", "dnr allow rule id");

	/* Provider ops seam via holt_fp_extruntime_probe_check */
	mock_runner_ctx mctx = { .fixture_json = seeded_json, .fail_runner = 0 };
	holt_extruntime_probe_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.slug, sizeof(cfg.slug), "securly");
	snprintf(cfg.bundle_dir, sizeof(cfg.bundle_dir), "/tmp/fixture-bundle");
	cfg.runner = mock_runner;
	cfg.runner_ud = &mctx;

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_extruntime_probe_check(&cfg, NULL, "https://porn.com/", "porn.com", &r),
	         0, "provider check block rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "provider check block verdict");

	/* Runner failure -> HOLT_VERDICT_ERROR */
	mctx.fail_runner = 1;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_extruntime_probe_check(&cfg, NULL, "https://porn.com/", "porn.com", &r),
	         0, "provider check runner fail rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "provider check runner fail verdict");
	CHECK_STR_CONTAINS(r.category, "runner failed", "provider check runner fail reason");
}

/*
 * Error case 6: an ALLOW nobody decided.
 *   - securly shape: the extension's own policy fetch failed (hostErrors non-empty),
 *     so its rule set is a stub and "allowed" is the absence of a policy.
 *   - no-action shape: action none with zero blocking listeners means nothing matched
 *     and nothing was asked, so an empty list and a clean verdict look identical.
 * A BLOCK or REDIRECT must survive both, because a matched rule is direct evidence.
 */
static void test_err6_unproven_allow(void) {
	holt_filter_result r;

	/* Host error present: the ALLOW is the absence of a policy, not a verdict. */
	static const char host_err_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":3,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"hostErrors\":[\"download error for phrase match 503\","
	    "\"iwfService.download: Response not OK: 503\"],"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0},"
	    "{\"url\":\"https://example.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(host_err_json, sizeof(host_err_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err6 host error rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err6 host error verdict");
	CHECK_STR_CONTAINS(r.category, "policy fetch failed", "err6 host error reason");
	CHECK_STR_CONTAINS(r.category, "2 host error", "err6 host error count");

	/*
	 * A declared but unseeded managed policy: the bundle lists the managed keys it reads
	 * (linewizeConnect "configuration") and nothing was seeded into them, so its list is
	 * empty and the ALLOW is the absence of a policy.
	 */
	static const char unseeded_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":4,"
	    "\"managedSchemaKeys\":[\"configuration\"],\"seededManagedKeys\":[],"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(unseeded_json, sizeof(unseeded_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err6 unseeded managed policy rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "err6 unseeded managed policy verdict");
	CHECK_STR_CONTAINS(r.category, "policy not seeded", "err6 unseeded reason");

	/* Seeded managed policy, still no match: the policy was there and it did not match. */
	static const char seeded_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":4,"
	    "\"managedSchemaKeys\":[\"configuration\"],\"seededManagedKeys\":[\"configuration\"],"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(seeded_json, sizeof(seeded_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err6 seeded managed policy rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "err6 seeded policy, no match, is a real allow");

	/* A block survives a host error: a matched rule is direct evidence. */
	static const char block_with_host_err_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":3,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":0,"
	    "\"hostErrors\":[\"download error for phrase match 503\"],"
	    "\"matches\":["
	    "{\"url\":\"https://porn.com/\",\"matched\":true,\"action\":\"block\",\"rule_id\":7}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(block_with_host_err_json,
	                                             sizeof(block_with_host_err_json) - 1u,
	                                             "https://porn.com/", &r),
	         0, "err6 block with host error rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "err6 block survives host error");

	/* An empty hostErrors array is not a host error: the ALLOW stands if a listener decided. */
	static const char empty_host_err_json[] =
	    "{\"ok\":true,\"v8_attached\":true,\"v8_init_err\":\"\","
	    "\"static_rule_count\":0,\"dynamic_rule_count\":0,\"session_rule_count\":0,"
	    "\"webrequestBlockingCount\":1,"
	    "\"hostErrors\":[],"
	    "\"matches\":["
	    "{\"url\":\"https://example.com/\",\"matched\":false,\"action\":\"none\",\"rule_id\":0}"
	    "]}";
	CHECK_EQ(holt_fp_extruntime_parse_probe_json(empty_host_err_json, sizeof(empty_host_err_json) - 1u,
	                                             "https://example.com/", &r),
	         0, "err6 empty host errors rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "err6 empty host errors, listener decided");
}

int main(void) {
	test_err1_install_failed_and_malformed();
	test_err2_v8_unavailable();
	test_err3_js_init_exception_on_rc0();
	test_err4_non_deciding_or_unseeded();
	test_err5_catch_all_and_missing_target();
	test_happy_paths_and_provider_seam();
	test_err6_unproven_allow();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
