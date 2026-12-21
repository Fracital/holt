/*
 * tests/c/test_filter_falseblock.c - Regression tests for the six confirmed
 * false-BLOCK defects across Mobile Guardian, NetSupport, Hapara, Zscaler,
 * ClassLink, and InterCLASS filter probes, plus happy-path verification.
 */
#include "filter_probe_classlink.h"
#include "filter_probe_hapara.h"
#include "filter_probe_interclass.h"
#include "filter_probe_mobileguardian.h"
#include "filter_probe_netsupport.h"
#include "filter_probe_zscaler.h"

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

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void init_res(holt_filter_result *r) {
	memset(r, 0, sizeof(*r));
	r->verdict = HOLT_VERDICT_UNKNOWN;
}

static void test_fix1_mobileguardian(void) {
	holt_filter_result r;

	/* Repro 1a: status 500 without error key must be an error, never BLOCK */
	static const char s500[] = "{\"status\":500,\"message\":\"Internal Server Error\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(s500, sizeof(s500) - 1u, &r), -1,
	         "mg status=500 must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "mg status=500 must not block");

	/* Repro 1b: status 200 OK must be an error, never BLOCK */
	static const char s200[] = "{\"status\":200,\"message\":\"OK\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(s200, sizeof(s200) - 1u, &r), -1,
	         "mg status=200 must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "mg status=200 must not block");

	/* Repro 1c: status -1 must be an error, never BLOCK */
	static const char sm1[] = "{\"status\":-1,\"message\":\"Error\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(sm1, sizeof(sm1) - 1u, &r), -1,
	         "mg status=-1 must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "mg status=-1 must not block");

	/* Repro 1d: trailing garbage after 1 (1abc) must be an error */
	static const char s1abc[] = "{\"status\":1abc,\"message\":\"Blocked\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(s1abc, sizeof(s1abc) - 1u, &r), -1,
	         "mg status=1abc must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "mg status=1abc must not block");

	/* Happy paths: 0/false ALLOW, 1/true BLOCK */
	static const char ok0[] =
	    "{\"status\":0,\"message\":\"Allowed\",\"data\":{\"categories\":[\"Education\"]}}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(ok0, sizeof(ok0) - 1u, &r), 0, "mg status=0 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "mg status=0 allow");

	static const char blk1[] =
	    "{\"status\":1,\"message\":\"Blocked\",\"data\":{\"categories\":[\"Pornography\"]}}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(blk1, sizeof(blk1) - 1u, &r), 0,
	         "mg status=1 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "mg status=1 block");
	CHECK_STR(r.category, "Pornography", "mg status=1 cat");

	static const char blk_t[] = "{\"status\":true,\"message\":\"Blocked\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(blk_t, sizeof(blk_t) - 1u, &r), 0,
	         "mg status=true rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "mg status=true block");

	static const char ok_f[] = "{\"status\":false,\"message\":\"Allowed\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_mobileguardian_parse_response(ok_f, sizeof(ok_f) - 1u, &r), 0,
	         "mg status=false rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "mg status=false allow");
}

static void test_fix2_netsupport(void) {
	holt_filter_result r;

	/* Repro 2a: truncated websites array in Approved-only mode (mode 1) */
	static const char trunc[] =
	    "{\"internetRestrictionsEnabled\":true,\"internetRestrictionsMode\":1,"
	    "\"websites\":[{\"websiteURL\":\"example.com\",\"status\":\"Appr";
	init_res(&r);
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(trunc, sizeof(trunc) - 1u, "https://example.com/",
	                                           &r),
	         -1, "ns truncated websites must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "ns truncated websites must not block");

	/* Repro 2b: non-array websites in Approved mode */
	static const char badtype[] =
	    "{\"internetRestrictionsEnabled\":true,\"internetRestrictionsMode\":\"Approved\","
	    "\"websites\":\"corrupt\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(badtype, sizeof(badtype) - 1u,
	                                           "https://example.com/", &r),
	         -1, "ns non-array websites must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "ns non-array websites must not block");

	/* Happy paths: valid Approved-only allows listed and blocks unlisted, Restricted blocks */
	static const char valid_appr[] =
	    "{\"internetRestrictionsEnabled\":true,\"internetRestrictionsMode\":1,"
	    "\"websites\":[{\"websiteURL\":\"example.com\",\"status\":\"Approved\","
	    "\"friendlyName\":\"Example\"}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(valid_appr, sizeof(valid_appr) - 1u,
	                                           "https://example.com/", &r),
	         0, "ns valid approved allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ns valid approved allow verdict");

	init_res(&r);
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(valid_appr, sizeof(valid_appr) - 1u,
	                                           "https://porn.com/", &r),
	         0, "ns valid approved block rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ns valid approved block verdict");
	CHECK_STR(r.category, "Not Approved", "ns valid approved block cat");
}

static void test_fix3_hapara(void) {
	holt_filter_result r;
	int had = 0;

	/* Repro 3a: focus session with non-string Links array must error, never BLOCK */
	static const char bad_links[] =
	    "{\"CurrentSessions\":[{\"Type\":\"focus\",\"End\":9999999999999,\"Links\":[123]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(bad_links, sizeof(bad_links) - 1u, "https://example.com/",
	                                   "example.com", 1700000000000LL, &r, &had),
	         -1, "hapara non-string Links must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "hapara non-string Links must not block");

	/* Repro 3b: focus session with non-array Links must error */
	static const char bad_links_type[] =
	    "{\"CurrentSessions\":[{\"Type\":\"focus\",\"End\":9999999999999,\"Links\":\"bad\"}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(bad_links_type, sizeof(bad_links_type) - 1u,
	                                   "https://example.com/", "example.com", 1700000000000LL, &r,
	                                   &had),
	         -1, "hapara non-array Links must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "hapara non-array Links must not block");

	/* Repro 3c: empty object {} and {"error":"internal"} must error, never false ALLOW */
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state("{}", 2u, "https://example.com/", "example.com",
	                                   1700000000000LL, &r, &had),
	         -1, "hapara {} must error");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara {} must not allow");

	static const char err_obj[] = "{\"error\":\"internal\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(err_obj, sizeof(err_obj) - 1u, "https://example.com/",
	                                   "example.com", 1700000000000LL, &r, &had),
	         -1, "hapara error object must error");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "hapara error object must not allow");

	/* Happy paths: valid CurrentSessions empty -> ALLOW, focus allows listed & blocks unlisted */
	static const char empty_sess[] = "{\"CurrentSessions\":[]}";
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(empty_sess, sizeof(empty_sess) - 1u, "https://example.com/",
	                                   "example.com", 1700000000000LL, &r, &had),
	         0, "hapara empty CurrentSessions rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "hapara empty CurrentSessions allow");

	static const char ok_focus[] =
	    "{\"CurrentSessions\":[{\"Type\":\"focus\",\"End\":9999999999999,"
	    "\"Links\":[\"example.com\"]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(ok_focus, sizeof(ok_focus) - 1u, "https://example.com/",
	                                   "example.com", 1700000000000LL, &r, &had),
	         0, "hapara valid focus allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "hapara valid focus allow verdict");

	init_res(&r);
	CHECK_EQ(holt_fp_hapara_eval_state(ok_focus, sizeof(ok_focus) - 1u, "https://porn.com/",
	                                   "porn.com", 1700000000000LL, &r, &had),
	         0, "hapara valid focus block rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "hapara valid focus block verdict");
}

static void test_fix4_zscaler(void) {
	holt_filter_result r;

	/* Repro 4a: security alert containing sentinel ["NONE"] must not BLOCK */
	static const char sec_none[] =
	    "[{\"url\":\"example.com\",\"urlClassifications\":[\"EDUCATION\"],"
	    "\"urlClassificationsWithSecurityAlert\":[\"NONE\"]}]";
	init_res(&r);
	CHECK_EQ(holt_fp_zscaler_parse_response(sec_none, sizeof(sec_none) - 1u, &r), 0,
	         "zs secAlert NONE rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "zs secAlert NONE must allow");
	CHECK_STR(r.category, "EDUCATION", "zs secAlert NONE cat");

	/* Repro 4b: benign category containing "adult" substring must not BLOCK */
	static const char adult_edu[] =
	    "[{\"url\":\"example.com\",\"urlClassifications\":[\"ADULT_EDUCATION\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	init_res(&r);
	CHECK_EQ(holt_fp_zscaler_parse_response(adult_edu, sizeof(adult_edu) - 1u, &r), 0,
	         "zs ADULT_EDUCATION rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "zs ADULT_EDUCATION must allow");
	CHECK_STR(r.category, "ADULT_EDUCATION", "zs ADULT_EDUCATION cat");

	/* Happy paths: real adult category and real security alert still BLOCK */
	static const char adult_blk[] =
	    "[{\"url\":\"porn.com\",\"urlClassifications\":[\"PORNOGRAPHY\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	init_res(&r);
	CHECK_EQ(holt_fp_zscaler_parse_response(adult_blk, sizeof(adult_blk) - 1u, &r), 0,
	         "zs PORNOGRAPHY rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "zs PORNOGRAPHY must block");
	CHECK_STR(r.category, "PORNOGRAPHY", "zs PORNOGRAPHY cat");

	static const char adult_mat[] =
	    "[{\"url\":\"adult.example\",\"urlClassifications\":[\"ADULT_MATERIAL\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	init_res(&r);
	CHECK_EQ(holt_fp_zscaler_parse_response(adult_mat, sizeof(adult_mat) - 1u, &r), 0,
	         "zs ADULT_MATERIAL rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "zs ADULT_MATERIAL must block");

	static const char sec_real[] =
	    "[{\"url\":\"evil.test\",\"urlClassifications\":[\"EDUCATION\"],"
	    "\"urlClassificationsWithSecurityAlert\":[\"NONE\",\"MALWARE_SITE\"]}]";
	init_res(&r);
	CHECK_EQ(holt_fp_zscaler_parse_response(sec_real, sizeof(sec_real) - 1u, &r), 0,
	         "zs real secAlert rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "zs real secAlert must block");
	CHECK_STR(r.category, "MALWARE_SITE", "zs real secAlert cat");
}

static void test_fix5_classlink(void) {
	holt_filter_result r;

	/* Repro 5: nested user.blocked:true must not trigger top-level BLOCK */
	static const char nested[] = "{\"statusCode\":200,\"user\":{\"blocked\":true}}";
	init_res(&r);
	CHECK_EQ(holt_fp_classlink_parse_response(nested, sizeof(nested) - 1u, &r), -1,
	         "cl nested blocked must not match");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "cl nested blocked must not block");

	/* Nested blocked alongside real telemetry keys must remain UNKNOWN telemetry */
	static const char nested_telem[] =
	    "{\"user\":{\"blocked\":true},\"domainToken\":\"tok_1\",\"sessionId\":\"sess_1\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_classlink_parse_response(nested_telem, sizeof(nested_telem) - 1u, &r), 0,
	         "cl nested blocked + telemetry rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "cl nested blocked + telemetry verdict");

	/* Happy paths: top-level blocked:true still blocks, top-level blocked:false allows */
	static const char top_blk[] = "{\"blocked\":true,\"category\":\"Adult\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_classlink_parse_response(top_blk, sizeof(top_blk) - 1u, &r), 0,
	         "cl top-level blocked rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "cl top-level blocked verdict");
	CHECK_STR(r.category, "Adult", "cl top-level blocked cat");
}

static void test_fix6_interclass(void) {
	holt_filter_result r;

	/* Repro 6a: HTML wrapping check_result JSON must error, never BLOCK */
	static const char html_wrap[] =
	    "<html>\"check_result\":\"BLOCK\",\"Category\":[\"201\"]</html>";
	init_res(&r);
	CHECK_EQ(holt_fp_interclass_parse_response(html_wrap, sizeof(html_wrap) - 1u, &r), -1,
	         "ic html-wrapped json must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "ic html-wrapped json must not block");

	/* Repro 6b: BLOCK with empty Category array must error, never BLOCK */
	static const char empty_blk[] = "{\"Category\":[],\"check_result\":\"BLOCK\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_interclass_parse_response(empty_blk, sizeof(empty_blk) - 1u, &r), -1,
	         "ic BLOCK with empty Category must error");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "ic BLOCK with empty Category must not block");

	/* Happy paths: real BLOCK with category 201 still blocks, PASS with [] allows */
	static const char porn[] = "{\"Category\":[\"201\"],\"check_result\":\"BLOCK\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_interclass_parse_response(porn, sizeof(porn) - 1u, &r), 0,
	         "ic valid BLOCK rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ic valid BLOCK verdict");
	CHECK_STR(r.category, "Pornography", "ic valid BLOCK cat");

	static const char pass[] = "{\"Category\":[],\"check_result\":\"PASS\"}";
	init_res(&r);
	CHECK_EQ(holt_fp_interclass_parse_response(pass, sizeof(pass) - 1u, &r), 0,
	         "ic valid PASS rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ic valid PASS verdict");
}

int main(void) {
	test_fix1_mobileguardian();
	test_fix2_netsupport();
	test_fix3_hapara();
	test_fix4_zscaler();
	test_fix5_classlink();
	test_fix6_interclass();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d FALSEBLOCK checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d FALSEBLOCK CHECKS PASSED\n", g_checks);
	return 0;
}
