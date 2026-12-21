/*
 * tests/c/test_filter_netsupport.c - Unit tests for NetSupport probe & parsers.
 */
#include "filter_probe_netsupport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

static void test_endpoint_builder(void) {
	char url[512];

	CHECK_EQ(holt_fp_netsupport_build_endpoint(NULL, url, sizeof(url)), 0, "default region");
	CHECK_STR(url, "https://api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig",
	          "default region url");

	CHECK_EQ(holt_fp_netsupport_build_endpoint("", url, sizeof(url)), 0, "empty region");
	CHECK_STR(url, "https://api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig",
	          "empty region url");

	CHECK_EQ(holt_fp_netsupport_build_endpoint("eastus", url, sizeof(url)), 0, "eastus region");
	CHECK_STR(url, "https://api-eastus.classroom.cloud/api/Devices/getInternetRestrictionsConfig",
	          "eastus url");

	CHECK_EQ(holt_fp_netsupport_build_endpoint("nsclassroomapi", url, sizeof(url)), 0,
	         "nsclassroomapi alias");
	CHECK_STR(url,
	          "https://nsclassroomapi.azurewebsites.net/api/Devices/getInternetRestrictionsConfig",
	          "nsclassroomapi url");

	CHECK_EQ(holt_fp_netsupport_build_endpoint("https://custom.school.edu/", url, sizeof(url)), 0,
	         "custom https base");
	CHECK_STR(url, "https://custom.school.edu/api/Devices/getInternetRestrictionsConfig",
	          "custom https url");

	CHECK_EQ(holt_fp_netsupport_build_endpoint("http://insecure.school.edu", url, sizeof(url)), -1,
	         "reject http");
	CHECK_EQ(holt_fp_netsupport_build_endpoint("uk south", url, sizeof(url)), -1,
	         "reject whitespace");
	CHECK_EQ(holt_fp_netsupport_build_endpoint("uk/evil", url, sizeof(url)), -1, "reject slash");
}

static void test_eval_ir_config(void) {
	holt_filter_result r;

	static const char ir_json[] =
	    "{"
	    "\"internetRestrictionsEnabled\":true,"
	    "\"internetRestrictionsMode\":\"Restricted\","
	    "\"allowSafeguardingResources\":true,"
	    "\"whitelistedUrls\":\"*.khanacademy.org,docs.google.com\","
	    "\"websites\":["
	    "{\"siteID\":1,\"websiteURL\":\"*.example.com\",\"friendlyName\":\"Example\",\"status\":\"Restricted\"},"
	    "{\"siteID\":2,\"websiteURL\":\"edu.example.com\",\"friendlyName\":\"Example Edu\",\"status\":\"Approved\"},"
	    "{\"siteID\":3,\"websiteURL\":\"porn.com\",\"friendlyName\":\"Adult\",\"status\":\"Restricted\"}"
	    "]"
	    "}";

	/* Whitelisted URL bypasses restrictions */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(ir_json, sizeof(ir_json) - 1u,
	                                           "https://www.khanacademy.org/math", &r),
	         0, "whitelisted parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "whitelisted verdict");
	CHECK_STR(r.category, "Whitelisted", "whitelisted category");

	/* Restricted website -> BLOCK */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(ir_json, sizeof(ir_json) - 1u,
	                                           "https://porn.com/", &r),
	         0, "restricted parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "restricted verdict");
	CHECK_STR(r.category, "Adult", "restricted category");

	/* Longest websiteURL match wins: edu.example.com (Approved) overrides *.example.com (Restricted) */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(ir_json, sizeof(ir_json) - 1u,
	                                           "https://edu.example.com/lesson", &r),
	         0, "longest match parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "longest match verdict");
	CHECK_STR(r.category, "Example Edu", "longest match category");

	/* Unlisted site in Restricted mode -> ALLOW Unrestricted */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(ir_json, sizeof(ir_json) - 1u,
	                                           "https://wikipedia.org/", &r),
	         0, "unlisted parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "unlisted verdict");
	CHECK_STR(r.category, "Unrestricted", "unlisted category");

	/* Approved-only mode blocks unlisted sites */
	static const char appr_only[] =
	    "{\"internetRestrictionsEnabled\":true,\"internetRestrictionsMode\":\"ApprovedOnly\","
	    "\"websites\":[{\"siteID\":1,\"websiteURL\":\"wikipedia.org\",\"friendlyName\":\"Wiki\","
	    "\"status\":\"Approved\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(appr_only, sizeof(appr_only) - 1u,
	                                           "https://casino.com/", &r),
	         0, "approved-only block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "approved-only block verdict");
	CHECK_STR(r.category, "Not Approved", "approved-only block category");

	/* Disabled restrictions -> ALLOW */
	static const char disabled[] =
	    "{\"internetRestrictionsEnabled\":false,\"websites\":[{\"siteID\":1,"
	    "\"websiteURL\":\"porn.com\",\"status\":\"Restricted\"}]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(disabled, sizeof(disabled) - 1u,
	                                           "https://porn.com/", &r),
	         0, "disabled parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "disabled verdict");
	CHECK_STR(r.category, "Internet Restrictions Disabled", "disabled category");

	/* API error JSON -> -1 */
	static const char err_json[] =
	    "{\"title\":\"Some input data is invalid\",\"status\":400,\"errorCode\":10,"
	    "\"errorString\":\"INPUT_DATA_INVALID\"}";
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(err_json, sizeof(err_json) - 1u,
	                                           "https://example.com/", &r),
	         -1, "reject error json");
	CHECK_EQ(holt_fp_netsupport_eval_ir_config("", 0, "https://example.com/", &r), -1,
	         "reject empty");
	CHECK_EQ(holt_fp_netsupport_eval_ir_config(NULL, 5, "https://example.com/", &r), -1,
	         "reject null");
}

static void test_eval_webfilter_wire(void) {
	holt_filter_result r;

	/* Standard exclude list with wildcard include (NetSupport School Student PLUGIN=150 payload) */
	static const char wf_exclude[] =
	    "Q\r\n"
	    "redirect:\r\nhttp://localhost/weblock.htm\r\n"
	    "include:\r\n*\r\n"
	    "exclude:\r\nporn.com\r\n\"youtube.com\"[/shorts]{/watch}\r\n";

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_exclude, sizeof(wf_exclude) - 1u,
	                                           "https://porn.com/", &r),
	         0, "wf exact exclude parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "wf exact exclude verdict");
	CHECK_STR(r.category, "Restricted", "wf exact exclude category");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_exclude, sizeof(wf_exclude) - 1u,
	                                           "https://youtube.com/shorts/abc", &r),
	         0, "wf subpath block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "wf subpath block verdict");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_exclude, sizeof(wf_exclude) - 1u,
	                                           "https://youtube.com/watch?v=1", &r),
	         0, "wf subpath allow parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wf subpath allow verdict");

	/* webflag = 'Q' (81) - 80 = 1 -> FTP blocked */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_exclude, sizeof(wf_exclude) - 1u,
	                                           "ftp://files.example.com/", &r),
	         0, "wf ftp block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "wf ftp block verdict");
	CHECK_STR(r.category, "FTP Blocked", "wf ftp block category");

	/* Approved-only list */
	static const char wf_approved[] =
	    "P\r\n"
	    "redirect:\r\nhttp://localhost/ApprovedWebList.htm\r\n"
	    "include:\r\nwikipedia.org\r\n"
	    "exclude:\r\n";

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_approved, sizeof(wf_approved) - 1u,
	                                           "https://wikipedia.org/wiki/C", &r),
	         0, "wf approved allow parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wf approved allow verdict");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_eval_webfilter(wf_approved, sizeof(wf_approved) - 1u,
	                                           "https://casino.com/", &r),
	         0, "wf approved block parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "wf approved block verdict");
	CHECK_STR(r.category, "Not Approved", "wf approved block category");
}

static void test_unconfigured_and_register(void) {
	unsetenv("HOLT_NETSUPPORT_ACCOUNT_ID");
	unsetenv("HOLT_NETSUPPORT_DEVICE_ID");
	unsetenv("HOLT_NETSUPPORT_REGION");

	CHECK_EQ(holt_fp_netsupport_is_configured(), 0, "unconfigured when unset");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "probe fails when unconfigured");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	if (eng) {
		CHECK_EQ(holt_fp_netsupport_register(eng), 1, "register skips when unconfigured");

		setenv("HOLT_NETSUPPORT_ACCOUNT_ID", "00000000-0000-0000-0000-000000000001", 1);
		setenv("HOLT_NETSUPPORT_DEVICE_ID", "00000000-0000-0000-0000-000000000002", 1);
		CHECK_EQ(holt_fp_netsupport_is_configured(), 1, "configured when both env vars set");
#ifdef HOLT_HAVE_CURL
		CHECK_EQ(holt_fp_netsupport_register(eng), 0, "register succeeds when configured");
#else
		CHECK_EQ(holt_fp_netsupport_register(eng), 1, "register skips without curl");
#endif
		unsetenv("HOLT_NETSUPPORT_ACCOUNT_ID");
		unsetenv("HOLT_NETSUPPORT_DEVICE_ID");
		holt_filter_engine_free(eng);
	}
	holt_fp_netsupport_cache_free();
}

static void write_utf16le_fixture(const char *path, const char *ascii) {
	FILE *fp = fopen(path, "wb");
	CHECK(fp != NULL, "create utf16le ctiru fixture");
	if (!fp) return;
	uint8_t bom[2] = { 0xFFu, 0xFEu };
	fwrite(bom, 1u, 2u, fp);
	for (const unsigned char *p = (const unsigned char *)ascii; *p; p++) {
		uint8_t unit[2] = { *p, 0x00u };
		fwrite(unit, 1u, 2u, fp);
	}
	fclose(fp);
}

static void test_ctiru_offline(void) {
	/* 1. Missing list file must return HOLT_VERDICT_ERROR, never ALLOW. */
	const char *bad_path = "/tmp/holt-nonexistent-netsupport/Data/ctiru.txt";
	CHECK_EQ(setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, bad_path, 1), 0, "setenv missing ctiru path");
	holt_fp_netsupport_ctiru_reset();

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://example.com/",
	                                              "example.com", &r),
	         0, "ctiru missing list returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ctiru missing list verdict is ERROR");
	CHECK(strstr(r.category, "not found") != NULL, "ctiru missing list says not found");
	CHECK(strstr(r.category, bad_path) != NULL, "ctiru missing list names path");
	CHECK_STR(r.source, HOLT_NETSUPPORT_CTIRU_SOURCE, "ctiru missing list source");

	/* 2. Malformed list file (non-URL garbage) must return HOLT_VERDICT_ERROR. */
	const char *mal_path = "/tmp/holt-test-netsupport-ctiru-malformed.txt";
	FILE *fp = fopen(mal_path, "wb");
	CHECK(fp != NULL, "create malformed ctiru fixture");
	if (fp) {
		fputs("URL/keyword\r\nnot-a-url-entry\r\n", fp);
		fclose(fp);
	}
	CHECK_EQ(setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, mal_path, 1), 0, "setenv malformed ctiru path");
	holt_fp_netsupport_ctiru_reset();
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://example.com/",
	                                              "example.com", &r),
	         0, "ctiru malformed list returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ctiru malformed list verdict is ERROR");
	CHECK(strstr(r.category, "malformed") != NULL, "ctiru malformed list says malformed");
	unlink(mal_path);

	/* 3. Valid UTF-16LE BOM fixture matching NetSupport DNA Data/ctiru.txt format. */
	const char *fix_path = "/tmp/holt-test-netsupport-ctiru-fixture.txt";
	write_utf16le_fixture(
	    fix_path,
	    "URL/keyword\r\n"
	    "http://ahmadjibril.com/\r\n"
	    "http://archive.is/3YlxL\r\n"
	    "\"https://archive.org/compress/sample/formats=A,B\"\r\n"
	    "https://www.youtube.com/watch?v=blocked123\r\n");
	CHECK_EQ(setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, fix_path, 1), 0, "setenv valid ctiru fixture");
	holt_fp_netsupport_ctiru_reset();

	/* Host-only entry blocks the host regardless of scheme. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://ahmadjibril.com/",
	                                              "ahmadjibril.com", &r),
	         0, "ctiru host-only rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ctiru host-only BLOCK");
	CHECK_STR(r.category, HOLT_NETSUPPORT_CTIRU_BLOCK_LABEL, "ctiru host-only label");
	CHECK_STR(r.source, HOLT_NETSUPPORT_CTIRU_SOURCE, "ctiru host-only source");

	/* Path-specific entry blocks exact URL (case-insensitive) and CSV-quoted entry. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://archive.is/3YlxL",
	                                              "archive.is", &r),
	         0, "ctiru path-specific rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ctiru path-specific BLOCK");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(
	             NULL, NULL, "https://archive.org/compress/sample/formats=A,B", "archive.org", &r),
	         0, "ctiru csv-quoted rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ctiru csv-quoted BLOCK");

	/* Shared host with only a path-specific CTIRU entry must ALLOW root URL. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://www.youtube.com/",
	                                              "www.youtube.com", &r),
	         0, "ctiru shared host root rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ctiru shared host root ALLOW");
	CHECK_STR(r.category, HOLT_NETSUPPORT_CTIRU_ALLOW_LABEL, "ctiru shared host root label");
	CHECK_STR(r.source, HOLT_NETSUPPORT_CTIRU_SOURCE, "ctiru shared host root source");

	/* Unlisted host must ALLOW. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://example.com/",
	                                              "example.com", &r),
	         0, "ctiru unlisted rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ctiru unlisted ALLOW");
	CHECK_STR(r.category, HOLT_NETSUPPORT_CTIRU_ALLOW_LABEL, "ctiru unlisted label");

	unlink(fix_path);

	/* 4. If the real staged NetSupport Data/ctiru.txt is present on disk, verify live membership. */
	if (access(HOLT_NETSUPPORT_CTIRU_STAGING_PATH, R_OK) == 0) {
		CHECK_EQ(setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, HOLT_NETSUPPORT_CTIRU_STAGING_PATH, 1), 0,
		         "setenv staged netsupport Data/ctiru.txt");
		holt_fp_netsupport_ctiru_reset();

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://ahmadjibril.com/",
		                                              "ahmadjibril.com", &r),
		         0, "staged ctiru ahmadjibril.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged ctiru ahmadjibril.com BLOCK");
		CHECK_STR(r.category, HOLT_NETSUPPORT_CTIRU_BLOCK_LABEL,
		          "staged ctiru ahmadjibril.com label");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://archive.is/3YlxL",
		                                              "archive.is", &r),
		         0, "staged ctiru archive.is/3YlxL rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged ctiru archive.is/3YlxL BLOCK");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://www.youtube.com/",
		                                              "www.youtube.com", &r),
		         0, "staged ctiru youtube.com root rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "staged ctiru youtube.com root ALLOW");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_netsupport_ctiru_probe_check(NULL, NULL, "https://example.com/",
		                                              "example.com", &r),
		         0, "staged ctiru example.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "staged ctiru example.com ALLOW");
		CHECK_STR(r.category, HOLT_NETSUPPORT_CTIRU_ALLOW_LABEL, "staged ctiru example.com label");
	}

	unsetenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
	holt_fp_netsupport_ctiru_reset();
}

int main(void) {
	test_endpoint_builder();
	test_eval_ir_config();
	test_eval_webfilter_wire();
	test_unconfigured_and_register();
	test_ctiru_offline();

	if (g_failures != 0) {
		fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d NETSUPPORT CHECKS PASSED\n", g_checks);
	return 0;
}
