/*
 * tests/c/test_filter_urlguard.c - Unit tests for shared probe URL, header,
 * and query-encoding security guards.
 */
#include "filter_probe_urlguard.h"
#include "test.h"

#include <string.h>

static void test_header_val_guard(void) {
	CHECK_EQ(holt_fp_urlguard_header_val_ok("valid-token_123.abc/=+ "), 1);
	CHECK_EQ(holt_fp_urlguard_header_val_ok("tok\r\nX-Injected: evil"), 0);
	CHECK_EQ(holt_fp_urlguard_header_val_ok("tok\nX-Injected: evil"), 0);
	CHECK_EQ(holt_fp_urlguard_header_val_ok("tok\rX-Injected: evil"), 0);
	CHECK_EQ(holt_fp_urlguard_header_val_ok("tok\tval"), 0);
	CHECK_EQ(holt_fp_urlguard_header_val_ok("tok\x7fval"), 0);
	CHECK_EQ(holt_fp_urlguard_header_val_ok(NULL), 0);
}

static void test_https_url_guard(void) {
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://api.hapara.com/admin/config/highlights"), 1);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://api.zsapi.net:443/zia/api/v1/urlLookup"), 1);
	CHECK_EQ(holt_fp_urlguard_check_https_url("http://api.hapara.com/"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("file:///etc/passwd"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("gopher://127.0.0.1:6379/_INFO"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://127.0.0.1/admin"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://localhost/admin"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://[::1]/admin"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://169.254.169.254/latest/meta-data/"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://10.0.0.1/api"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://172.16.5.10/api"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://192.168.1.1/api"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://[::ffff:127.0.0.1]/api"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://2130706433/api"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://api.hapara.com\r\nX-Bad: 1"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://api.hapara.com/a b"), 0);
	CHECK_EQ(holt_fp_urlguard_check_https_url("https://public.com@127.0.0.1/"), 0);
}

static void test_wss_url_guard(void) {
	CHECK_EQ(holt_fp_urlguard_check_wss_url("wss://hl.hapara.com/watch/hl/student/"), 1);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("wss://hub.us-east.backdrop.cloud/ws"), 1);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("ws://hub.us-east.backdrop.cloud/ws"), 0);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("https://hl.hapara.com/"), 0);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("wss://127.0.0.1/ws"), 0);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("wss://169.254.169.254/ws"), 0);
	CHECK_EQ(holt_fp_urlguard_check_wss_url("file:///etc/passwd"), 0);
}

static void test_percent_encode(void) {
	char out[128];
	CHECK_EQ(holt_fp_urlguard_percent_encode("abc-123_4.5~", out, sizeof(out)), 0);
	CHECK_STR(out, "abc-123_4.5~");
	CHECK_EQ(holt_fp_urlguard_percent_encode("a&b=c d/e+f", out, sizeof(out)), 0);
	CHECK_STR(out, "a%26b%3Dc%20d%2Fe%2Bf");
	CHECK_EQ(holt_fp_urlguard_percent_encode("abcdef", out, 4u), -1);
}

int main(void) {
	RUN_CASE(test_header_val_guard);
	RUN_CASE(test_https_url_guard);
	RUN_CASE(test_wss_url_guard);
	RUN_CASE(test_percent_encode);
	printf("PASS test_filter_urlguard (%d checks)\n", g_checks);
	return 0;
}
