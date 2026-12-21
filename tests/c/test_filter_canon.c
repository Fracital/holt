/*
 * tests/c/test_filter_canon.c - unit tests for URL canonicalization hardening
 * (scheme allowlist, private/loopback/metadata IP and hostname blocking, port
 * validation, control-char and userinfo rejection) and DNS IPv4 literal rejection.
 */
#include "holt/filter_check.h"
#include "test.h"

#include <stdint.h>
#include <string.h>

static void test_scheme_allowlist(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("http://example.com/a", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "http://example.com/a");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("https://example.com/a", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com/a");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("HTTP://EXAMPLE.COM/x", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "http://EXAMPLE.COM/x");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("HTTPS://Example.Com", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://Example.Com/");
	CHECK_STR(host, "example.com");

	/* Disallowed explicit schemes */
	CHECK_EQ(holt_filter_canonicalize_url("file:///etc/passwd", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("file://localhost/etc/passwd", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("file://example.com/etc/passwd", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("javascript:alert(1)", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("javascript://example.com/%0aalert(1)", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("data:text/html,<script>alert(1)</script>", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("data://example.com/x", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("gopher://example.com/1", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("ftp://example.com/file.txt", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_no_scheme_path(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("example.com", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com/");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("example.com/path", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com/path");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("example.com?a=b", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com?a=b");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("example.com:8080/path", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com:8080/path");
	CHECK_STR(host, "example.com");
}

static void test_private_ipv4_rejected(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("http://127.0.0.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://127.0.0.1:22/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("127.0.0.1", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://10.0.0.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://100.64.0.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://192.168.1.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://172.16.0.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://172.31.255.254/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://169.254.169.254/latest/meta-data/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://0.0.0.0/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://224.0.0.1/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://255.255.255.255/", url, sizeof(url), host, sizeof(host)), -1);

	/* Non-canonical numeric/hex/short IPv4 representations */
	CHECK_EQ(holt_filter_canonicalize_url("http://2130706433/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://0x7f000001/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://127.1/", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_private_ipv6_rejected(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("http://[::]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[::1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[::1]:8080/test", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[fe80::1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[fc00::1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[fd12::1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[ff02::1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[::ffff:127.0.0.1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[::ffff:7f00:1]/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://[::ffff:169.254.169.254]/", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_local_hostnames_rejected(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("http://localhost/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://localhost:6379/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("localhost", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://sub.localhost/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://x.local/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://x.internal/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("http://metadata.google.internal/computeMetadata/v1/", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_ports(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:8443/path", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com:8443/path");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:65535/ok", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.com:65535/ok");
	CHECK_STR(host, "example.com");

	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:0/bad", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:65536/bad", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:abc/bad", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:80a/bad", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:/bad", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_control_chars_and_userinfo(void) {
	char url[512], host[256];

	/* Control characters in path, query, and port */
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com/foo\r\nbar", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com/foo\tbar", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com/path?a=1\x01", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com/path?a=1\x7f", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://example.com:80\r/path", url, sizeof(url), host, sizeof(host)), -1);

	/* Userinfo is rejected to prevent authority smuggling and credential leakage */
	CHECK_EQ(holt_filter_canonicalize_url("https://user:pass@example.com/", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("https://trusted.example@evil.example/", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_public_targets_accepted(void) {
	char url[512], host[256];

	CHECK_EQ(holt_filter_canonicalize_url("http://1.1.1.1/dns", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "http://1.1.1.1/dns");
	CHECK_STR(host, "1.1.1.1");

	CHECK_EQ(holt_filter_canonicalize_url("https://93.184.216.34:443/index.html", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(host, "93.184.216.34");

	CHECK_EQ(holt_filter_canonicalize_url("http://[2606:4700:4700::1111]:8080/test", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(host, "[2606:4700:4700::1111]");

	CHECK_EQ(holt_filter_canonicalize_url("https://sub.example.org/hello?k=v", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://sub.example.org/hello?k=v");
	CHECK_STR(host, "sub.example.org");
}

static void test_dns_ipv4_literal_rejected(void) {
	uint8_t q[512];
	size_t qlen = 0;

	CHECK_EQ(holt_dns_build_a_query("127.0.0.1", 0x1234u, q, sizeof(q), &qlen), -1);
	CHECK_EQ(holt_dns_build_a_query("1.1.1.1", 0x1234u, q, sizeof(q), &qlen), -1);
	CHECK_EQ(holt_dns_build_a_query("8.8.8.8.", 0x1234u, q, sizeof(q), &qlen), -1);
	CHECK_EQ(holt_dns_build_a_query("[2606:4700:4700::1111]", 0x1234u, q, sizeof(q), &qlen), -1);
	CHECK_EQ(holt_dns_build_a_query("example.org", 0x1234u, q, sizeof(q), &qlen), 0);
	CHECK(qlen > 12u, "expected valid DNS query bytes");
}

int main(void) {
	RUN_CASE(test_scheme_allowlist);
	RUN_CASE(test_no_scheme_path);
	RUN_CASE(test_private_ipv4_rejected);
	RUN_CASE(test_private_ipv6_rejected);
	RUN_CASE(test_local_hostnames_rejected);
	RUN_CASE(test_ports);
	RUN_CASE(test_control_chars_and_userinfo);
	RUN_CASE(test_public_targets_accepted);
	RUN_CASE(test_dns_ipv4_literal_rejected);
	printf("ALL PASS (%d checks)\n", g_checks);
	return 0;
}
