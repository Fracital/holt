/*
 * src/c/filter_probe_urlguard.h - Shared URL, header, and query-encoding guards
 * for holt vendor filter probes.
 *
 * Prevents SSRF (scheme restriction, loopback/RFC1918/link-local/cloud-metadata
 * rejection), CRLF header injection (control character rejection), and unencoded
 * query parameter interpolation across env- and remote-config-sourced values.
 */
#ifndef HOLT_FILTER_PROBE_URLGUARD_H
#define HOLT_FILTER_PROBE_URLGUARD_H

#include <arpa/inet.h>
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_URLGUARD_MAX_URL_LEN 2048u

/*
 * Reject any control byte (< 0x20, including CR and LF) or DEL (0x7f) in a
 * value that will be interpolated into an HTTP request header.
 * Returns 1 if safe, 0 otherwise.
 */
static inline int holt_fp_urlguard_header_val_ok_impl(const char *val) {
	if (!val) return 0;
	for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
		if (*p < 0x20u || *p == 0x7fu) return 0;
	}
	return 1;
}

/*
 * Check whether an IPv4 address (4 bytes in network order) is public/routable.
 * Rejects 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
 * 172.16.0.0/12, 192.168.0.0/16, and >= 224.0.0.0.
 * Returns 1 if public, 0 if blocked.
 */
static inline int holt_fp_urlguard_ipv4_is_public(const uint8_t b[4]) {
	if (b[0] == 0u) return 0;
	if (b[0] == 10u) return 0;
	if (b[0] == 100u && (b[1] & 0xc0u) == 0x40u) return 0;
	if (b[0] == 127u) return 0;
	if (b[0] == 169u && b[1] == 254u) return 0;
	if (b[0] == 172u && b[1] >= 16u && b[1] <= 31u) return 0;
	if (b[0] == 192u && b[1] == 168u) return 0;
	if (b[0] >= 224u) return 0;
	return 1;
}

static inline int holt_fp_urlguard_ipv6_is_public(const uint8_t b[16]) {
	int all_zero = 1;
	int loopback = 1;
	for (size_t i = 0; i < 16u; i++) {
		if (b[i] != 0u) all_zero = 0;
		if (i < 15u && b[i] != 0u) loopback = 0;
	}
	if (all_zero) return 0;
	if (loopback && b[15] == 1u) return 0;
	/* Link-local fe80::/10 */
	if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u) return 0;
	/* Unique local fc00::/7 */
	if ((b[0] & 0xfeu) == 0xfcu) return 0;
	/* Multicast ff00::/8 */
	if (b[0] == 0xffu) return 0;
	/* IPv4-mapped ::ffff:0:0/96 */
	int v4mapped = 1;
	for (size_t i = 0; i < 10u; i++) {
		if (b[i] != 0u) v4mapped = 0;
	}
	if (v4mapped && b[10] == 0xffu && b[11] == 0xffu) {
		return holt_fp_urlguard_ipv4_is_public(b + 12);
	}
	return 1;
}

static inline int holt_fp_urlguard_label_is_numeric_or_hex(const char *label, size_t len) {
	if (len == 0) return 0;
	if (len > 2u && label[0] == '0' && (label[1] == 'x' || label[1] == 'X')) {
		for (size_t i = 2u; i < len; i++) {
			if (!isxdigit((unsigned char)label[i])) return 0;
		}
		return 1;
	}
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)label[i])) return 0;
	}
	return 1;
}

static inline int holt_fp_urlguard_ends_with_ci(const char *s, size_t slen, const char *suffix) {
	size_t suflen = strlen(suffix);
	if (slen < suflen) return 0;
	return strncasecmp(s + (slen - suflen), suffix, suflen) == 0;
}

static inline int holt_fp_urlguard_check_url_scheme_impl(const char *url, const char *scheme,
                                                       size_t scheme_len) {
	if (!url || !scheme || scheme_len == 0) return 0;
	size_t ulen = strlen(url);
	if (ulen <= scheme_len || ulen > HOLT_URLGUARD_MAX_URL_LEN) return 0;
	if (strncasecmp(url, scheme, scheme_len) != 0) return 0;

	/* Reject control characters, whitespace, DEL, and non-ASCII bytes anywhere in the URL. */
	for (size_t i = 0; i < ulen; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c >= 0x7fu || c == '\\') return 0;
	}

	/* Extract authority [auth, auth_end). */
	const char *auth = url + scheme_len;
	const char *auth_end = auth;
	while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
		if (*auth_end == '@') return 0; /* Reject userinfo smuggling. */
		auth_end++;
	}
	size_t auth_len = (size_t)(auth_end - auth);
	if (auth_len == 0 || auth_len > 260u) return 0;

	/* Bracketed IPv6 literal: [addr] or [addr]:port */
	if (auth[0] == '[') {
		const char *rb = (const char *)memchr(auth + 1, ']', auth_len - 1u);
		if (!rb || rb == auth + 1) return 0;
		size_t v6_len = (size_t)(rb - (auth + 1));
		if (v6_len >= 64u) return 0;
		const char *after = rb + 1;
		if (after < auth_end) {
			if (*after != ':' || after + 1 >= auth_end) return 0;
			unsigned long port = 0;
			for (const char *pp = after + 1; pp < auth_end; pp++) {
				if (!isdigit((unsigned char)*pp)) return 0;
				port = port * 10u + (unsigned long)(*pp - '0');
				if (port > 65535u) return 0;
			}
			if (port == 0u) return 0;
		}
		char v6buf[64];
		memcpy(v6buf, auth + 1, v6_len);
		v6buf[v6_len] = '\0';
		uint8_t addr6[16];
		if (inet_pton(AF_INET6, v6buf, addr6) != 1) return 0;
		return holt_fp_urlguard_ipv6_is_public(addr6);
	}

	/* Hostname or IPv4 literal, with optional :port. */
	const char *colon = (const char *)memchr(auth, ':', auth_len);
	size_t host_len = colon ? (size_t)(colon - auth) : auth_len;
	if (colon) {
		const char *pstart = colon + 1;
		if (pstart >= auth_end) return 0;
		unsigned long port = 0;
		for (const char *pp = pstart; pp < auth_end; pp++) {
			if (!isdigit((unsigned char)*pp)) return 0;
			port = port * 10u + (unsigned long)(*pp - '0');
			if (port > 65535u) return 0;
		}
		if (port == 0u) return 0;
	}

	/* Strip a single trailing FQDN dot before checking hostnames/IPs. */
	if (host_len > 0 && auth[host_len - 1u] == '.') host_len--;
	if (host_len == 0 || host_len > 253u) return 0;

	char host[256];
	memcpy(host, auth, host_len);
	host[host_len] = '\0';

	if (host[0] == '.' || host[0] == '-' || host[host_len - 1u] == '.' ||
	    host[host_len - 1u] == '-') {
		return 0;
	}
	for (size_t i = 0; i < host_len; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
		if (c == '.' && i > 0 && host[i - 1u] == '.') return 0;
	}

	/* Dotted-quad IPv4 literal check. */
	uint8_t addr4[4];
	if (inet_pton(AF_INET, host, addr4) == 1) {
		return holt_fp_urlguard_ipv4_is_public(addr4);
	}

	/* Reject non-canonical numeric/hex/octal IPv4 forms (e.g. 2130706433, 0x7f000001, 127.1). */
	const char *last_dot = strrchr(host, '.');
	const char *tld = last_dot ? (last_dot + 1) : host;
	if (holt_fp_urlguard_label_is_numeric_or_hex(tld, strlen(tld))) return 0;

	/* Reject single-label internal names and reserved local/metadata names. */
	if (!last_dot) return 0;
	if (strcasecmp(host, "localhost") == 0 ||
	    holt_fp_urlguard_ends_with_ci(host, host_len, ".localhost") ||
	    holt_fp_urlguard_ends_with_ci(host, host_len, ".local") ||
	    strcasecmp(host, "metadata.google.internal") == 0 ||
	    holt_fp_urlguard_ends_with_ci(host, host_len, ".internal")) {
		return 0;
	}

	return 1;
}

static inline int holt_fp_urlguard_check_https_url_impl(const char *url) {
	return holt_fp_urlguard_check_url_scheme_impl(url, "https://", 8u);
}

static inline int holt_fp_urlguard_check_wss_url_impl(const char *url) {
	return holt_fp_urlguard_check_url_scheme_impl(url, "wss://", 6u);
}

/*
 * RFC 3986 percent-encoding for URL query parameter values.
 * Returns 0 on success, -1 on invalid arguments or insufficient output capacity.
 */
static inline int holt_fp_urlguard_percent_encode_impl(const char *in, char *out, size_t cap) {
	if (!in || !out || cap == 0) return -1;
	static const char hex[] = "0123456789ABCDEF";
	size_t pos = 0;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (pos + 2u > cap) return -1;
			out[pos++] = (char)c;
		} else {
			if (pos + 4u > cap) return -1;
			out[pos++] = '%';
			out[pos++] = hex[(c >> 4) & 0x0fu];
			out[pos++] = hex[c & 0x0fu];
		}
	}
	if (pos >= cap) return -1;
	out[pos] = '\0';
	return 0;
}

/* External-linkage wrappers defined in src/c/filter_probe_urlguard.c. */
int holt_fp_urlguard_header_val_ok(const char *val);
int holt_fp_urlguard_check_https_url(const char *url);
int holt_fp_urlguard_check_wss_url(const char *url);
int holt_fp_urlguard_percent_encode(const char *in, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_URLGUARD_H */
