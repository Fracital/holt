/*
 * IP allowlist for the guard's challenge path.
 *
 * The list comes from HOLT_GUARD_IP_ALLOW as comma-separated IPv4 addresses
 * and CIDR blocks, for example "203.0.113.7,198.51.100.0/24". An IPv4-mapped
 * IPv6 address such as ::ffff:203.0.113.7 is accepted, because a connection
 * arriving over a dual-stack socket reports the address that way.
 */
#include "holt/guard_ip_allow.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define IP_ALLOW_MAX_ENTRIES 256

typedef struct {
	unsigned char addr[4];
	int prefix; /* bits of address that must match, 0 to 32 */
} ip_allow_entry;

static ip_allow_entry g_allow[IP_ALLOW_MAX_ENTRIES];
static size_t g_allow_count = 0;
static int g_allow_loaded = 0;

/* Reads a dotted-quad IPv4 address. Returns 0 on success. */
static int parse_ipv4(const char *s, size_t len, unsigned char out[4]) {
	if (!s || len == 0) return -1;
	unsigned int parts[4];
	size_t idx = 0;
	size_t i = 0;
	while (idx < 4) {
		if (i >= len || s[i] < '0' || s[i] > '9') return -1;
		unsigned int v = 0;
		size_t digits = 0;
		while (i < len && s[i] >= '0' && s[i] <= '9') {
			v = v * 10u + (unsigned int)(s[i] - '0');
			if (v > 255u) return -1;
			digits++;
			if (digits > 3) return -1;
			i++;
		}
		parts[idx++] = v;
		if (idx < 4) {
			if (i >= len || s[i] != '.') return -1;
			i++;
		}
	}
	if (i != len) return -1;
	for (size_t k = 0; k < 4; k++) out[k] = (unsigned char)parts[k];
	return 0;
}

/* Accepts "1.2.3.4" and "1.2.3.4/24" over an explicit length.
 *
 * The length matters: the loader hands in a slice of the environment string
 * that is not NUL-terminated at the slice end, so this must never call strchr
 * or strlen on it. Doing so read past the comma into the next entry and made
 * the host part span two entries.
 *
 * A /0 prefix is rejected rather than accepted. It would mean "every address",
 * which is never what an operator means to type, and it must not open the gate.
 * Accepting it here while the matcher skipped prefix 0 also made the entry
 * count disagree with what the matcher could actually match. */
static int parse_entry_len(const char *entry, size_t len, unsigned char out_addr[4],
                           int *out_prefix) {
	if (!entry || !out_addr || !out_prefix || len == 0) return -1;

	const char *slash = memchr(entry, '/', len);
	size_t host_len = slash ? (size_t)(slash - entry) : len;
	if (host_len == 0) return -1;

	if (parse_ipv4(entry, host_len, out_addr) != 0) return -1;

	if (!slash) {
		*out_prefix = 32;
		return 0;
	}

	const char *p = slash + 1;
	const char *end = entry + len;
	if (p >= end) return -1;
	int prefix = 0;
	size_t digits = 0;
	while (p < end) {
		if (*p < '0' || *p > '9') return -1;
		prefix = prefix * 10 + (*p - '0');
		if (prefix > 32) return -1;
		digits++;
		p++;
	}
	if (digits == 0 || digits > 2) return -1;
	if (prefix == 0) return -1;
	*out_prefix = prefix;
	return 0;
}

int holt_guard_ip_allow_parse_entry(const char *entry, unsigned char out_addr[4],
                                     int *out_prefix) {
	if (!entry) return -1;
	return parse_entry_len(entry, strlen(entry), out_addr, out_prefix);
}

/* Strips an IPv4-mapped IPv6 form so the address can be compared as IPv4.
 * Returns 1 when the input was mapped. */
static int strip_v4_mapped(const char *ip, char *out, size_t cap) {
	size_t len = strlen(ip);
	const char *mapped = "::ffff:";
	size_t mlen = strlen(mapped);
	if (len > mlen && strncasecmp(ip, mapped, mlen) == 0) {
		if (len - mlen + 1u > cap) return 0;
		memcpy(out, ip + mlen, len - mlen + 1u);
		return 1;
	}
	return 0;
}

size_t holt_guard_ip_allow_load(void) {
	g_allow_count = 0;

	const char *raw = getenv("HOLT_GUARD_IP_ALLOW");
	if (raw && raw[0]) {
		const char *p = raw;
		while (*p && g_allow_count < IP_ALLOW_MAX_ENTRIES) {
			while (*p == ' ' || *p == '\t' || *p == ',') p++;
			if (!*p) break;
			const char *start = p;
			while (*p && *p != ',') p++;
			size_t len = (size_t)(p - start);
			while (len > 0 && (start[len - 1u] == ' ' || start[len - 1u] == '\t')) len--;
			if (len > 0) {
				ip_allow_entry e;
				if (parse_entry_len(start, len, e.addr, &e.prefix) == 0) {
					g_allow[g_allow_count++] = e;
				}
			}
		}
	}
	g_allow_loaded = 1;
	return g_allow_count;
}

size_t holt_guard_ip_allow_count(void) {
	return g_allow_count;
}

int holt_guard_ip_allow_match(const char *ip) {
	if (!ip || !ip[0]) return 0;
	if (!g_allow_loaded) (void)holt_guard_ip_allow_load();
	if (g_allow_count == 0) return 0;

	char mapped[64];
	const char *cand = ip;
	if (strchr(ip, ':')) {
		if (!strip_v4_mapped(ip, mapped, sizeof(mapped))) return 0;
		cand = mapped;
	}

	unsigned char addr[4];
	if (parse_ipv4(cand, strlen(cand), addr) != 0) return 0;

	for (size_t i = 0; i < g_allow_count; i++) {
		int prefix = g_allow[i].prefix;
		/* parse_entry_len rejects a /0 entry, so every loaded entry has a mask
		 * that selects at least one bit. */
		if (prefix <= 0 || prefix > 32) continue;
		unsigned int mask = (prefix == 32) ? 0xFFFFFFFFu
		                                   : (0xFFFFFFFFu << (32 - prefix)) & 0xFFFFFFFFu;
		unsigned int a = ((unsigned int)addr[0] << 24) | ((unsigned int)addr[1] << 16) |
		                 ((unsigned int)addr[2] << 8) | (unsigned int)addr[3];
		unsigned int b = ((unsigned int)g_allow[i].addr[0] << 24) |
		                 ((unsigned int)g_allow[i].addr[1] << 16) |
		                 ((unsigned int)g_allow[i].addr[2] << 8) |
		                 (unsigned int)g_allow[i].addr[3];
		if ((a & mask) == (b & mask)) return 1;
	}
	return 0;
}
