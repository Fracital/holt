/*
 * src/c/filter_probe_securly_non_cipa.c - Securly Non-CIPA SHA-1 + bitmask blocklist probe.
 */
#include "filter_probe_securly_non_cipa.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Compact RFC 3174 SHA-1 implementation (zero external dependency). */
static uint32_t sha1_rol(uint32_t v, unsigned int bits) {
	return (v << bits) | (v >> (32u - bits));
}

static void sha1_compute(const uint8_t *data, size_t len, uint8_t digest[20]) {
	uint32_t h0 = 0x67452301u;
	uint32_t h1 = 0xEFCDAB89u;
	uint32_t h2 = 0x98BADCFEu;
	uint32_t h3 = 0x10325476u;
	uint32_t h4 = 0xC3D2E1F0u;

	uint64_t bit_len = (uint64_t)len * 8u;
	size_t padded_len = ((len + 9u + 63u) / 64u) * 64u;
	uint8_t stack_buf[256];
	uint8_t *buf = padded_len <= sizeof(stack_buf) ? stack_buf : malloc(padded_len);
	if (!buf) {
		memset(digest, 0, 20);
		return;
	}
	if (len > 0) memcpy(buf, data, len);
	buf[len] = 0x80u;
	memset(buf + len + 1u, 0, padded_len - len - 1u);
	for (int i = 0; i < 8; i++) {
		buf[padded_len - 8u + (size_t)i] = (uint8_t)(bit_len >> (56 - 8 * i));
	}

	for (size_t off = 0; off < padded_len; off += 64u) {
		uint32_t w[80];
		for (int i = 0; i < 16; i++) {
			size_t b = off + (size_t)i * 4u;
			w[i] = ((uint32_t)buf[b] << 24) | ((uint32_t)buf[b + 1u] << 16) |
			       ((uint32_t)buf[b + 2u] << 8) | (uint32_t)buf[b + 3u];
		}
		for (int i = 16; i < 80; i++) {
			w[i] = sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
		}
		uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
		for (int i = 0; i < 80; i++) {
			uint32_t f, k;
			if (i < 20) {
				f = (b & c) | ((~b) & d);
				k = 0x5A827999u;
			} else if (i < 40) {
				f = b ^ c ^ d;
				k = 0x6ED9EBA1u;
			} else if (i < 60) {
				f = (b & c) | (b & d) | (c & d);
				k = 0x8F1BBCDCu;
			} else {
				f = b ^ c ^ d;
				k = 0xCA62C1D6u;
			}
			uint32_t tmp = sha1_rol(a, 5u) + f + e + k + w[i];
			e = d;
			d = c;
			c = sha1_rol(b, 30u);
			b = a;
			a = tmp;
		}
		h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
	}
	if (buf != stack_buf) free(buf);

	uint32_t hs[5] = { h0, h1, h2, h3, h4 };
	for (int i = 0; i < 5; i++) {
		digest[i * 4 + 0] = (uint8_t)(hs[i] >> 24);
		digest[i * 4 + 1] = (uint8_t)(hs[i] >> 16);
		digest[i * 4 + 2] = (uint8_t)(hs[i] >> 8);
		digest[i * 4 + 3] = (uint8_t)(hs[i]);
	}
}

int holt_fp_securly_sha1_host(const char *host, char hex_out[41]) {
	if (!host || !host[0] || !hex_out) return -1;
	char norm[256];
	size_t n = 0;
	for (const char *p = host; *p && n + 1u < sizeof(norm); p++) {
		norm[n++] = (char)tolower((unsigned char)*p);
	}
	norm[n] = '\0';
	const char *target = norm;
	if (n > 4u && memcmp(target, "www.", 4u) == 0) {
		target += 4u;
		n -= 4u;
	}
	uint8_t digest[20];
	sha1_compute((const uint8_t *)target, n, digest);
	static const char HEX[] = "0123456789abcdef";
	for (int i = 0; i < 20; i++) {
		hex_out[i * 2]     = HEX[(digest[i] >> 4) & 0xFu];
		hex_out[i * 2 + 1] = HEX[digest[i] & 0xFu];
	}
	hex_out[40] = '\0';
	return 0;
}

int holt_fp_securly_non_cipa_format_mask(unsigned int mask, char *out, size_t cap) {
	if (!out || cap == 0) return 0;
	out[0] = '\0';
	int count = 0;
	size_t pos = 0;
	struct { unsigned int bit; const char *label; } bits[] = {
		{ 1u << 3, "Pornography" },
		{ 1u << 4, "Drugs" },
		{ 1u << 5, "Gambling" },
	};
	for (size_t i = 0; i < sizeof(bits) / sizeof(bits[0]); i++) {
		if (mask & bits[i].bit) {
			int w = snprintf(out + pos, cap - pos, "%s%s", count > 0 ? ", " : "", bits[i].label);
			if (w > 0 && (size_t)w < cap - pos) pos += (size_t)w;
			count++;
		}
	}
	if (count == 0) {
		snprintf(out, cap, "Non-CIPA (mask %u)", mask);
	}
	return count;
}

int holt_fp_securly_non_cipa_match_buf(const char *buf, size_t len, const char *host,
                                       holt_filter_result *out) {
	if (!buf || !host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_NON_CIPA_SOURCE);
	char target[41];
	if (holt_fp_securly_sha1_host(host, target) != 0) return -1;

	const char *p = buf;
	const char *end = buf + len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
		while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == ' ' || p[l - 1] == '\t')) l--;
		if (l >= 42u && p[40] == ',' && strncasecmp(p, target, 40u) == 0) {
			unsigned int mask = (unsigned int)strtoul(p + 41, NULL, 10);
			out->verdict = HOLT_VERDICT_BLOCK;
			holt_fp_securly_non_cipa_format_mask(mask, out->category, sizeof(out->category));
			return 0;
		}
		if (!nl) break;
		p = nl + 1;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Not Listed");
	return 0;
}

int holt_fp_securly_non_cipa_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_NON_CIPA_SOURCE);
	const char *fpath = holt_cred_get("HOLT_SECURLY_NON_CIPA_FILE");
	if (!fpath || !fpath[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Non-CIPA list not staged");
		return 0;
	}
	FILE *fp = fopen(fpath, "rb");
	if (!fp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Non-CIPA list unreadable");
		return 0;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 32L * 1024L * 1024L) {
		fclose(fp);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Non-CIPA list empty");
		return 0;
	}
	rewind(fp);
	char *buf = malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	buf[got] = '\0';
	int rc = holt_fp_securly_non_cipa_match_buf(buf, got, host, out);
	free(buf);
	return rc;
}

static int securly_non_cipa_file_readable(const char *fpath) {
	if (!fpath || !fpath[0]) return 0;
	struct stat st;
	if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > 32L * 1024L * 1024L) {
		return 0;
	}
	return access(fpath, R_OK) == 0;
}

int holt_fp_securly_non_cipa_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *fpath = holt_cred_get("HOLT_SECURLY_NON_CIPA_FILE");
	if (!securly_non_cipa_file_readable(fpath)) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SECURLY_NON_CIPA_SOURCE,
		.auth = "none",
		.check = holt_fp_securly_non_cipa_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SECURLY_NON_CIPA_SLUG, &ops, NULL);
}
