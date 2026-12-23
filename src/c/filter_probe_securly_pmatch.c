/*
 * src/c/filter_probe_securly_pmatch.c - Securly AES-encrypted phrase match list probe.
 */
#include "filter_probe_securly_pmatch.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HOLT_HAVE_OPENSSL_CRYPTO
#include <openssl/evp.h>
#endif

static int b64_val(unsigned char c) {
	if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
	if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
	if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static uint8_t *b64_decode(const char *in, size_t in_len, size_t *out_len) {
	if (!in || in_len == 0) return NULL;
	uint8_t *out = malloc((in_len * 3u) / 4u + 4u);
	if (!out) return NULL;
	size_t o = 0;
	uint32_t acc = 0;
	int bits = 0;
	for (size_t i = 0; i < in_len; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c == '=' || isspace(c)) continue;
		int v = b64_val(c);
		if (v < 0) continue;
		acc = (acc << 6) | (uint32_t)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (uint8_t)((acc >> bits) & 0xFFu);
		}
	}
	if (out_len) *out_len = o;
	return out;
}

int holt_fp_securly_pmatch_decrypt(const char *b64, size_t b64_len, const char *passphrase,
                                   char **plain_out, size_t *plain_len_out) {
	if (!b64 || b64_len == 0 || !passphrase || !plain_out) return -1;
	*plain_out = NULL;
	if (plain_len_out) *plain_len_out = 0;

#ifdef HOLT_HAVE_OPENSSL_CRYPTO
	size_t raw_len = 0;
	uint8_t *raw = b64_decode(b64, b64_len, &raw_len);
	if (!raw || raw_len <= 16u || memcmp(raw, "Salted__", 8u) != 0) {
		free(raw);
		return -1;
	}
	const uint8_t *salt = raw + 8u;
	const uint8_t *ct = raw + 16u;
	size_t ct_len = raw_len - 16u;

	uint8_t key[32];
	uint8_t iv[16];
	if (EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt,
	                   (const unsigned char *)passphrase, (int)strlen(passphrase),
	                   1, key, iv) != 32) {
		free(raw);
		return -1;
	}

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) {
		free(raw);
		return -1;
	}
	char *pt = malloc(ct_len + 32u);
	if (!pt) {
		EVP_CIPHER_CTX_free(ctx);
		free(raw);
		return -1;
	}
	int len1 = 0, len2 = 0;
	int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1 &&
	         EVP_DecryptUpdate(ctx, (unsigned char *)pt, &len1, ct, (int)ct_len) == 1 &&
	         EVP_DecryptFinal_ex(ctx, (unsigned char *)pt + len1, &len2) == 1;
	EVP_CIPHER_CTX_free(ctx);
	free(raw);
	if (!ok) {
		free(pt);
		return -1;
	}
	size_t total = (size_t)(len1 + len2);
	pt[total] = '\0';
	*plain_out = pt;
	if (plain_len_out) *plain_len_out = total;
	return 0;
#else
	(void)b64_decode;
	return -1;
#endif
}

static int ci_contains(const char *hay, const char *needle) {
	if (!hay || !needle || !needle[0]) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

static int match_category_array(const char *json, size_t len, const char *cat_key,
                                const char *text) {
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\"", cat_key);
	const char *p = strstr(json, needle);
	const char *end = json + len;
	if (!p || p >= end) return 0;
	p = memchr(p, '[', (size_t)(end - p));
	if (!p) return 0;
	p++;
	while (p < end && *p != ']') {
		while (p < end && *p != '"' && *p != ']') p++;
		if (p >= end || *p == ']') break;
		p++;
		const char *q = memchr(p, '"', (size_t)(end - p));
		if (!q) break;
		size_t plen = (size_t)(q - p);
		if (plen >= 3u && plen < 128u) {
			char phrase[128];
			memcpy(phrase, p, plen);
			phrase[plen] = '\0';
			if (ci_contains(text, phrase)) return 1;
		}
		p = q + 1;
	}
	return 0;
}

int holt_fp_securly_pmatch_match_json(const char *json, size_t len, const char *text,
                                      holt_filter_result *out) {
	if (!json || len == 0 || !text || !text[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_PMATCH_SOURCE);

	static const char *const CATS[] = { "Bully", "Grief", "Violence" };
	for (size_t i = 0; i < sizeof(CATS) / sizeof(CATS[0]); i++) {
		if (match_category_array(json, len, CATS[i], text)) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "PhraseMatch: %s", CATS[i]);
			return 0;
		}
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Not Listed");
	return 0;
}

static const char *pmatch_resolve_path(void) {
	const char *fpath = holt_cred_get("HOLT_SECURLY_PMATCH_FILE");
	if (fpath && fpath[0]) return fpath;
	return HOLT_SECURLY_PMATCH_DEFAULT_PATH;
}

static int pmatch_file_readable(const char *fpath) {
	if (!fpath || !fpath[0]) return 0;
	struct stat st;
	if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > 8L * 1024L * 1024L) {
		return 0;
	}
	return access(fpath, R_OK) == 0;
}

int holt_fp_securly_pmatch_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_PMATCH_SOURCE);
	const char *fpath = pmatch_resolve_path();
	if (!fpath || !fpath[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "PhraseMatch list not staged");
		return 0;
	}
	FILE *fp = fopen(fpath, "rb");
	if (!fp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "PhraseMatch list unreadable");
		return 0;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 8L * 1024L * 1024L) {
		fclose(fp);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "PhraseMatch list empty");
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

	const char *target = (canonical_url && canonical_url[0]) ? canonical_url : host;
	char *plain = NULL;
	size_t plain_len = 0;
	int rc;
	if (buf[0] == '{') {
		rc = holt_fp_securly_pmatch_match_json(buf, got, target, out);
	} else if (holt_fp_securly_pmatch_decrypt(buf, got, HOLT_SECURLY_PMATCH_PASSPHRASE,
	                                          &plain, &plain_len) == 0) {
		rc = holt_fp_securly_pmatch_match_json(plain, plain_len, target, out);
		free(plain);
	} else {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhraseMatch decrypt failed");
		rc = -1;
	}
	free(buf);
	return rc;
}

int holt_fp_securly_pmatch_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!pmatch_file_readable(pmatch_resolve_path())) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SECURLY_PMATCH_SOURCE,
		.auth = "none",
		.check = holt_fp_securly_pmatch_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SECURLY_PMATCH_SLUG, &ops, NULL);
}
