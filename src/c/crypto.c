/*
 * src/c/crypto.c - pure C11 SHA-256, HMAC-SHA256, base64url, constant-time compare,
 * HS256 JWT codec, and depth-aware top-level JSON claim extractors.
 */
#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

// ---- SHA-256 (FIPS 180-4) --------------------------------------------------------------------

static const uint32_t SHA256_K[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
	return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v);
}

static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
	uint32_t w[64];
	for (int i = 0; i < 16; i++) {
		w[i] = load_be32(blk + i * 4);
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	uint32_t e = st[4], f = st[5], g = st[6], h = st[7];

	for (int i = 0; i < 64; i++) {
		uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
		uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	st[4] += e;
	st[5] += f;
	st[6] += g;
	st[7] += h;
}

typedef struct sha256_ctx {
	uint32_t st[8];
	uint64_t total_bits;
	uint8_t buf[64];
	size_t buf_len;
} sha256_ctx;

static void sha256_init(sha256_ctx *c) {
	c->st[0] = 0x6a09e667u;
	c->st[1] = 0xbb67ae85u;
	c->st[2] = 0x3c6ef372u;
	c->st[3] = 0xa54ff53au;
	c->st[4] = 0x510e527fu;
	c->st[5] = 0x9b05688cu;
	c->st[6] = 0x1f83d9abu;
	c->st[7] = 0x5be0cd19u;
	c->total_bits = 0;
	c->buf_len = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len) {
	c->total_bits += (uint64_t)len * 8u;
	while (len > 0) {
		size_t take = 64u - c->buf_len;
		if (take > len) take = len;
		memcpy(c->buf + c->buf_len, data, take);
		c->buf_len += take;
		data += take;
		len -= take;
		if (c->buf_len == 64u) {
			sha256_transform(c->st, c->buf);
			c->buf_len = 0;
		}
	}
}

static void sha256_final(sha256_ctx *c, uint8_t out[HOLT_SHA256_LEN]) {
	c->buf[c->buf_len++] = 0x80u;
	if (c->buf_len > 56u) {
		memset(c->buf + c->buf_len, 0, 64u - c->buf_len);
		sha256_transform(c->st, c->buf);
		c->buf_len = 0;
	}
	memset(c->buf + c->buf_len, 0, 56u - c->buf_len);
	uint64_t bits = c->total_bits;
	for (int i = 0; i < 8; i++) {
		c->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	}
	sha256_transform(c->st, c->buf);
	for (int i = 0; i < 8; i++) {
		store_be32(out + i * 4, c->st[i]);
	}
}

void holt_sha256(const uint8_t *data, size_t len, uint8_t out[HOLT_SHA256_LEN]) {
	sha256_ctx c;
	sha256_init(&c);
	sha256_update(&c, data, len);
	sha256_final(&c, out);
}

void holt_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                      uint8_t out[HOLT_SHA256_LEN]) {
	uint8_t kblock[64];
	memset(kblock, 0, sizeof(kblock));
	if (key_len > sizeof(kblock)) {
		holt_sha256(key, key_len, kblock);
	} else {
		memcpy(kblock, key, key_len);
	}

	uint8_t ipad[64];
	uint8_t opad[64];
	for (size_t i = 0; i < 64u; i++) {
		ipad[i] = kblock[i] ^ 0x36u;
		opad[i] = kblock[i] ^ 0x5cu;
	}

	uint8_t inner[HOLT_SHA256_LEN];
	sha256_ctx c;
	sha256_init(&c);
	sha256_update(&c, ipad, sizeof(ipad));
	sha256_update(&c, data, data_len);
	sha256_final(&c, inner);

	sha256_init(&c);
	sha256_update(&c, opad, sizeof(opad));
	sha256_update(&c, inner, sizeof(inner));
	sha256_final(&c, out);

	holt_secure_zero(kblock, sizeof(kblock));
	holt_secure_zero(ipad, sizeof(ipad));
	holt_secure_zero(opad, sizeof(opad));
	holt_secure_zero(inner, sizeof(inner));
	holt_secure_zero(&c, sizeof(c));
}

void holt_secure_zero(void *ptr, size_t len) {
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len--) *p++ = 0;
}

int holt_format_key_pattern(const char *pat, const char *val, char *out, size_t out_cap) {
	if (!pat || !*pat || !val || !out || out_cap == 0) return -1;
	const char *slot = NULL;
	for (const char *p = pat; *p; p++) {
		if (*p == '%') {
			if (p[1] != 's' || slot != NULL) return -1;
			slot = p;
			p++;
		}
	}
	if (!slot) return -1;
	size_t pre_len = (size_t)(slot - pat);
	size_t val_len = strlen(val);
	size_t suf_len = strlen(slot + 2);
	if (pre_len > out_cap || val_len > out_cap - pre_len ||
	    suf_len >= out_cap - pre_len - val_len) {
		return -1;
	}
	memcpy(out, pat, pre_len);
	memcpy(out + pre_len, val, val_len);
	memcpy(out + pre_len + val_len, slot + 2, suf_len);
	out[pre_len + val_len + suf_len] = '\0';
	return 0;
}

int holt_ct_equal(const void *a, const void *b, size_t len) {
	const volatile uint8_t *pa = (const volatile uint8_t *)a;
	const volatile uint8_t *pb = (const volatile uint8_t *)b;
	uint8_t diff = 0;
	for (size_t i = 0; i < len; i++) {
		diff |= (uint8_t)(pa[i] ^ pb[i]);
	}
	return diff == 0;
}

// ---- Standard base64 (RFC 4648 section 4, with '=' padding) -------------------------------------
//
// The base64url pair above rejects '=' padding and the '+' and '/' characters, so it
// cannot read a ContentKeeper response, whose payload is standard base64.

static const char B64_ENC[65] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_std_val(char c) {
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

int holt_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	if (in_len > (SIZE_MAX - 2u) / 4u) return -1;
	size_t full = in_len / 3u;
	size_t rem_in = in_len % 3u;
	size_t needed = full * 4u + (rem_in == 0 ? 0u : rem_in + 4u);
	if (needed >= out_cap || needed > (size_t)INT_MAX) return -1;

	size_t o = 0;
	size_t i = 0;
	while (i + 3u <= in_len) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
		out[o++] = B64_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64_ENC[(v >> 12) & 0x3fu];
		out[o++] = B64_ENC[(v >> 6) & 0x3fu];
		out[o++] = B64_ENC[v & 0x3fu];
		i += 3u;
	}
	if (rem_in == 1u) {
		uint32_t v = (uint32_t)in[i] << 16;
		out[o++] = B64_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64_ENC[(v >> 12) & 0x3fu];
		out[o++] = '=';
		out[o++] = '=';
	} else if (rem_in == 2u) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
		out[o++] = B64_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64_ENC[(v >> 12) & 0x3fu];
		out[o++] = B64_ENC[(v >> 6) & 0x3fu];
		out[o++] = '=';
	}
	out[o] = '\0';
	return (int)o;
}

int holt_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
	if (!in || !out || out_cap == 0) return -1;
	size_t n = 0;
	size_t i = 0;
	while (i < in_len) {
		int v[4];
		int got = 0;
		int pad = 0;
		while (got < 4 && i < in_len) {
			char c = in[i++];
			if (c == '=') {
				pad++;
				v[got++] = 0;
				continue;
			}
			if (pad > 0) return -1;
			int d = b64_std_val(c);
			if (d < 0) return -1;
			v[got++] = d;
		}
		if (got < 4) {
			/* Padding may only appear in the final quantum, and only as "=" or "==". */
			if (pad == 0) return -1;
		}
		uint32_t bits = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
		                ((uint32_t)v[2] << 6) | (uint32_t)v[3];
		int emit = 3 - pad;
		if (emit > 0 && n + (size_t)emit > out_cap) return -1;
		if (emit >= 1) out[n++] = (uint8_t)((bits >> 16) & 0xFFu);
		if (emit >= 2) out[n++] = (uint8_t)((bits >> 8) & 0xFFu);
		if (emit >= 3) out[n++] = (uint8_t)(bits & 0xFFu);
	}
	return (int)n;
}

// ---- MD5 and AES-256-CBC (OpenSSL) --------------------------------------------------------------
//
// The ContentKeeper sync endpoint uses an OpenSSL-style salted container with an
// MD5-based key derivation and AES-256-CBC. These helpers live behind
// HOLT_HAVE_OPENSSL_CRYPTO so a build without OpenSSL keeps the rest of holt intact.

#if defined(HOLT_HAVE_OPENSSL_CRYPTO)
#include <openssl/evp.h>

int holt_md5(const uint8_t *data, size_t len, uint8_t out[16]) {
	if (!data || !out) return -1;
	unsigned int out_len = 0;
	if (EVP_Digest(data, len, out, &out_len, EVP_md5(), NULL) != 1) return -1;
	return out_len == 16u ? 0 : -1;
}

int holt_aes_256_cbc(const uint8_t key[32], const uint8_t iv[16], const uint8_t *in,
                     size_t in_len, uint8_t *out, size_t out_cap, int encrypt) {
	if (!key || !iv || !out || out_cap == 0) return -1;
	if (!in && in_len > 0) return -1;
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) return -1;
	const EVP_CIPHER *ciph = EVP_aes_256_cbc();
	int rc = -1;
	if (EVP_CipherInit_ex(ctx, ciph, NULL, key, iv, encrypt ? 1 : 0) != 1) goto done;
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	int len = 0;
	if (EVP_CipherUpdate(ctx, out, &len, in, (int)in_len) != 1) goto done;
	int total = len;
	if (EVP_CipherFinal_ex(ctx, out + total, &len) != 1) goto done;
	total += len;
	if ((size_t)total > out_cap) goto done;
	rc = total;
done:
	EVP_CIPHER_CTX_free(ctx);
	return rc;
}
#endif /* HOLT_HAVE_OPENSSL_CRYPTO */

// ---- Base64url (no padding) ------------------------------------------------------------------

static const char B64URL_ENC[65] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int holt_b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	if (in_len > (SIZE_MAX - 2u) / 4u) return -1;
	size_t full = in_len / 3u;
	size_t rem_in = in_len % 3u;
	size_t needed = full * 4u + (rem_in == 0 ? 0u : rem_in + 1u);
	if (needed >= out_cap || needed > (size_t)INT_MAX) return -1;

	size_t o = 0;
	size_t i = 0;
	while (i + 3u <= in_len) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
		out[o++] = B64URL_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64URL_ENC[(v >> 12) & 0x3fu];
		out[o++] = B64URL_ENC[(v >> 6) & 0x3fu];
		out[o++] = B64URL_ENC[v & 0x3fu];
		i += 3u;
	}
	size_t rem = in_len - i;
	if (rem == 1u) {
		uint32_t v = (uint32_t)in[i] << 16;
		out[o++] = B64URL_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64URL_ENC[(v >> 12) & 0x3fu];
	} else if (rem == 2u) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
		out[o++] = B64URL_ENC[(v >> 18) & 0x3fu];
		out[o++] = B64URL_ENC[(v >> 12) & 0x3fu];
		out[o++] = B64URL_ENC[(v >> 6) & 0x3fu];
	}
	out[o] = '\0';
	return (int)o;
}

static int b64url_val(char c) {
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '-') return 62;
	if (c == '_') return 63;
	return -1;
}

int holt_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
	if (!in || (!out && out_cap > 0)) return -1;
	// Strict RFC 7515 base64url: reject '=' padding and non-zero unused trailing bits.
	if ((in_len % 4u) == 1u) return -1;

	size_t o = 0;
	size_t i = 0;
	while (i < in_len) {
		size_t rem = in_len - i;
		int v0 = b64url_val(in[i]);
		int v1 = (rem > 1u) ? b64url_val(in[i + 1]) : -1;
		if (v0 < 0 || v1 < 0) return -1;

		if (rem >= 4u) {
			int v2 = b64url_val(in[i + 2]);
			int v3 = b64url_val(in[i + 3]);
			if (v2 < 0 || v3 < 0) return -1;
			if (o + 3u > out_cap) return -1;
			uint32_t v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;
			out[o++] = (uint8_t)(v >> 16);
			out[o++] = (uint8_t)(v >> 8);
			out[o++] = (uint8_t)v;
			i += 4u;
		} else if (rem == 3u) {
			int v2 = b64url_val(in[i + 2]);
			if (v2 < 0 || (v2 & 0x03) != 0) return -1;
			if (o + 2u > out_cap) return -1;
			uint32_t v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6);
			out[o++] = (uint8_t)(v >> 16);
			out[o++] = (uint8_t)(v >> 8);
			i += 3u;
		} else {
			if ((v1 & 0x0f) != 0) return -1;
			if (o + 1u > out_cap) return -1;
			uint32_t v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12);
			out[o++] = (uint8_t)(v >> 16);
			i += 2u;
		}
	}
	return (int)o;
}

// ---- Depth-aware top-level JSON object scanner -----------------------------------------------

static const char *skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *skip_json_string(const char *p) {
	if (*p != '"') return NULL;
	p++;
	while (*p && *p != '"') {
		if (*p == '\\') {
			if (!p[1]) return NULL;
			p += 2;
		} else {
			p++;
		}
	}
	return (*p == '"') ? p + 1 : NULL;
}

static const char *skip_json_value(const char *p) {
	p = skip_ws(p);
	if (!*p) return NULL;
	if (*p == '"') return skip_json_string(p);
	if (*p == '{' || *p == '[') {
		char open = *p++;
		char close = (open == '{') ? '}' : ']';
		int depth = 1;
		while (*p && depth > 0) {
			if (*p == '"') {
				p = skip_json_string(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == open) depth++;
			else if (*p == close) depth--;
			p++;
		}
		return (depth == 0) ? p : NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		p++;
	}
	return p;
}

static int json_is_object(const char *s, size_t len) {
	if (!s || len < 2) return 0;
	for (size_t i = 0; i < len; i++) {
		if (s[i] == '\0') return 0; // Reject embedded NUL bytes
	}
	const char *p = skip_ws(s);
	if (*p != '{') return 0;
	const char *end = skip_json_value(p);
	if (!end) return 0;
	end = skip_ws(end);
	return *end == '\0';
}

// Find a key at depth 1 (top-level object properties only, LAST-WINS to match V8 JSON.parse,
// unescaping \uXXXX in keys so escaped keys never desync from JSON.parse).
static int decode_json_key(const char *p, char *out, size_t out_cap, const char **after_out) {
	if (*p != '"') return -1;
	p++;
	size_t o = 0;
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (!*p) return -1;
			char esc = *p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			case 'u': {
				unsigned code = 0;
				for (int i = 0; i < 4; i++) {
					if (!isxdigit((unsigned char)p[i])) return -1;
					char hx = p[i];
					unsigned d = (hx >= '0' && hx <= '9') ? (unsigned)(hx - '0')
					             : (hx >= 'a' && hx <= 'f') ? (unsigned)(hx - 'a' + 10)
					                                        : (unsigned)(hx - 'A' + 10);
					code = (code << 4) | d;
				}
				p += 4;
				if (code == 0 || code > 0x7fu) return -1;
				ch = (char)code;
				break;
			}
			default: return -1;
			}
		}
		if (o + 1u >= out_cap) return -1;
		out[o++] = ch;
	}
	if (*p != '"') return -1;
	out[o] = '\0';
	*after_out = p + 1;
	return 0;
}

static const char *json_find_top_value(const char *json, const char *key) {
	if (!json || !key || !*key) return NULL;
	const char *p = skip_ws(json);
	if (*p != '{') return NULL;
	p = skip_ws(p + 1);
	if (*p == '}') return NULL;

	const char *found = NULL;
	while (*p) {
		p = skip_ws(p);
		if (*p != '"') return NULL;
		char kbuf[128];
		const char *kend = NULL;
		if (decode_json_key(p, kbuf, sizeof(kbuf), &kend) != 0) return NULL;
		p = skip_ws(kend);
		if (*p != ':') return NULL;
		p = skip_ws(p + 1);
		if (strcmp(kbuf, key) == 0) {
			found = p;
		}
		p = skip_json_value(p);
		if (!p) return NULL;
		p = skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		break;
	}
	return found;
}

int holt_json_has_key(const char *json, const char *key) {
	return json_find_top_value(json, key) != NULL;
}

int holt_json_get_string(const char *json, const char *key, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	const char *v = json_find_top_value(json, key);
	if (!v || *v != '"') return -1;
	v++;
	size_t o = 0;
	while (*v && *v != '"') {
		char ch = *v++;
		if (ch == '\\') {
			if (!*v) return -1;
			char esc = *v++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			case 'u': {
				// Decode ASCII \u00XX escapes cleanly.
				unsigned code = 0;
				for (int i = 0; i < 4; i++) {
					if (!isxdigit((unsigned char)v[i])) return -1;
					char hx = v[i];
					unsigned d = (hx >= '0' && hx <= '9') ? (unsigned)(hx - '0')
					             : (hx >= 'a' && hx <= 'f') ? (unsigned)(hx - 'a' + 10)
					                                        : (unsigned)(hx - 'A' + 10);
					code = (code << 4) | d;
				}
				v += 4;
				if (code == 0 || code > 0x7fu) return -1;
				ch = (char)code;
				break;
			}
			default: return -1;
			}
		}
		if (o + 1u >= out_cap) return -1;
		out[o++] = ch;
	}
	if (*v != '"') return -1;
	out[o] = '\0';
	return 0;
}

static int is_json_delim(char c) {
	return c == '\0' || c == ',' || c == '}' || c == ']' ||
	       c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

int holt_json_get_int64(const char *json, const char *key, int64_t *out) {
	if (!out) return -1;
	const char *v = json_find_top_value(json, key);
	if (!v || (!isdigit((unsigned char)*v) && *v != '-')) return -1;
	errno = 0;
	char *end = NULL;
	long long val = strtoll(v, &end, 10);
	if (end == v || errno == ERANGE || !is_json_delim(*end)) return -1;
	*out = (int64_t)val;
	return 0;
}

int holt_json_get_bool(const char *json, const char *key, int *out) {
	if (!out) return -1;
	const char *v = json_find_top_value(json, key);
	if (!v) return -1;
	if (strncmp(v, "true", 4) == 0 && is_json_delim(v[4])) {
		*out = 1;
		return 0;
	}
	if (strncmp(v, "false", 5) == 0 && is_json_delim(v[5])) {
		*out = 0;
		return 0;
	}
	return -1;
}

void holt_json_escape(const char *src, char *dst, size_t dst_cap) {
	if (!dst || dst_cap == 0) return;
	size_t o = 0;
	for (size_t i = 0; src && src[i]; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '"' || c == '\\') {
			if (o + 2u >= dst_cap) break;
			dst[o++] = '\\';
			dst[o++] = (char)c;
		} else if (c == '\n') {
			if (o + 2u >= dst_cap) break;
			dst[o++] = '\\';
			dst[o++] = 'n';
		} else if (c == '\r') {
			if (o + 2u >= dst_cap) break;
			dst[o++] = '\\';
			dst[o++] = 'r';
		} else if (c == '\t') {
			if (o + 2u >= dst_cap) break;
			dst[o++] = '\\';
			dst[o++] = 't';
		} else if (c < 0x20u) {
			if (o + 6u >= dst_cap) break;
			o += (size_t)snprintf(dst + o, dst_cap - o, "\\u%04x", (unsigned)c);
		} else {
			if (o + 1u >= dst_cap) break;
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

// ---- HS256 JWT -------------------------------------------------------------------------------

// {"alg":"HS256","typ":"JWT"} in base64url.
static const char JWT_HS256_HEADER_B64[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

int holt_jwt_sign_hs256(const char *payload_json, const char *secret, char *out, size_t out_cap) {
	if (!payload_json || !secret || !*secret || !out) return -1;

	char payload_b64[4096];
	int plen = holt_b64url_encode((const uint8_t *)payload_json, strlen(payload_json),
	                              payload_b64, sizeof(payload_b64));
	if (plen < 0) return -1;

	char signing_input[4200];
	int slen = snprintf(signing_input, sizeof(signing_input), "%s.%s", JWT_HS256_HEADER_B64, payload_b64);
	if (slen < 0 || (size_t)slen >= sizeof(signing_input)) return -1;

	uint8_t mac[HOLT_SHA256_LEN];
	holt_hmac_sha256((const uint8_t *)secret, strlen(secret),
	                 (const uint8_t *)signing_input, (size_t)slen, mac);

	char sig_b64[64];
	if (holt_b64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64)) < 0) return -1;

	int total = snprintf(out, out_cap, "%s.%s", signing_input, sig_b64);
	if (total < 0 || (size_t)total >= out_cap) return -1;
	return 0;
}

int holt_jwt_verify_hs256(const char *token, const char *secret, char *payload_out,
                          size_t payload_cap) {
	if (!token || !secret || !*secret || !payload_out || payload_cap == 0) return -1;

	const char *dot1 = strchr(token, '.');
	if (!dot1) return -1;
	const char *dot2 = strchr(dot1 + 1, '.');
	if (!dot2 || strchr(dot2 + 1, '.') != NULL) return -1;

	size_t hdr_len = (size_t)(dot1 - token);
	size_t pay_len = (size_t)(dot2 - (dot1 + 1));
	size_t sig_len = strlen(dot2 + 1);
	if (hdr_len == 0 || pay_len == 0 || sig_len == 0) return -1;

	uint8_t hdr_raw[512];
	int hdr_dec = holt_b64url_decode(token, hdr_len, hdr_raw, sizeof(hdr_raw) - 1);
	if (hdr_dec <= 0) return -1;
	hdr_raw[hdr_dec] = '\0';
	if (!json_is_object((const char *)hdr_raw, (size_t)hdr_dec)) return -1;

	char alg[32];
	if (holt_json_get_string((const char *)hdr_raw, "alg", alg, sizeof(alg)) != 0) return -1;
	if (strcmp(alg, "HS256") != 0) return -1;

	uint8_t given_mac[64];
	int given_len = holt_b64url_decode(dot2 + 1, sig_len, given_mac, sizeof(given_mac));
	if (given_len != HOLT_SHA256_LEN) return -1;

	uint8_t expected_mac[HOLT_SHA256_LEN];
	size_t signing_len = (size_t)(dot2 - token);
	holt_hmac_sha256((const uint8_t *)secret, strlen(secret),
	                 (const uint8_t *)token, signing_len, expected_mac);
	if (!holt_ct_equal(given_mac, expected_mac, HOLT_SHA256_LEN)) return -1;

	int dec_len = holt_b64url_decode(dot1 + 1, pay_len, (uint8_t *)payload_out, payload_cap - 1);
	if (dec_len <= 0) return -1;
	payload_out[dec_len] = '\0';
	if (!json_is_object(payload_out, (size_t)dec_len)) return -1;
	return 0;
}

// ---- OS CSPRNG --------------------------------------------------------------------------------

int holt_rand_bytes(uint8_t *out, size_t len) {
	if (!out && len > 0) return -1;
	size_t off = 0;
	while (off < len) {
		ssize_t r = getrandom(out + off, len - off, 0);
		if (r > 0) {
			off += (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR) continue;
		break;
	}
	if (off == len) return 0;
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) return -1;
	while (off < len) {
		ssize_t r = read(fd, out + off, len - off);
		if (r > 0) {
			off += (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR) continue;
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

// ---- RFC 8439 ChaCha20-Poly1305 AEAD (matches holywisp/aead.h byte-for-byte) ------------------

static inline uint32_t cc_rotl32(uint32_t v, unsigned n) {
	return (v << n) | (v >> (32u - n));
}

static inline uint32_t cc_load32_le(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void cc_store32_le(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void cc_store64_le(uint8_t *p, uint64_t v) {
	cc_store32_le(p, (uint32_t)(v & 0xffffffffu));
	cc_store32_le(p + 4, (uint32_t)(v >> 32));
}

static void cc_qround(uint32_t s[16], int a, int b, int c, int d) {
	s[a] += s[b]; s[d] = cc_rotl32(s[d] ^ s[a], 16u);
	s[c] += s[d]; s[b] = cc_rotl32(s[b] ^ s[c], 12u);
	s[a] += s[b]; s[d] = cc_rotl32(s[d] ^ s[a], 8u);
	s[c] += s[d]; s[b] = cc_rotl32(s[b] ^ s[c], 7u);
}

static void cc_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                     uint8_t out[64]) {
	uint32_t init[16];
	init[0] = 0x61707865u;
	init[1] = 0x3320646eu;
	init[2] = 0x79622d32u;
	init[3] = 0x6b206574u;
	for (int i = 0; i < 8; i++) init[4 + i] = cc_load32_le(key + i * 4);
	init[12] = counter;
	init[13] = cc_load32_le(nonce + 0);
	init[14] = cc_load32_le(nonce + 4);
	init[15] = cc_load32_le(nonce + 8);

	uint32_t s[16];
	memcpy(s, init, sizeof(s));
	for (int i = 0; i < 10; i++) {
		cc_qround(s, 0, 4, 8, 12);
		cc_qround(s, 1, 5, 9, 13);
		cc_qround(s, 2, 6, 10, 14);
		cc_qround(s, 3, 7, 11, 15);
		cc_qround(s, 0, 5, 10, 15);
		cc_qround(s, 1, 6, 11, 12);
		cc_qround(s, 2, 7, 8, 13);
		cc_qround(s, 3, 4, 9, 14);
	}
	for (int i = 0; i < 16; i++) cc_store32_le(out + i * 4, s[i] + init[i]);
	holt_secure_zero(s, sizeof(s));
	holt_secure_zero(init, sizeof(init));
}

static void cc_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                   const uint8_t *in, uint8_t *out, size_t len) {
	uint8_t blk[64];
	size_t off = 0;
	while (off < len) {
		cc_block(key, counter++, nonce, blk);
		size_t chunk = len - off < 64 ? len - off : 64;
		for (size_t i = 0; i < chunk; i++) out[off + i] = (uint8_t)(in[off + i] ^ blk[i]);
		off += chunk;
	}
	holt_secure_zero(blk, sizeof(blk));
}

// Poly1305 (radix 2^26, constant-time, RFC 8439 section 2.5).
typedef struct p1305_ctx {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
	uint8_t buf[16];
	size_t leftover;
} p1305_ctx;

static void p1305_init(p1305_ctx *st, const uint8_t key[32]) {
	memset(st, 0, sizeof(*st));
	st->r[0] = (cc_load32_le(key + 0)) & 0x3ffffffu;
	st->r[1] = (cc_load32_le(key + 3) >> 2) & 0x3ffff03u;
	st->r[2] = (cc_load32_le(key + 6) >> 4) & 0x3ffc0ffu;
	st->r[3] = (cc_load32_le(key + 9) >> 6) & 0x3f03fffu;
	st->r[4] = (cc_load32_le(key + 12) >> 8) & 0x00fffffu;
	st->pad[0] = cc_load32_le(key + 16);
	st->pad[1] = cc_load32_le(key + 20);
	st->pad[2] = cc_load32_le(key + 24);
	st->pad[3] = cc_load32_le(key + 28);
}

static void p1305_blocks(p1305_ctx *st, const uint8_t *m, size_t bytes, int is_final) {
	const uint32_t hibit = is_final ? 0u : (1u << 24);
	uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

	while (bytes >= 16) {
		h0 += (cc_load32_le(m + 0)) & 0x3ffffffu;
		h1 += (cc_load32_le(m + 3) >> 2) & 0x3ffffffu;
		h2 += (cc_load32_le(m + 6) >> 4) & 0x3ffffffu;
		h3 += (cc_load32_le(m + 9) >> 6) & 0x3ffffffu;
		h4 += (cc_load32_le(m + 12) >> 8) | hibit;

		uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
		d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
		d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
		d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
		d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
		h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
		h1 += c;

		m += 16;
		bytes -= 16;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void p1305_update(p1305_ctx *st, const uint8_t *m, size_t bytes) {
	if (st->leftover > 0) {
		size_t want = 16 - st->leftover;
		if (want > bytes) want = bytes;
		memcpy(st->buf + st->leftover, m, want);
		bytes -= want;
		m += want;
		st->leftover += want;
		if (st->leftover < 16) return;
		p1305_blocks(st, st->buf, 16, 0);
		st->leftover = 0;
	}
	if (bytes >= 16) {
		size_t want = bytes & ~((size_t)15);
		p1305_blocks(st, m, want, 0);
		m += want;
		bytes -= want;
	}
	if (bytes > 0) {
		memcpy(st->buf + st->leftover, m, bytes);
		st->leftover += bytes;
	}
}

static void p1305_pad16(p1305_ctx *st, size_t len) {
	static const uint8_t zeros[16] = { 0 };
	size_t rem = len & 15u;
	if (rem != 0) p1305_update(st, zeros, 16 - rem);
}

static void p1305_finish(p1305_ctx *st, uint8_t tag[16]) {
	if (st->leftover > 0) {
		size_t i = st->leftover;
		st->buf[i++] = 1;
		while (i < 16) st->buf[i++] = 0;
		p1305_blocks(st, st->buf, 16, 1);
	}
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	uint32_t c = h1 >> 26; h1 &= 0x3ffffffu;
	h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
	h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
	h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
	h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
	h1 += c;

	uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
	uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
	uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
	uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
	uint32_t g4 = h4 + c - (1u << 26);

	uint32_t mask = (g4 >> 31) - 1u;
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 = (h0 | (h1 << 26)) & 0xffffffffu;
	h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
	h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
	h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

	uint64_t f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
	f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
	f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
	f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

	cc_store32_le(tag + 0, h0);
	cc_store32_le(tag + 4, h1);
	cc_store32_le(tag + 8, h2);
	cc_store32_le(tag + 12, h3);
	holt_secure_zero(st, sizeof(*st));
}

static void cc_mac(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t ct_len, uint8_t tag[16]) {
	uint8_t otk[64];
	cc_block(key, 0u, nonce, otk);
	p1305_ctx st;
	p1305_init(&st, otk);
	holt_secure_zero(otk, sizeof(otk));
	if (aad_len > 0) {
		p1305_update(&st, aad, aad_len);
		p1305_pad16(&st, aad_len);
	}
	if (ct_len > 0) {
		p1305_update(&st, ct, ct_len);
		p1305_pad16(&st, ct_len);
	}
	uint8_t lens[16];
	cc_store64_le(lens + 0, (uint64_t)aad_len);
	cc_store64_le(lens + 8, (uint64_t)ct_len);
	p1305_update(&st, lens, sizeof(lens));
	p1305_finish(&st, tag);
}

void holt_chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *in, size_t len, uint8_t *out) {
	if (len > 0) cc_xor(key, 1u, nonce, in, out, len);
	cc_mac(key, nonce, aad, aad_len, out, len, out + len);
}

int holt_chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, size_t len, uint8_t *out) {
	uint8_t want[16];
	cc_mac(key, nonce, aad, aad_len, in, len, want);
	if (!holt_ct_equal(want, in + len, 16)) {
		if (len > 0) holt_secure_zero(out, len);
		return -1;
	}
	if (len > 0) cc_xor(key, 1u, nonce, in, out, len);
	return 0;
}
