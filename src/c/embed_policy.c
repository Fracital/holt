/*
 * src/c/embed_policy.c - Embed page CSP, inline script SHA-256 hashing, CORS, and platform
 * bootstrap JSON block serialization.
 *
 * Pure C11 implementation matching main/src/server/holt-service.ts and platforms.ts 1:1.
 */
#include "holt/embed_policy.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

// ---- Small ASCII & buffer helpers ------------------------------------------------------------

static int is_ascii_space(unsigned char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static int ascii_tolower(unsigned char c) {
	return (c >= 'A' && c <= 'Z') ? (int)(c - 'A' + 'a') : (int)c;
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
	for (size_t i = 0; i < n; i++) {
		int ca = ascii_tolower((unsigned char)a[i]);
		int cb = ascii_tolower((unsigned char)b[i]);
		if (ca != cb) return ca - cb;
	}
	return 0;
}

static int ascii_strcasecmp(const char *a, const char *b) {
	while (*a && *b) {
		int ca = ascii_tolower((unsigned char)*a++);
		int cb = ascii_tolower((unsigned char)*b++);
		if (ca != cb) return ca - cb;
	}
	return ascii_tolower((unsigned char)*a) - ascii_tolower((unsigned char)*b);
}

static int has_ctl_or_ws(const char *s) {
	if (!s || !*s) return 1;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c <= 0x20u || c == 0x7fu || c == ';') return 1;
	}
	return 0;
}

static int has_crlf(const char *s) {
	if (!s) return 1;
	for (; *s; s++) {
		if (*s == '\r' || *s == '\n') return 1;
	}
	return 0;
}

// Standard Base64 (RFC 4648 section 4, with '=' padding) required by CSP hash-source grammar.
static void b64_encode_sha256(const uint8_t digest[HOLT_SHA256_LEN], char out[45]) {
	static const char tbl[65] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t o = 0;
	for (size_t i = 0; i < HOLT_SHA256_LEN; i += 3) {
		uint32_t v = (uint32_t)digest[i] << 16;
		int has1 = (i + 1u) < HOLT_SHA256_LEN;
		int has2 = (i + 2u) < HOLT_SHA256_LEN;
		if (has1) v |= (uint32_t)digest[i + 1u] << 8;
		if (has2) v |= (uint32_t)digest[i + 2u];

		out[o++] = tbl[(v >> 18) & 0x3fu];
		out[o++] = tbl[(v >> 12) & 0x3fu];
		out[o++] = has1 ? tbl[(v >> 6) & 0x3fu] : '=';
		out[o++] = has2 ? tbl[v & 0x3fu] : '=';
	}
	out[o] = '\0';
}

typedef struct str_buf {
	char *data;
	size_t cap;
	size_t len;
	int overflow;
} str_buf;

static void sb_init(str_buf *sb, char *buf, size_t cap) {
	sb->data = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->overflow = (buf == NULL || cap == 0);
	if (!sb->overflow) sb->data[0] = '\0';
}

static void sb_putc(str_buf *sb, char c) {
	if (sb->overflow) return;
	if (sb->len + 1u >= sb->cap) {
		sb->overflow = 1;
		return;
	}
	sb->data[sb->len++] = c;
	sb->data[sb->len] = '\0';
}

static void sb_puts(str_buf *sb, const char *s) {
	if (sb->overflow || !s) return;
	size_t n = strlen(s);
	if (sb->len + n >= sb->cap) {
		sb->overflow = 1;
		return;
	}
	memcpy(sb->data + sb->len, s, n);
	sb->len += n;
	sb->data[sb->len] = '\0';
}

static void sb_puts_lower(str_buf *sb, const char *s) {
	if (sb->overflow || !s) return;
	for (; *s; s++) {
		sb_putc(sb, (char)ascii_tolower((unsigned char)*s));
	}
}

// JSON string literal with `<` escaped as `\u003c` so it can never close </script>.
static void sb_put_json_str(str_buf *sb, const char *s) {
	sb_putc(sb, '"');
	for (size_t i = 0; s && s[i]; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  sb_puts(sb, "\\\""); break;
		case '\\': sb_puts(sb, "\\\\"); break;
		case '\b': sb_puts(sb, "\\b"); break;
		case '\f': sb_puts(sb, "\\f"); break;
		case '\n': sb_puts(sb, "\\n"); break;
		case '\r': sb_puts(sb, "\\r"); break;
		case '\t': sb_puts(sb, "\\t"); break;
		case '<':  sb_puts(sb, "\\u003c"); break;
		default:
			if (c < 0x20u) {
				char esc[7];
				snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
				sb_puts(sb, esc);
			} else {
				sb_putc(sb, (char)c);
			}
			break;
		}
	}
	sb_putc(sb, '"');
}

static void sb_put_json_opt_str(str_buf *sb, const char *s) {
	if (s && s[0] != '\0') {
		sb_put_json_str(sb, s);
	} else {
		sb_puts(sb, "null");
	}
}

// ---- Inline <script> SHA-256 extraction ------------------------------------------------------

// Matches `/\ssrc\s*=/i` on the attribute slice (which starts with leading whitespace).
static int attrs_have_src(const char *attrs, size_t len) {
	for (size_t i = 0; i < len; i++) {
		if (!is_ascii_space((unsigned char)attrs[i])) continue;
		size_t j = i + 1u;
		if (j + 3u > len) continue;
		if (ascii_strncasecmp(attrs + j, "src", 3) != 0) continue;
		j += 3u;
		while (j < len && is_ascii_space((unsigned char)attrs[j])) j++;
		if (j < len && attrs[j] == '=') return 1;
	}
	return 0;
}

// Matches `/type\s*=\s*["']?application\/json/i` on the attribute slice.
static int attrs_is_json_type(const char *attrs, size_t len) {
	static const char k_app_json[] = "application/json";
	const size_t k_app_json_len = sizeof(k_app_json) - 1u;

	for (size_t i = 0; i + 4u <= len; i++) {
		if (ascii_strncasecmp(attrs + i, "type", 4) != 0) continue;
		size_t j = i + 4u;
		while (j < len && is_ascii_space((unsigned char)attrs[j])) j++;
		if (j >= len || attrs[j] != '=') continue;
		j++;
		while (j < len && is_ascii_space((unsigned char)attrs[j])) j++;
		if (j < len && (attrs[j] == '"' || attrs[j] == '\'')) j++;
		if (j + k_app_json_len <= len &&
		    ascii_strncasecmp(attrs + j, k_app_json, k_app_json_len) == 0) {
			return 1;
		}
	}
	return 0;
}

int holt_embed_script_hashes(const char *html, size_t html_len, holt_embed_hashes *out) {
	if (!out || (!html && html_len > 0)) return -1;
	memset(out, 0, sizeof(*out));
	if (html_len == 0) return 0;

	static const char k_open[] = "<script";
	static const char k_close[] = "</script>";
	const size_t open_len = sizeof(k_open) - 1u;
	const size_t close_len = sizeof(k_close) - 1u;

	size_t pos = 0;
	while (pos + open_len < html_len) {
		if (html[pos] != '<' || ascii_strncasecmp(html + pos, k_open, open_len) != 0) {
			pos++;
			continue;
		}
		size_t after_tag = pos + open_len;
		if (after_tag >= html_len) break;

		const char *attrs = "";
		size_t attrs_len = 0;
		size_t body_start = 0;

		if (html[after_tag] == '>') {
			body_start = after_tag + 1u;
		} else if (is_ascii_space((unsigned char)html[after_tag])) {
			size_t gt = after_tag + 1u;
			while (gt < html_len && html[gt] != '>') gt++;
			if (gt >= html_len) break;
			attrs = html + after_tag;
			attrs_len = gt - after_tag;
			body_start = gt + 1u;
		} else {
			pos = after_tag;
			continue;
		}

		// Find matching </script> (case-insensitive, lazy).
		size_t close_pos = html_len;
		for (size_t k = body_start; k + close_len <= html_len; k++) {
			if (html[k] == '<' && html[k + 1u] == '/' &&
			    ascii_strncasecmp(html + k, k_close, close_len) == 0) {
				close_pos = k;
				break;
			}
		}
		if (close_pos == html_len) break;

		size_t body_len = close_pos - body_start;
		pos = close_pos + close_len;

		if (body_len == 0 || attrs_have_src(attrs, attrs_len) ||
		    attrs_is_json_type(attrs, attrs_len)) {
			continue;
		}

		if (out->count >= HOLT_EMBED_MAX_SCRIPT_HASHES) {
			return -1;
		}

		uint8_t digest[HOLT_SHA256_LEN];
		holt_sha256((const uint8_t *)(html + body_start), body_len, digest);
		char b64[45];
		b64_encode_sha256(digest, b64);
		int n = snprintf(out->hashes[out->count], HOLT_EMBED_HASH_LEN, "'sha256-%s'", b64);
		if (n < 0 || (size_t)n >= HOLT_EMBED_HASH_LEN) return -1;
		out->count++;
	}

	return 0;
}

// ---- Strict Embed CSP ------------------------------------------------------------------------

static int is_valid_script_hash(const char *h) {
	if (!h) return 0;
	static const char k_prefix[] = "'sha256-";
	const size_t plen = sizeof(k_prefix) - 1u;
	size_t len = strlen(h);
	if (len != plen + 44u + 1u) return 0;
	if (memcmp(h, k_prefix, plen) != 0 || h[len - 1u] != '\'') return 0;
	for (size_t i = plen; i < len - 1u; i++) {
		unsigned char c = (unsigned char)h[i];
		int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		         (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
		if (!ok) return 0;
	}
	return 1;
}

int holt_embed_csp(const holt_embed_platform *platform, const holt_embed_hashes *hashes,
                   holt_embed_mode mode, char *out, size_t out_cap) {
	if (!platform || !out || out_cap == 0) return -1;
	if (mode != HOLT_EMBED_IFRAME && mode != HOLT_EMBED_PROXY) return -1;

	str_buf sb;
	sb_init(&sb, out, out_cap);

	// 1. frame-ancestors
	if (mode == HOLT_EMBED_PROXY) {
		sb_puts(&sb, "frame-ancestors 'self'");
	} else {
		if (!platform->allowed_origins || platform->allowed_origin_count == 0) return -1;
		sb_puts(&sb, "frame-ancestors");
		for (size_t i = 0; i < platform->allowed_origin_count; i++) {
			const char *origin = platform->allowed_origins[i];
			if (has_ctl_or_ws(origin)) return -1;
			sb_putc(&sb, ' ');
			sb_puts_lower(&sb, origin);
		}
	}

	// 2. default-src
	sb_puts(&sb, "; default-src 'self'");

	// 3. script-src: strictly 'self' plus validated 'sha256-...' hashes (never unsafe-inline/eval).
	sb_puts(&sb, "; script-src 'self'");
	if (hashes) {
		if (hashes->count > HOLT_EMBED_MAX_SCRIPT_HASHES) return -1;
		for (size_t i = 0; i < hashes->count; i++) {
			if (!is_valid_script_hash(hashes->hashes[i])) return -1;
			sb_putc(&sb, ' ');
			sb_puts(&sb, hashes->hashes[i]);
		}
	}

	// 4. style-src (HolyText ellipsis mode injects a <style> into its shadow root).
	sb_puts(&sb, "; style-src 'self' 'unsafe-inline'");

	// 5. img-src, connect-src, and chat-only directives.
	int chat = (mode == HOLT_EMBED_PROXY && platform->chat != 0);
	if (chat) {
		sb_puts(&sb, "; img-src https: data: blob:");
		sb_puts(&sb, "; connect-src 'self' https://api.klipy.com");
		sb_puts(&sb, "; media-src https: data: blob:");
		sb_puts(&sb, "; frame-src https:");
		sb_puts(&sb, "; font-src 'self' data:");
	} else {
		sb_puts(&sb, "; img-src https: data:");
		sb_puts(&sb, "; connect-src 'self'");
	}

	// 6. Hardened document restrictions.
	sb_puts(&sb, "; base-uri 'none'; form-action 'none'; object-src 'none'");

	if (sb.overflow) return -1;
	return (int)sb.len;
}

// ---- Origin matching & CORS ------------------------------------------------------------------

const holt_embed_platform *holt_embed_platform_for_origin(const holt_embed_platform *platforms,
                                                          size_t platform_count,
                                                          const char *origin) {
	if (!platforms || platform_count == 0 || !origin || origin[0] == '\0') return NULL;
	if (has_crlf(origin)) return NULL;

	for (size_t i = 0; i < platform_count; i++) {
		const holt_embed_platform *p = &platforms[i];
		if (!p->allowed_origins) continue;
		for (size_t j = 0; j < p->allowed_origin_count; j++) {
			if (p->allowed_origins[j] && ascii_strcasecmp(p->allowed_origins[j], origin) == 0) {
				return p;
			}
		}
	}
	return NULL;
}

const holt_embed_platform *holt_embed_cors_apply(const holt_embed_platform *platforms,
                                                 size_t platform_count,
                                                 const char *origin,
                                                 holt_http_resp *resp) {
	if (!resp) return NULL;
	const holt_embed_platform *p =
		holt_embed_platform_for_origin(platforms, platform_count, origin);
	if (!p) return NULL;

	size_t saved_count = resp->extra_header_count;
	if (holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", origin) != 0 ||
	    holt_http_resp_set_header(resp, "Access-Control-Allow-Methods",
	                              "GET, POST, OPTIONS") != 0 ||
	    holt_http_resp_set_header(resp, "Access-Control-Allow-Headers",
	                              "Authorization, Content-Type") != 0 ||
	    holt_http_resp_set_header(resp, "Access-Control-Max-Age", "600") != 0 ||
	    holt_http_resp_set_header(resp, "Vary", "Origin") != 0) {
		resp->extra_header_count = saved_count;
		return NULL;
	}
	return p;
}

// ---- Platform bootstrap JSON block -----------------------------------------------------------

int holt_embed_platform_block(const holt_embed_platform *platform, holt_embed_mode mode,
                              const char *home_guild, char *out, size_t out_cap) {
	if (!platform || !platform->id || !platform->name ||
	    !platform->links.account || !platform->links.settings || !out || out_cap == 0) {
		return -1;
	}
	if (mode != HOLT_EMBED_IFRAME && mode != HOLT_EMBED_PROXY) return -1;

	str_buf sb;
	sb_init(&sb, out, out_cap);

	sb_puts(&sb, "<script type=\"application/json\" id=\"holt-platform\">{");

	sb_puts(&sb, "\"id\":");
	sb_put_json_str(&sb, platform->id);

	sb_puts(&sb, ",\"name\":");
	sb_put_json_str(&sb, platform->name);

	sb_puts(&sb, ",\"mode\":");
	sb_put_json_str(&sb, mode == HOLT_EMBED_PROXY ? "proxy" : "iframe");

	sb_puts(&sb, ",\"origins\":[");
	for (size_t i = 0; i < platform->allowed_origin_count; i++) {
		if (!platform->allowed_origins || !platform->allowed_origins[i]) return -1;
		if (i > 0) sb_putc(&sb, ',');
		sb_put_json_str(&sb, platform->allowed_origins[i]);
	}
	sb_putc(&sb, ']');

	sb_puts(&sb, ",\"links\":{\"account\":");
	sb_put_json_str(&sb, platform->links.account);
	sb_puts(&sb, ",\"settings\":");
	sb_put_json_str(&sb, platform->links.settings);
	sb_puts(&sb, ",\"verifyEmail\":");
	sb_put_json_opt_str(&sb, platform->links.verify_email);
	sb_puts(&sb, ",\"signIn\":");
	sb_put_json_opt_str(&sb, platform->links.sign_in);
	sb_putc(&sb, '}');

	// tokenStorageKey is only emitted in proxy mode (never iframe).
	sb_puts(&sb, ",\"tokenStorageKey\":");
	if (mode == HOLT_EMBED_PROXY) {
		sb_put_json_opt_str(&sb, platform->token_storage_key);
	} else {
		sb_puts(&sb, "null");
	}

	int chat = (mode == HOLT_EMBED_PROXY && platform->chat != 0);
	sb_puts(&sb, ",\"chat\":");
	sb_puts(&sb, chat ? "true" : "false");

	sb_puts(&sb, ",\"homeGuild\":");
	sb_put_json_opt_str(&sb, home_guild);

	sb_puts(&sb, "}</script>");

	if (sb.overflow) return -1;
	return (int)sb.len;
}
