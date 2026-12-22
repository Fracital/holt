/*
 * src/c/filter_probe_drewcotech.c - DrewcoTech Horizon public URL check probe.
 *
 * Endpoint (verified live 2026-12-20):
 *   GET https://drewcotech.com/hrzn.php?url=<percent-encoded URL>
 *   Headers:
 *     Accept: application/json
 *
 * Authentication: none. The endpoint returns CORS * JSON directly:
 *   {"blocked":true,"category":"Adult content","code":"HRZN-POL-CAT","domain":"pornhub.com"}
 *   {"blocked":true,"category":"Social media","code":"HRZN-POL-CAT","domain":"discord.com"}
 *   {"blocked":true,"category":"Games","code":"HRZN-POL-CAT","domain":"poki.com"}
 *   {"blocked":true,"category":"Proxies & filter bypass","code":"HRZN-POL-CAT","domain":"croxyproxy.com"}
 *   {"blocked":false,"category":null,"code":null,"domain":"wikipedia.org","suggested":"reference"}
 *   {"blocked":false,"category":null,"code":null,"domain":"example.com","suggested":null}
 *
 * When no URL is supplied, it returns:
 *   {"blocked":false,"status":"ready","message":"No URL supplied"}
 * Because "domain" is absent in that case, the parser requires both a boolean
 * "blocked" field and a non-empty string "domain" field.
 */
#include "filter_probe_drewcotech.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define DT_CONNECT_TIMEOUT_MS 2000L
#define DT_HTTP_TIMEOUT_MS    4000L
#define DT_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

/* Skip JSON whitespace in [p, end). */
static const char *dt_skip_ws(const char *p, const char *end) {
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
		p++;
	}
	return p;
}

static int dt_hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

/*
 * Parse a JSON string starting at opening '"' into dst (if non-NULL).
 * Advances *pp past the closing '"'. Returns 0 on success, -1 on malformed input.
 */
static int dt_parse_json_string(const char **pp, const char *end, char *dst, size_t dst_cap) {
	const char *p = *pp;
	if (p >= end || *p != '"') return -1;
	p++;

	size_t out_len = 0;
	while (p < end) {
		char c = *p++;
		if (c == '"') {
			if (dst && dst_cap > 0) dst[out_len] = '\0';
			*pp = p;
			return 0;
		}
		if ((unsigned char)c < 0x20u) return -1;
		if (c == '\\') {
			if (p >= end) return -1;
			char esc = *p++;
			switch (esc) {
			case '"':  c = '"'; break;
			case '\\': c = '\\'; break;
			case '/':  c = '/'; break;
			case 'b':  c = '\b'; break;
			case 'f':  c = '\f'; break;
			case 'n':  c = '\n'; break;
			case 'r':  c = '\r'; break;
			case 't':  c = '\t'; break;
			case 'u': {
				if (end - p < 4) return -1;
				int h0 = dt_hex_val(p[0]);
				int h1 = dt_hex_val(p[1]);
				int h2 = dt_hex_val(p[2]);
				int h3 = dt_hex_val(p[3]);
				if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return -1;
				unsigned int cp = ((unsigned int)h0 << 12) | ((unsigned int)h1 << 8) |
				                  ((unsigned int)h2 << 4) | (unsigned int)h3;
				p += 4;
				if (cp < 0x80u) {
					c = (char)cp;
				} else {
					/* Emit '?' for non-ASCII BMP escapes to keep category text bounded. */
					c = '?';
				}
				break;
			}
			default:
				return -1;
			}
		}
		if (dst && dst_cap > 0 && out_len + 1u < dst_cap) {
			dst[out_len++] = c;
		}
	}
	return -1;
}

/* Skip any JSON value (object, array, string, number, bool, null) starting at *pp. */
static int dt_skip_json_value(const char **pp, const char *end, int depth) {
	if (depth > 32) return -1;
	const char *p = dt_skip_ws(*pp, end);
	if (p >= end) return -1;

	if (*p == '"') {
		if (dt_parse_json_string(&p, end, NULL, 0) != 0) return -1;
		*pp = p;
		return 0;
	}
	if (*p == '{') {
		p = dt_skip_ws(p + 1, end);
		if (p < end && *p == '}') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			p = dt_skip_ws(p, end);
			if (dt_parse_json_string(&p, end, NULL, 0) != 0) return -1;
			p = dt_skip_ws(p, end);
			if (p >= end || *p != ':') return -1;
			p++;
			if (dt_skip_json_value(&p, end, depth + 1) != 0) return -1;
			p = dt_skip_ws(p, end);
			if (p >= end) return -1;
			if (*p == '}') {
				*pp = p + 1;
				return 0;
			}
			if (*p != ',') return -1;
			p++;
		}
	}
	if (*p == '[') {
		p = dt_skip_ws(p + 1, end);
		if (p < end && *p == ']') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			if (dt_skip_json_value(&p, end, depth + 1) != 0) return -1;
			p = dt_skip_ws(p, end);
			if (p >= end) return -1;
			if (*p == ']') {
				*pp = p + 1;
				return 0;
			}
			if (*p != ',') return -1;
			p++;
		}
	}
	if (end - p >= 4 && memcmp(p, "true", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (end - p >= 5 && memcmp(p, "false", 5) == 0) {
		*pp = p + 5;
		return 0;
	}
	if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (*p == '-' || (*p >= '0' && *p <= '9')) {
		if (*p == '-') p++;
		if (p >= end || !isdigit((unsigned char)*p)) return -1;
		while (p < end && isdigit((unsigned char)*p)) p++;
		if (p < end && *p == '.') {
			p++;
			if (p >= end || !isdigit((unsigned char)*p)) return -1;
			while (p < end && isdigit((unsigned char)*p)) p++;
		}
		if (p < end && (*p == 'e' || *p == 'E')) {
			p++;
			if (p < end && (*p == '+' || *p == '-')) p++;
			if (p >= end || !isdigit((unsigned char)*p)) return -1;
			while (p < end && isdigit((unsigned char)*p)) p++;
		}
		*pp = p;
		return 0;
	}
	return -1;
}

/* Capitalize the first ASCII letter of each word without altering existing
 * uppercase letters (so acronyms and mixed-case brand names stay intact). */
static void dt_title_case(char *s) {
	if (!s) return;
	int cap_next = 1;
	for (unsigned char *p = (unsigned char *)s; *p; p++) {
		if (*p == ' ' || *p == '/' || *p == '-' || *p == '(') {
			cap_next = 1;
		} else if (cap_next) {
			if (*p >= 'a' && *p <= 'z') {
				*p = (unsigned char)(*p - 'a' + 'A');
			}
			cap_next = 0;
		}
	}
}

int holt_fp_drewcotech_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	const char *p = body;
	const char *end = body + len;

	p = dt_skip_ws(p, end);
	if (p >= end || *p != '{') return -1;
	p = dt_skip_ws(p + 1, end);

	int has_blocked = 0;
	int blocked = 0;
	char domain[128] = { 0 };
	char category[128] = { 0 };
	char suggested[128] = { 0 };
	char code[64] = { 0 };

	if (p < end && *p == '}') {
		return -1;
	}

	for (;;) {
		p = dt_skip_ws(p, end);
		char key[64] = { 0 };
		if (dt_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
		p = dt_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p = dt_skip_ws(p + 1, end);
		if (p >= end) return -1;

		if (strcmp(key, "blocked") == 0) {
			if (end - p >= 4 && memcmp(p, "true", 4) == 0) {
				has_blocked = 1;
				blocked = 1;
				p += 4;
			} else if (end - p >= 5 && memcmp(p, "false", 5) == 0) {
				has_blocked = 1;
				blocked = 0;
				p += 5;
			} else {
				return -1;
			}
		} else if (strcmp(key, "domain") == 0) {
			if (*p == '"') {
				if (dt_parse_json_string(&p, end, domain, sizeof(domain)) != 0) return -1;
			} else if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
				domain[0] = '\0';
				p += 4;
			} else {
				return -1;
			}
		} else if (strcmp(key, "category") == 0) {
			if (*p == '"') {
				if (dt_parse_json_string(&p, end, category, sizeof(category)) != 0) return -1;
			} else if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
				category[0] = '\0';
				p += 4;
			} else {
				return -1;
			}
		} else if (strcmp(key, "suggested") == 0) {
			if (*p == '"') {
				if (dt_parse_json_string(&p, end, suggested, sizeof(suggested)) != 0) return -1;
			} else if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
				suggested[0] = '\0';
				p += 4;
			} else {
				return -1;
			}
		} else if (strcmp(key, "code") == 0) {
			if (*p == '"') {
				if (dt_parse_json_string(&p, end, code, sizeof(code)) != 0) return -1;
			} else if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
				code[0] = '\0';
				p += 4;
			} else {
				return -1;
			}
		} else {
			if (dt_skip_json_value(&p, end, 0) != 0) return -1;
		}

		p = dt_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == '}') {
			p++;
			break;
		}
		if (*p != ',') return -1;
		p++;
	}

	p = dt_skip_ws(p, end);
	if (p != end) return -1;

	/* Require both a boolean "blocked" flag and a non-empty "domain" string
	 * so ready/error payloads (e.g. "No URL supplied") are never misread. */
	if (!has_blocked || !domain[0]) return -1;

	if (blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (category[0]) {
			dt_title_case(category);
			snprintf(out->category, sizeof(out->category), "%s", category);
		} else if (code[0]) {
			snprintf(out->category, sizeof(out->category), "%s", code);
		} else {
			snprintf(out->category, sizeof(out->category), "Blocked");
		}
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		if (category[0]) {
			dt_title_case(category);
			snprintf(out->category, sizeof(out->category), "%s", category);
		} else if (suggested[0]) {
			dt_title_case(suggested);
			snprintf(out->category, sizeof(out->category), "%s", suggested);
		} else {
			snprintf(out->category, sizeof(out->category), "Allowed");
		}
	}

	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct dt_resp_buf {
	char data[HOLT_DREWCOTECH_RESP_CAP];
	size_t len;
} dt_resp_buf;

static size_t dt_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	dt_resp_buf *rb = (dt_resp_buf *)userdata;
	if (!rb || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	size_t avail = (rb->len < sizeof(rb->data) - 1u) ? (sizeof(rb->data) - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

int holt_fp_drewcotech_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;

	if (!out) return -1;

	char target_buf[512];
	const char *target = NULL;
	if (canonical_url && canonical_url[0]) {
		target = canonical_url;
	} else if (host && host[0]) {
		int tn = snprintf(target_buf, sizeof(target_buf), "https://%s", host);
		if (tn <= 0 || (size_t)tn >= sizeof(target_buf)) return -1;
		target = target_buf;
	} else {
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char *enc_url = curl_easy_escape(curl, target, (int)strlen(target));
	if (!enc_url) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char req_url[1536];
	int un = snprintf(req_url, sizeof(req_url), "%s?url=%s", HOLT_DREWCOTECH_ENDPOINT, enc_url);
	curl_free(enc_url);
	if (un <= 0 || (size_t)un >= sizeof(req_url)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	dt_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, req_url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, DT_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, dt_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, DT_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, DT_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		return -1;
	}

	if (holt_fp_drewcotech_parse_response(rb.data, rb.len, out) != 0) {
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "drewcotech-hrzn");
	return 0;
}

int holt_fp_drewcotech_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = "drewcotech-hrzn",
		.auth = "none",
		.check = holt_fp_drewcotech_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DREWCOTECH_SLUG, &ops, NULL);
}

#else

int holt_fp_drewcotech_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	(void)out;
	return -1;
}

int holt_fp_drewcotech_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
