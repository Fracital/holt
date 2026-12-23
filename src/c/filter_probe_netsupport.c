/*
 * src/c/filter_probe_netsupport.c - NetSupport (classroom.cloud & NetSupport School) probe.
 *
 * Implements:
 *   1. classroom.cloud getInternetRestrictionsConfig HTTPS POST client + JSON evaluator
 *      (recovered from classroom.cloud Student mpkdoimpgkhjcicmhmlmgboelebflpla,
 *      js/modules/cicregistration.js).
 *   2. NetSupport School Student / DNA tutor-pushed web filter wire parser + evaluator
 *      (recovered from NetSupport School Student gcjpefhffmcgplgklffgbebganmhffje,
 *      js/models/Tab.js parseWebFilter / mustFilter).
 *
 * When HOLT_NETSUPPORT_ACCOUNT_ID or HOLT_NETSUPPORT_DEVICE_ID is absent or empty,
 * holt_fp_netsupport_register() returns 1 without registering a provider so holt
 * reports NetSupport as unconfigured until credentials are supplied.
 */
#include "filter_probe_netsupport.h"
#include "holt/filter_creds.h"
#include "holt/shm_region.h"
#include "filter_probe_urlguard.h"

#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define NS_CONNECT_TIMEOUT_MS 2000L
#define NS_HTTP_TIMEOUT_MS    5000L
#define NS_CACHE_TTL_MS       300000ULL
#define NS_USER_AGENT         "holt-netsupport/1.0"

static pthread_mutex_t g_ns_mu = PTHREAD_MUTEX_INITIALIZER;
static char *g_ns_cache_body = NULL;
static size_t g_ns_cache_len = 0;
static char g_ns_cache_key[512];
static uint64_t g_ns_cache_exp_ms = 0;

void holt_fp_netsupport_cache_free(void) {
	pthread_mutex_lock(&g_ns_mu);
	free(g_ns_cache_body);
	g_ns_cache_body = NULL;
	g_ns_cache_len = 0;
	g_ns_cache_key[0] = '\0';
	g_ns_cache_exp_ms = 0;
	pthread_mutex_unlock(&g_ns_mu);
}

int holt_fp_netsupport_is_configured(void) {
	const char *acct = holt_cred_get("HOLT_NETSUPPORT_ACCOUNT_ID");
	const char *dev = holt_cred_get("HOLT_NETSUPPORT_DEVICE_ID");
	return (acct && acct[0] && dev && dev[0]) ? 1 : 0;
}

static int ns_is_safe_slug(const char *s, size_t len) {
	if (!s || len == 0 || len > 63u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '-')) return 0;
	}
	if (s[0] == '-' || s[len - 1u] == '-') return 0;
	return 1;
}

static int ns_is_safe_hostport(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-' || c == ':')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[0] == ':' || s[len - 1u] == '.' || s[len - 1u] == '-' ||
	    s[len - 1u] == ':') {
		return 0;
	}
	return 1;
}

int holt_fp_netsupport_build_endpoint(const char *region, char *out, size_t cap) {
	if (!out || cap < 64u) return -1;

	if (!region || !region[0]) {
		region = HOLT_NETSUPPORT_DEFAULT_REGION;
	}

	if (strncasecmp(region, "http://", 7) == 0) {
		return -1;
	}

	int n;
	if (strncasecmp(region, "https://", 8) == 0) {
		const char *host = region + 8;
		size_t len = strlen(host);
		while (len > 0 && host[len - 1u] == '/') len--;
		if (!ns_is_safe_hostport(host, len)) return -1;
		n = snprintf(out, cap, "https://%.*s%s", (int)len, host, HOLT_NETSUPPORT_IR_PATH);
	} else if (strcasecmp(region, "nsclassroomapi") == 0) {
		n = snprintf(out, cap, "https://nsclassroomapi.azurewebsites.net%s",
		             HOLT_NETSUPPORT_IR_PATH);
	} else {
		size_t len = strlen(region);
		if (!ns_is_safe_slug(region, len)) return -1;
		n = snprintf(out, cap, "https://api-%.*s.classroom.cloud%s", (int)len, region,
		             HOLT_NETSUPPORT_IR_PATH);
	}

	if (n <= 0 || (size_t)n >= cap) return -1;
	if (!holt_fp_urlguard_check_https_url_impl(out)) return -1;
	return 0;
}

static void ns_copy_str(char *dst, size_t cap, const char *src) {
	if (!dst || cap == 0) return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	size_t n = strlen(src);
	if (n >= cap) n = cap - 1u;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

/* Strip leading http:// or https:// and lowercase into dst. */
static size_t ns_strip_scheme_lower(const char *url, char *dst, size_t cap) {
	if (!url || !dst || cap == 0) return 0;
	const char *p = url;
	if (strncasecmp(p, "https://", 8) == 0) {
		p += 8;
	} else if (strncasecmp(p, "http://", 7) == 0) {
		p += 7;
	}
	size_t n = 0;
	while (*p && n + 1u < cap) {
		dst[n++] = (char)tolower((unsigned char)*p);
		p++;
	}
	dst[n] = '\0';
	return n;
}

/* Case-insensitive substring search for needle in haystack (both NUL-terminated). */
static int ns_strcasestr_bool(const char *haystack, const char *needle) {
	if (!haystack || !needle || !needle[0]) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = haystack; *p; p++) {
		if (strncasecmp(p, needle, nlen) == 0) return 1;
	}
	return 0;
}

/* ---- Minimal bounded JSON helpers ---- */

static const char *ns_skip_ws(const char *p, const char *end) {
	while (p < end && isspace((unsigned char)*p)) p++;
	return p;
}

/* Skip a JSON string starting at opening '"'; returns pointer past closing '"', or NULL. */
static const char *ns_skip_json_string(const char *p, const char *end) {
	if (p >= end || *p != '"') return NULL;
	p++;
	while (p < end) {
		if (*p == '\\') {
			p++;
			if (p >= end) return NULL;
			p++;
			continue;
		}
		if (*p == '"') return p + 1;
		p++;
	}
	return NULL;
}

/* Decode a JSON string starting at opening '"' into dst. Returns pointer past closing '"', or NULL. */
static const char *ns_read_json_string(const char *p, const char *end, char *dst, size_t cap) {
	if (p >= end || *p != '"') return NULL;
	p++;
	size_t out_n = 0;
	while (p < end) {
		if (*p == '\\') {
			p++;
			if (p >= end) return NULL;
			char ch = *p;
			if (ch == 'n') ch = '\n';
			else if (ch == 'r') ch = '\r';
			else if (ch == 't') ch = '\t';
			if (dst && out_n + 1u < cap) dst[out_n++] = ch;
			p++;
			continue;
		}
		if (*p == '"') {
			if (dst && cap > 0) dst[out_n] = '\0';
			return p + 1;
		}
		if (dst && out_n + 1u < cap) dst[out_n++] = *p;
		p++;
	}
	return NULL;
}

/* Skip any JSON value; returns pointer after value or NULL on malformed input. */
static const char *ns_skip_json_value(const char *p, const char *end, int depth) {
	if (depth > 32) return NULL;
	p = ns_skip_ws(p, end);
	if (p >= end) return NULL;
	if (*p == '"') return ns_skip_json_string(p, end);
	if (*p == '{' || *p == '[') {
		char close_ch = (*p == '{') ? '}' : ']';
		p++;
		for (;;) {
			p = ns_skip_ws(p, end);
			if (p >= end) return NULL;
			if (*p == close_ch) return p + 1;
			if (close_ch == '}') {
				p = ns_skip_json_string(p, end);
				if (!p) return NULL;
				p = ns_skip_ws(p, end);
				if (p >= end || *p != ':') return NULL;
				p++;
			}
			p = ns_skip_json_value(p, end, depth + 1);
			if (!p) return NULL;
			p = ns_skip_ws(p, end);
			if (p >= end) return NULL;
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p == close_ch) return p + 1;
			return NULL;
		}
	}
	/* primitive: true, false, null, number */
	while (p < end && !isspace((unsigned char)*p) && *p != ',' && *p != '}' && *p != ']') p++;
	return p;
}

/* Find a top-level key in a JSON object [obj_start, obj_end). Returns pointer to value or NULL. */
static const char *ns_json_obj_get(const char *obj_start, const char *obj_end, const char *key) {
	const char *p = ns_skip_ws(obj_start, obj_end);
	if (p >= obj_end || *p != '{') return NULL;
	p++;
	for (;;) {
		p = ns_skip_ws(p, obj_end);
		if (p >= obj_end || *p == '}') return NULL;
		if (*p != '"') return NULL;
		char kbuf[64];
		const char *after_k = ns_read_json_string(p, obj_end, kbuf, sizeof(kbuf));
		if (!after_k) return NULL;
		p = ns_skip_ws(after_k, obj_end);
		if (p >= obj_end || *p != ':') return NULL;
		p = ns_skip_ws(p + 1, obj_end);
		if (p >= obj_end) return NULL;
		if (strcasecmp(kbuf, key) == 0) return p;
		p = ns_skip_json_value(p, obj_end, 0);
		if (!p) return NULL;
		p = ns_skip_ws(p, obj_end);
		if (p < obj_end && *p == ',') {
			p++;
			continue;
		}
		return NULL;
	}
}

/* Strip scheme and '*' from a classroom.cloud pattern into dst. */
static size_t ns_norm_cc_pattern(const char *pat, char *dst, size_t cap) {
	if (!pat || !dst || cap == 0) return 0;
	const char *p = pat;
	while (*p && isspace((unsigned char)*p)) p++;
	if (strncasecmp(p, "https://", 8) == 0) {
		p += 8;
	} else if (strncasecmp(p, "http://", 7) == 0) {
		p += 7;
	}
	size_t n = 0;
	while (*p && n + 1u < cap) {
		if (*p != '*') {
			dst[n++] = (char)tolower((unsigned char)*p);
		}
		p++;
	}
	while (n > 0 && isspace((unsigned char)dst[n - 1u])) n--;
	dst[n] = '\0';
	return n;
}

int holt_fp_netsupport_eval_ir_config(const char *body, size_t len, const char *target_url,
                                      holt_filter_result *out) {
	if (!body || len == 0 || !target_url || !target_url[0] || !out) return -1;

	/* NetSupport classroom.cloud returns WEB0001 (500 on non-32-byte AccountID) or
	 * INPUT_DATA_INVALID (400 on 32-byte invalid AccountID); treat both as explicit
	 * probe errors, never as a hit or allow. */
	if (ns_strcasestr_bool(body, "WEB0001")) {
		out->verdict = HOLT_VERDICT_ERROR;
		ns_copy_str(out->category, sizeof(out->category),
		            "Probe error: NetSupport WEB0001 (AccountID must be 32 bytes)");
		return -1;
	}
	if (ns_strcasestr_bool(body, "INPUT_DATA_INVALID")) {
		out->verdict = HOLT_VERDICT_ERROR;
		ns_copy_str(out->category, sizeof(out->category),
		            "Probe error: NetSupport INPUT_DATA_INVALID");
		return -1;
	}

	const char *end = body + len;
	const char *p = ns_skip_ws(body, end);
	if (p >= end || *p != '{') return -1;
	if (!ns_skip_json_value(p, end, 0)) return -1;

	/* Verify this is a getInternetRestrictionsConfig payload (not an error object). */
	const char *en_val = ns_json_obj_get(p, end, "internetRestrictionsEnabled");
	const char *ws_val = ns_json_obj_get(p, end, "websites");
	if (!en_val && !ws_val) return -1;

	/* Normalize target URL (strip scheme, lowercase). */
	char norm_target[1024];
	if (ns_strip_scheme_lower(target_url, norm_target, sizeof(norm_target)) == 0) return -1;

	/* If internetRestrictionsEnabled is explicitly false, restrictions are off. */
	if (en_val) {
		if ((size_t)(end - en_val) >= 5u && strncasecmp(en_val, "false", 5) == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			ns_copy_str(out->category, sizeof(out->category), "Internet Restrictions Disabled");
			return 0;
		}
		if ((size_t)(end - en_val) >= 7u && strncasecmp(en_val, "\"false\"", 7) == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			ns_copy_str(out->category, sizeof(out->category), "Internet Restrictions Disabled");
			return 0;
		}
	}

	/* Check whitelistedUrls (comma-separated string) first, matching cicregistration.js. */
	const char *wl_val = ns_json_obj_get(p, end, "whitelistedUrls");
	if (wl_val && *wl_val == '"') {
		char wl_buf[2048];
		if (ns_read_json_string(wl_val, end, wl_buf, sizeof(wl_buf)) && wl_buf[0]) {
			char *tok = wl_buf;
			while (tok && *tok) {
				char *comma = strchr(tok, ',');
				if (comma) *comma = '\0';
				char npat[256];
				if (ns_norm_cc_pattern(tok, npat, sizeof(npat)) > 0 &&
				    ns_strcasestr_bool(norm_target, npat)) {
					out->verdict = HOLT_VERDICT_ALLOW;
					ns_copy_str(out->category, sizeof(out->category), "Whitelisted");
					return 0;
				}
				tok = comma ? comma + 1 : NULL;
			}
		}
	}

	/* Scan websites array; longest websiteURL match wins (exact cicregistration.js order). */
	size_t best_raw_len = 0;
	char best_status[32];
	char best_name[64];
	best_status[0] = '\0';
	best_name[0] = '\0';

	if (ws_val) {
		if (*ws_val != '[') return -1;
		const char *cur = ws_val + 1;
		int closed = 0;
		while (cur < end) {
			cur = ns_skip_ws(cur, end);
			if (cur >= end) return -1;
			if (*cur == ']') {
				closed = 1;
				break;
			}
			if (*cur != '{') {
				cur = ns_skip_json_value(cur, end, 0);
				if (!cur) return -1;
			} else {
				const char *obj_end = ns_skip_json_value(cur, end, 0);
				if (!obj_end) return -1;

				const char *u_val = ns_json_obj_get(cur, obj_end, "websiteURL");
				const char *s_val = ns_json_obj_get(cur, obj_end, "status");
				const char *f_val = ns_json_obj_get(cur, obj_end, "friendlyName");

				char u_raw[256];
				char s_raw[32];
				char f_raw[64];
				u_raw[0] = '\0';
				s_raw[0] = '\0';
				f_raw[0] = '\0';

				if (u_val && *u_val == '"') {
					if (!ns_read_json_string(u_val, obj_end, u_raw, sizeof(u_raw))) return -1;
				}
				if (s_val && *s_val == '"') {
					if (!ns_read_json_string(s_val, obj_end, s_raw, sizeof(s_raw))) return -1;
				}
				if (f_val && *f_val == '"') {
					if (!ns_read_json_string(f_val, obj_end, f_raw, sizeof(f_raw))) return -1;
				}

				char npat[256];
				size_t raw_len = strlen(u_raw);
				if (ns_norm_cc_pattern(u_raw, npat, sizeof(npat)) > 0 &&
				    ns_strcasestr_bool(norm_target, npat)) {
					if (raw_len > best_raw_len) {
						best_raw_len = raw_len;
						ns_copy_str(best_status, sizeof(best_status), s_raw);
						ns_copy_str(best_name, sizeof(best_name), f_raw);
					}
				}
				cur = obj_end;
			}
			cur = ns_skip_ws(cur, end);
			if (cur >= end) return -1;
			if (*cur == ',') {
				cur++;
			} else if (*cur == ']') {
				closed = 1;
				break;
			} else {
				return -1;
			}
		}
		if (!closed) return -1;
	}

	if (best_status[0]) {
		if (strcasecmp(best_status, "Restricted") == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			ns_copy_str(out->category, sizeof(out->category),
			            best_name[0] ? best_name : "Restricted");
			return 0;
		}
		if (strcasecmp(best_status, "Approved") == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			ns_copy_str(out->category, sizeof(out->category),
			            best_name[0] ? best_name : "Approved");
			return 0;
		}
	}

	/* No explicit website match: check internetRestrictionsMode if present. */
	const char *mode_val = ns_json_obj_get(p, end, "internetRestrictionsMode");
	if (mode_val) {
		char mode_buf[64];
		mode_buf[0] = '\0';
		if (*mode_val == '"') {
			if (!ns_read_json_string(mode_val, end, mode_buf, sizeof(mode_buf))) return -1;
		} else {
			size_t mlen = 0;
			while (mode_val + mlen < end && mlen + 1u < sizeof(mode_buf) &&
			       !isspace((unsigned char)mode_val[mlen]) && mode_val[mlen] != ',' &&
			       mode_val[mlen] != '}') {
				mode_buf[mlen] = mode_val[mlen];
				mlen++;
			}
			mode_buf[mlen] = '\0';
		}
		if (ns_strcasestr_bool(mode_buf, "blockall") || strcasecmp(mode_buf, "3") == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			ns_copy_str(out->category, sizeof(out->category), "All Blocked");
			return 0;
		}
		if (ns_strcasestr_bool(mode_buf, "approved") || strcasecmp(mode_buf, "1") == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			ns_copy_str(out->category, sizeof(out->category), "Not Approved");
			return 0;
		}
	}

	out->verdict = HOLT_VERDICT_ALLOW;
	ns_copy_str(out->category, sizeof(out->category), "Unrestricted");
	return 0;
}

/* ---- NetSupport School Student / DNA parseWebFilter + mustFilter evaluator ---- */

/*
 * Mirrors d(url, rule) from NetSupport School Student js/models/Tab.js:
 *   rule format: "<domain>"[{allow_prefix}|[block_prefix]]...
 * Returns:
 *   -1: domain did not match
 *    1: domain matched, no sub-path rules
 *    0: sub-path rules present, none matched
 *    2: longest matching sub-path rule is a [block] rule
 *    3: longest matching sub-path rule is a {allow} rule
 */
static int ns_tab_submatch(const char *norm_url, const char *rule) {
	const char *q2 = strchr(rule + 1, '"');
	if (!q2 || q2 <= rule + 1) return -1;

	size_t dom_len = (size_t)(q2 - (rule + 1));
	char dom[256];
	if (dom_len >= sizeof(dom)) dom_len = sizeof(dom) - 1u;
	memcpy(dom, rule + 1, dom_len);
	dom[dom_len] = '\0';

	if (!strstr(norm_url, dom)) return -1;

	const char *slash = strchr(norm_url, '/');
	const char *path = slash ? slash : "";

	int best_score = 0;
	int has_sub = 0;
	const char *pos = q2 + 1;
	while (*pos == '{' || *pos == '[') {
		has_sub = 1;
		int sign = (*pos == '{') ? 1 : -1;
		char close_ch = (sign == 1) ? '}' : ']';
		const char *close_p = strchr(pos + 1, close_ch);
		if (!close_p) break;
		size_t plen = (size_t)(close_p - (pos + 1));
		if (plen > 0 && strncmp(path, pos + 1, plen) == 0) {
			int score = sign * (int)plen;
			int abs_s = score < 0 ? -score : score;
			int abs_b = best_score < 0 ? -best_score : best_score;
			if (abs_s > abs_b) best_score = score;
		}
		pos = close_p + 1;
	}

	if (!has_sub) return 1;
	if (best_score == 0) return 0;
	return best_score > 0 ? 3 : 2;
}

int holt_fp_netsupport_eval_webfilter(const char *payload, size_t len, const char *target_url,
                                      holt_filter_result *out) {
	if (!payload || len < 20u || !target_url || !target_url[0] || !out) return -1;

	/* Copy payload to NUL-terminated buffer for safe substring scans. */
	if (len > HOLT_NETSUPPORT_RESP_CAP) return -1;
	char *buf = (char *)malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, payload, len);
	buf[len] = '\0';

	const char *inc_hdr = strstr(buf, "include:\r\n");
	const char *exc_hdr = strstr(buf, "exclude:");
	if (!inc_hdr || !exc_hdr || exc_hdr < inc_hdr) {
		free(buf);
		return -1;
	}

	int webflag = (unsigned char)buf[0] - 80;
	const char *redir_hdr = strstr(buf, "redirect:\r\n");
	int is_approved_only = 0;
	if (redir_hdr && redir_hdr < inc_hdr) {
		const char *rstart = redir_hdr + 11;
		size_t rlen = (size_t)(inc_hdr - rstart);
		if (rlen > 0 && rlen < 512u) {
			char rbuf[512];
			memcpy(rbuf, rstart, rlen);
			rbuf[rlen] = '\0';
			if (ns_strcasestr_bool(rbuf, "Approved")) is_approved_only = 1;
		}
	}

	/* Normalize target URL and extract host. */
	char norm_url[1024];
	if (ns_strip_scheme_lower(target_url, norm_url, sizeof(norm_url)) == 0) {
		free(buf);
		return -1;
	}
	if (strncasecmp(target_url, "ftp://", 6) == 0 && (webflag & 1) != 0) {
		free(buf);
		out->verdict = HOLT_VERDICT_BLOCK;
		ns_copy_str(out->category, sizeof(out->category), "FTP Blocked");
		return 0;
	}

	char host[256];
	const char *slash = strchr(norm_url, '/');
	size_t hlen = slash ? (size_t)(slash - norm_url) : strlen(norm_url);
	if (hlen >= sizeof(host)) hlen = sizeof(host) - 1u;
	memcpy(host, norm_url, hlen);
	host[hlen] = '\0';

	/* Lowercase include and exclude sections in place. */
	for (char *q = (char *)inc_hdr; *q; q++) {
		*q = (char)tolower((unsigned char)*q);
	}

	/* 1. Check excludes first (exact Tab.mustFilter precedence). */
	const char *exc_body = exc_hdr + 8;
	if (exc_body[0] == '\r' && exc_body[1] == '\n') exc_body += 2;
	const char *line = exc_body;
	while (*line) {
		const char *eol = strstr(line, "\r\n");
		size_t llen = eol ? (size_t)(eol - line) : strlen(line);
		if (llen > 0 && llen < 512u) {
			char rule[512];
			memcpy(rule, line, llen);
			rule[llen] = '\0';
			if (strcmp(rule, "*") == 0) {
				free(buf);
				out->verdict = HOLT_VERDICT_BLOCK;
				ns_copy_str(out->category, sizeof(out->category), "All Blocked");
				return 0;
			}
			if (rule[0] == '"') {
				int m = ns_tab_submatch(norm_url, rule);
				if (m == 1 || m == 2) {
					free(buf);
					out->verdict = HOLT_VERDICT_BLOCK;
					ns_copy_str(out->category, sizeof(out->category), "Restricted");
					return 0;
				}
			} else if (strcmp(rule, host) == 0) {
				free(buf);
				out->verdict = HOLT_VERDICT_BLOCK;
				ns_copy_str(out->category, sizeof(out->category), "Restricted");
				return 0;
			}
		}
		if (!eol) break;
		line = eol + 2;
	}

	/* 2. Check includes (default blocked unless an include rule permits). */
	int allowed = 0;
	const char *inc_body = inc_hdr + 10;
	line = inc_body;
	while (line < exc_hdr) {
		const char *eol = strstr(line, "\r\n");
		if (!eol || eol > exc_hdr) eol = exc_hdr;
		size_t llen = (size_t)(eol - line);
		if (llen > 0 && llen < 512u) {
			char rule[512];
			memcpy(rule, line, llen);
			rule[llen] = '\0';
			if (strcmp(rule, "*") == 0) {
				allowed = 1;
			} else if (rule[0] == '"') {
				int m = ns_tab_submatch(norm_url, rule);
				if (m == 2 || m == 0) {
					free(buf);
					out->verdict = HOLT_VERDICT_BLOCK;
					ns_copy_str(out->category, sizeof(out->category), "Restricted");
					return 0;
				}
				if (m == 3 || m == 1) {
					allowed = 1;
				}
			} else if (strcmp(rule, host) == 0) {
				allowed = 1;
			}
		}
		if (eol >= exc_hdr) break;
		line = eol + 2;
	}

	free(buf);
	if (allowed) {
		out->verdict = HOLT_VERDICT_ALLOW;
		ns_copy_str(out->category, sizeof(out->category), "Approved");
	} else {
		out->verdict = HOLT_VERDICT_BLOCK;
		ns_copy_str(out->category, sizeof(out->category),
		            is_approved_only ? "Not Approved" : "Restricted");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

static uint64_t ns_now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

typedef struct {
	char *buf;
	size_t len;
	size_t cap;
} ns_buf;

static size_t ns_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	ns_buf *b = (ns_buf *)userdata;
	if (!b || !b->buf || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t n = size * nmemb;
	if (b->len >= b->cap - 1u || n > (b->cap - 1u) - b->len) return 0;
	memcpy(b->buf + b->len, ptr, n);
	b->len += n;
	b->buf[b->len] = '\0';
	return n;
}

static int ns_is_safe_json_val(const char *s) {
	if (!s || !s[0]) return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20u || c == '"' || c == '\\') return 0;
	}
	return 1;
}

static int ns_fetch_ir_config(const char *account_id, const char *device_id, const char *region,
                              char **out_body, size_t *out_len) {
	if (!ns_is_safe_json_val(account_id) || !ns_is_safe_json_val(device_id)) return -1;

	char endpoint[512];
	if (holt_fp_netsupport_build_endpoint(region, endpoint, sizeof(endpoint)) != 0) return -1;

	char cache_key[512];
	int kn = snprintf(cache_key, sizeof(cache_key), "%s|%s|%s", account_id, device_id, endpoint);
	if (kn <= 0 || (size_t)kn >= sizeof(cache_key)) return -1;

	uint64_t now = ns_now_ms();
	pthread_mutex_lock(&g_ns_mu);
	if (g_ns_cache_body && now < g_ns_cache_exp_ms && strcmp(g_ns_cache_key, cache_key) == 0) {
		char *dup = (char *)malloc(g_ns_cache_len + 1u);
		if (dup) {
			memcpy(dup, g_ns_cache_body, g_ns_cache_len + 1u);
			*out_body = dup;
			*out_len = g_ns_cache_len;
			pthread_mutex_unlock(&g_ns_mu);
			return 0;
		}
	}
	pthread_mutex_unlock(&g_ns_mu);

	char req_body[512];
	int rn = snprintf(req_body, sizeof(req_body), "{\"DeviceID\":\"%s\",\"AccountID\":\"%s\"}",
	                  device_id, account_id);
	if (rn <= 0 || (size_t)rn >= sizeof(req_body)) return -1;

	char *resp = (char *)malloc(HOLT_NETSUPPORT_RESP_CAP);
	if (!resp) return -1;
	resp[0] = '\0';

	CURL *c = curl_easy_init();
	if (!c) {
		free(resp);
		return -1;
	}

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");

	ns_buf nb = { resp, 0, HOLT_NETSUPPORT_RESP_CAP };
	curl_easy_setopt(c, CURLOPT_URL, endpoint);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(c, CURLOPT_POST, 1L);
	curl_easy_setopt(c, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)rn);
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_USERAGENT, NS_USER_AGENT);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, ns_write_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &nb);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, NS_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, NS_HTTP_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode cc = curl_easy_perform(c);
	long status = 0;
	if (cc == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);

	if (cc != CURLE_OK || status != 200L || nb.len == 0 ||
	    ns_strcasestr_bool(resp, "WEB0001") ||
	    ns_strcasestr_bool(resp, "INPUT_DATA_INVALID")) {
		free(resp);
		return -1;
	}

	pthread_mutex_lock(&g_ns_mu);
	free(g_ns_cache_body);
	g_ns_cache_body = (char *)malloc(nb.len + 1u);
	if (g_ns_cache_body) {
		memcpy(g_ns_cache_body, resp, nb.len + 1u);
		g_ns_cache_len = nb.len;
		ns_copy_str(g_ns_cache_key, sizeof(g_ns_cache_key), cache_key);
		g_ns_cache_exp_ms = ns_now_ms() + NS_CACHE_TTL_MS;
	} else {
		g_ns_cache_len = 0;
		g_ns_cache_exp_ms = 0;
	}
	pthread_mutex_unlock(&g_ns_mu);

	*out_body = resp;
	*out_len = nb.len;
	return 0;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_netsupport_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!out) return -1;

	const char *target = (canonical_url && canonical_url[0]) ? canonical_url : host;
	if (!target || !target[0]) return -1;

	const char *acct = holt_cred_get("HOLT_NETSUPPORT_ACCOUNT_ID");
	const char *dev = holt_cred_get("HOLT_NETSUPPORT_DEVICE_ID");
	const char *region = holt_cred_get("HOLT_NETSUPPORT_REGION");
	if (!acct || !acct[0] || !dev || !dev[0]) return -1;

#ifdef HOLT_HAVE_CURL
	char *body = NULL;
	size_t blen = 0;
	if (ns_fetch_ir_config(acct, dev, region, &body, &blen) != 0) return -1;
	int rc = holt_fp_netsupport_eval_ir_config(body, blen, target, out);
	free(body);
	return rc;
#else
	(void)region;
	return -1;
#endif
}

int holt_fp_netsupport_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!holt_fp_netsupport_is_configured()) return 1;
#ifdef HOLT_HAVE_CURL
	holt_filter_provider_ops ops = {
		.name = "netsupport-ir-api",
		.auth = "env",
		.check = holt_fp_netsupport_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_NETSUPPORT_SLUG, &ops, NULL);
#else
	return 1;
#endif
}

/* ---- NetSupport CTIRU Offline Blocklist (Data/ctiru.txt) ------------------------------------- */

typedef struct {
	char **slots;
	size_t cap;
	size_t count;
} ns_str_set;

/* State: 0 = uninitialized, 1 = loaded, -1 = missing/unreadable, -2 = malformed. */
static pthread_mutex_t g_ctiru_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_ctiru_state = 0;
static ns_str_set g_ctiru_hosts = { NULL, 0, 0 };
static ns_str_set g_ctiru_urls = { NULL, 0, 0 };
static uint64_t *g_ctiru_host_hashes = NULL;
static size_t g_ctiru_host_hash_count = 0;
static uint64_t *g_ctiru_url_hashes = NULL;
static size_t g_ctiru_url_hash_count = 0;
static char g_ctiru_missing_path[512];

static uint64_t ns_fnv1a(const char *s) {
	uint64_t h = 1469598103934665603ULL;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint64_t)*p;
		h *= 1099511628211ULL;
	}
	return h;
}

static int ns_str_set_init(ns_str_set *set, size_t cap) {
	set->slots = (char **)calloc(cap, sizeof(char *));
	if (!set->slots) return -1;
	set->cap = cap;
	set->count = 0;
	return 0;
}

static void ns_str_set_free(ns_str_set *set) {
	if (!set) return;
	if (set->slots) {
		for (size_t i = 0; i < set->cap; i++) {
			free(set->slots[i]);
		}
		free(set->slots);
	}
	set->slots = NULL;
	set->cap = 0;
	set->count = 0;
}

static int ns_str_set_grow(ns_str_set *set) {
	size_t new_cap = set->cap * 2u;
	char **ns = (char **)calloc(new_cap, sizeof(char *));
	if (!ns) return -1;
	for (size_t i = 0; i < set->cap; i++) {
		if (!set->slots[i]) continue;
		size_t j = (size_t)(ns_fnv1a(set->slots[i]) & (new_cap - 1u));
		while (ns[j]) j = (j + 1u) & (new_cap - 1u);
		ns[j] = set->slots[i];
	}
	free(set->slots);
	set->slots = ns;
	set->cap = new_cap;
	return 0;
}

static int ns_str_set_add(ns_str_set *set, const char *s, size_t len) {
	if (!s || len == 0) return 0;
	if ((set->count + 1u) * 10u >= set->cap * 7u) {
		if (ns_str_set_grow(set) != 0) return -1;
	}
	char *copy = (char *)malloc(len + 1u);
	if (!copy) return -1;
	for (size_t k = 0; k < len; k++) {
		copy[k] = (char)tolower((unsigned char)s[k]);
	}
	copy[len] = '\0';
	size_t i = (size_t)(ns_fnv1a(copy) & (set->cap - 1u));
	while (set->slots[i]) {
		if (strcmp(set->slots[i], copy) == 0) {
			free(copy);
			return 0;
		}
		i = (i + 1u) & (set->cap - 1u);
	}
	set->slots[i] = copy;
	set->count++;
	return 1;
}

static int ns_str_set_has(const ns_str_set *set, const char *s) {
	if (!set->slots || set->count == 0 || !s || !s[0]) return 0;
	size_t i = (size_t)(ns_fnv1a(s) & (set->cap - 1u));
	size_t probes = 0;
	while (set->slots[i]) {
		if (strcmp(set->slots[i], s) == 0) return 1;
		i = (i + 1u) & (set->cap - 1u);
		if (++probes > set->cap) return 0;
	}
	return 0;
}

static int ns_ctiru_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (host[0] == '.' || host[0] == '-' || host[n - 1u] == '.' || host[n - 1u] == '-') return 0;
	return 1;
}

/* Decode UTF-16LE (with FF FE BOM) or UTF-8 (with optional EF BB BF BOM) into a NUL-terminated
 * UTF-8 buffer. Returns 0 on success, -2 on malformed encoding (e.g. odd byte length in UTF-16LE). */
static int ns_ctiru_decode_bytes(const uint8_t *raw, size_t raw_len, char **out_buf, size_t *out_len) {
	if (raw_len >= 2u && raw[0] == 0xFFu && raw[1] == 0xFEu) {
		if ((raw_len & 1u) != 0) return -2;
		size_t units = (raw_len - 2u) / 2u;
		char *dst = (char *)malloc(units * 3u + 1u);
		if (!dst) return -1;
		size_t oi = 0;
		for (size_t i = 0; i < units; i++) {
			uint16_t u = (uint16_t)raw[2u + i * 2u] | ((uint16_t)raw[2u + i * 2u + 1u] << 8);
			if (u == 0) {
				free(dst);
				return -2;
			}
			if (u < 0x80u) {
				dst[oi++] = (char)u;
			} else if (u < 0x800u) {
				dst[oi++] = (char)(0xC0u | (u >> 6));
				dst[oi++] = (char)(0x80u | (u & 0x3Fu));
			} else {
				dst[oi++] = (char)(0xE0u | (u >> 12));
				dst[oi++] = (char)(0x80u | ((u >> 6) & 0x3Fu));
				dst[oi++] = (char)(0x80u | (u & 0x3Fu));
			}
		}
		dst[oi] = '\0';
		*out_buf = dst;
		*out_len = oi;
		return 0;
	}

	size_t skip = 0;
	if (raw_len >= 3u && raw[0] == 0xEFu && raw[1] == 0xBBu && raw[2] == 0xBFu) {
		skip = 3u;
	}
	size_t n = raw_len - skip;
	for (size_t i = 0; i < n; i++) {
		if (raw[skip + i] == 0) return -2;
	}
	char *dst = (char *)malloc(n + 1u);
	if (!dst) return -1;
	memcpy(dst, raw + skip, n);
	dst[n] = '\0';
	*out_buf = dst;
	*out_len = n;
	return 0;
}

/* Returns 0 on success, -1 if file missing/unreadable, -2 if malformed. */
static int ns_ctiru_load_file(const char *path) {
	FILE *fp = fopen(path, "rb");
	if (!fp) return -1;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -2;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 64L * 1024L * 1024L) {
		fclose(fp);
		return -2;
	}
	rewind(fp);
	uint8_t *raw = (uint8_t *)malloc((size_t)sz);
	if (!raw) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(raw, 1u, (size_t)sz, fp);
	fclose(fp);
	if (got != (size_t)sz) {
		free(raw);
		return -2;
	}

	char *text = NULL;
	size_t tlen = 0;
	int drc = ns_ctiru_decode_bytes(raw, got, &text, &tlen);
	free(raw);
	if (drc != 0) return drc;

	ns_str_set tmp_hosts = { NULL, 0, 0 };
	ns_str_set tmp_urls = { NULL, 0, 0 };
	if (ns_str_set_init(&tmp_hosts, 256u) != 0 || ns_str_set_init(&tmp_urls, 2048u) != 0) {
		ns_str_set_free(&tmp_hosts);
		ns_str_set_free(&tmp_urls);
		free(text);
		return -1;
	}

	const char *p = text;
	const char *end = text + tlen;
	int first_nonempty = 1;
	size_t entries = 0;

	while (p < end) {
		const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
		const char *line_end = eol ? eol : end;
		const char *s = p;
		const char *e = line_end;
		while (e > s && (e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t')) e--;
		while (s < e && (*s == ' ' || *s == '\t')) s++;

		size_t llen = (size_t)(e - s);
		if (llen > 0) {
			/* NetSupport Data/ctiru.txt starts with the header line "URL/keyword". */
			if (first_nonempty) {
				first_nonempty = 0;
				if (llen == 11u && strncasecmp(s, "URL/keyword", 11u) == 0) {
					if (!eol) break;
					p = eol + 1;
					continue;
				}
			}
			/* Strip CSV double-quotes on entries containing commas. */
			if (llen >= 2u && s[0] == '"' && e[-1] == '"') {
				s++;
				e--;
				llen -= 2u;
			}
			const char *after_scheme = NULL;
			if (llen > 7u && strncasecmp(s, "http://", 7u) == 0) {
				after_scheme = s + 7u;
			} else if (llen > 8u && strncasecmp(s, "https://", 8u) == 0) {
				after_scheme = s + 8u;
			} else {
				ns_str_set_free(&tmp_hosts);
				ns_str_set_free(&tmp_urls);
				free(text);
				return -2;
			}

			size_t rest_len = (size_t)(e - after_scheme);
			if (rest_len == 0) {
				ns_str_set_free(&tmp_hosts);
				ns_str_set_free(&tmp_urls);
				free(text);
				return -2;
			}

			/* Split host from path/query/fragment so host-only entries match the domain
			 * while path-specific entries do not false-block shared platforms. */
			size_t hlen = 0;
			while (hlen < rest_len && after_scheme[hlen] != '/' &&
			       after_scheme[hlen] != '?' && after_scheme[hlen] != '#') {
				hlen++;
			}
			if (hlen == 0 || hlen > 253u) {
				ns_str_set_free(&tmp_hosts);
				ns_str_set_free(&tmp_urls);
				free(text);
				return -2;
			}

			/* Strip optional :port from host portion when checking host-only entries. */
			size_t host_noport = hlen;
			for (size_t k = 0; k < hlen; k++) {
				if (after_scheme[k] == ':') {
					host_noport = k;
					break;
				}
			}
			if (host_noport == 0) {
				ns_str_set_free(&tmp_hosts);
				ns_str_set_free(&tmp_urls);
				free(text);
				return -2;
			}

			int is_host_only = (hlen == rest_len) ||
			                   (hlen + 1u == rest_len && after_scheme[hlen] == '/');
			if (is_host_only) {
				if (ns_str_set_add(&tmp_hosts, after_scheme, host_noport) < 0) {
					ns_str_set_free(&tmp_hosts);
					ns_str_set_free(&tmp_urls);
					free(text);
					return -1;
				}
			} else {
				size_t ulen = rest_len;
				if (ulen > 1u && after_scheme[ulen - 1u] == '/') ulen--;
				if (ns_str_set_add(&tmp_urls, after_scheme, ulen) < 0) {
					ns_str_set_free(&tmp_hosts);
					ns_str_set_free(&tmp_urls);
					free(text);
					return -1;
				}
			}
			entries++;
		}
		if (!eol) break;
		p = eol + 1;
	}

	free(text);
	if (entries == 0) {
		ns_str_set_free(&tmp_hosts);
		ns_str_set_free(&tmp_urls);
		return -2;
	}

	ns_str_set_free(&g_ctiru_hosts);
	ns_str_set_free(&g_ctiru_urls);
	g_ctiru_hosts = tmp_hosts;
	g_ctiru_urls = tmp_urls;
	return 0;
}

/* Compact SHM blob ("HFL2"): 24-byte header + sorted 64-bit FNV-1a host hashes + sorted
 * 64-bit FNV-1a URL hashes. For edge ctiru.txt (94 hosts + 10,257 URLs), total size is
 * 24 + 10,351 * 8 = 82,832 bytes, fitting inside HOLT_SHM_FLIST_MAX_BYTES (98,304 bytes)
 * with zero truncation and hydrating in a single memcpy without UTF-16LE disk parsing. */
#define NS_SHM_MAGIC 0x48464C32U /* "HFL2" */
#define NS_SHM_VERSION 2U

typedef struct {
	uint32_t magic;
	uint32_t version;
	uint64_t path_hash;
	uint32_t host_count;
	uint32_t url_count;
} ns_shm_hdr;

static int ns_u64_cmp(const void *a, const void *b) {
	uint64_t ua = *(const uint64_t *)a;
	uint64_t ub = *(const uint64_t *)b;
	return (ua < ub) ? -1 : (ua > ub ? 1 : 0);
}

static int ns_hash_vec_has(const uint64_t *vec, size_t count, const char *s) {
	if (!vec || count == 0 || !s || !s[0]) return 0;
	uint64_t key = ns_fnv1a(s);
	size_t lo = 0, hi = count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (vec[mid] < key) {
			lo = mid + 1u;
		} else if (vec[mid] > key) {
			hi = mid;
		} else {
			return 1;
		}
	}
	return 0;
}

static int ns_ctiru_publish_shm(const char *path_key) {
	holt_shm_region *arena = holt_shm_get_active_filter_arena();
	if (!arena || !path_key) return 0;

	size_t hc = g_ctiru_hosts.count;
	size_t uc = g_ctiru_urls.count;
	size_t need = sizeof(ns_shm_hdr) + (hc + uc) * sizeof(uint64_t);
	if (need > HOLT_SHM_FLIST_MAX_BYTES) {
		/* Never truncate: fall back to non-hydrating HFLM1 metadata so reloads read disk. */
		char meta[256];
		int n = snprintf(meta, sizeof(meta), "HFLM1|netsupport_ctiru|%zu|%zu|%s",
		                 hc, uc, path_key);
		if (n > 0 && (size_t)n < sizeof(meta)) {
			return holt_shm_filter_list_put(arena, "netsupport_ctiru",
			                                (const uint8_t *)meta, (size_t)n);
		}
		return 0;
	}

	uint8_t *buf = (uint8_t *)malloc(need);
	if (!buf) return -1;
	uint64_t *hvec = (uint64_t *)(buf + sizeof(ns_shm_hdr));
	size_t hi = 0;
	for (size_t i = 0; i < g_ctiru_hosts.cap && hi < hc; i++) {
		if (g_ctiru_hosts.slots[i]) hvec[hi++] = ns_fnv1a(g_ctiru_hosts.slots[i]);
	}
	if (hi > 1u) qsort(hvec, hi, sizeof(uint64_t), ns_u64_cmp);

	uint64_t *uvec = hvec + hi;
	size_t ui = 0;
	for (size_t i = 0; i < g_ctiru_urls.cap && ui < uc; i++) {
		if (g_ctiru_urls.slots[i]) uvec[ui++] = ns_fnv1a(g_ctiru_urls.slots[i]);
	}
	if (ui > 1u) qsort(uvec, ui, sizeof(uint64_t), ns_u64_cmp);

	ns_shm_hdr hdr;
	hdr.magic = NS_SHM_MAGIC;
	hdr.version = NS_SHM_VERSION;
	hdr.path_hash = ns_fnv1a(path_key);
	hdr.host_count = (uint32_t)hi;
	hdr.url_count = (uint32_t)ui;
	memcpy(buf, &hdr, sizeof(hdr));
	size_t total = sizeof(ns_shm_hdr) + (hi + ui) * sizeof(uint64_t);
	int rc = holt_shm_filter_list_put(arena, "netsupport_ctiru", buf, total);
	free(buf);
	return rc;
}

static int ns_ctiru_try_load_shm(const char *path_key) {
	holt_shm_region *arena = holt_shm_get_active_filter_arena();
	if (!arena || !path_key) return 0;
	uint8_t *buf = (uint8_t *)malloc(HOLT_SHM_FLIST_MAX_BYTES);
	if (!buf) return 0;
	size_t len = 0;
	int hit = holt_shm_filter_list_get(arena, "netsupport_ctiru", buf, HOLT_SHM_FLIST_MAX_BYTES, &len);
	if (hit != 1 || len < sizeof(ns_shm_hdr)) {
		free(buf);
		return 0;
	}
	ns_shm_hdr hdr;
	memcpy(&hdr, buf, sizeof(hdr));
	size_t expect = sizeof(ns_shm_hdr) + ((size_t)hdr.host_count + (size_t)hdr.url_count) * sizeof(uint64_t);
	if (hdr.magic != NS_SHM_MAGIC || hdr.version != NS_SHM_VERSION ||
	    hdr.path_hash != ns_fnv1a(path_key) || expect != len ||
	    (hdr.host_count == 0 && hdr.url_count == 0)) {
		free(buf);
		return 0;
	}
	uint64_t *nh = NULL;
	uint64_t *nu = NULL;
	if (hdr.host_count > 0) {
		nh = (uint64_t *)malloc((size_t)hdr.host_count * sizeof(uint64_t));
		if (!nh) {
			free(buf);
			return 0;
		}
		memcpy(nh, buf + sizeof(ns_shm_hdr), (size_t)hdr.host_count * sizeof(uint64_t));
	}
	if (hdr.url_count > 0) {
		nu = (uint64_t *)malloc((size_t)hdr.url_count * sizeof(uint64_t));
		if (!nu) {
			free(nh);
			free(buf);
			return 0;
		}
		memcpy(nu, buf + sizeof(ns_shm_hdr) + (size_t)hdr.host_count * sizeof(uint64_t),
		       (size_t)hdr.url_count * sizeof(uint64_t));
	}
	free(buf);
	ns_str_set_free(&g_ctiru_hosts);
	ns_str_set_free(&g_ctiru_urls);
	free(g_ctiru_host_hashes);
	free(g_ctiru_url_hashes);
	g_ctiru_host_hashes = nh;
	g_ctiru_host_hash_count = (size_t)hdr.host_count;
	g_ctiru_url_hashes = nu;
	g_ctiru_url_hash_count = (size_t)hdr.url_count;
	return 1;
}

static int ns_ctiru_ensure_loaded(void) {
	int st = atomic_load_explicit(&g_ctiru_state, memory_order_acquire);
	if (st != 0) return st;

	pthread_mutex_lock(&g_ctiru_mu);
	st = atomic_load_explicit(&g_ctiru_state, memory_order_relaxed);
	if (st != 0) {
		pthread_mutex_unlock(&g_ctiru_mu);
		return st;
	}

	g_ctiru_missing_path[0] = '\0';
	const char *env = holt_cred_get(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
	const char *shm_key = (env && env[0]) ? env : HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH;
	if (ns_ctiru_try_load_shm(shm_key) == 1) {
		atomic_store_explicit(&g_ctiru_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_ctiru_mu);
		return 1;
	}
	if (env && env[0]) {
		/* Do not fall back silently when the operator configured an explicit path. */
		int rc = ns_ctiru_load_file(env);
		if (rc == 0) {
			(void)ns_ctiru_publish_shm(shm_key);
			atomic_store_explicit(&g_ctiru_state, 1, memory_order_release);
			pthread_mutex_unlock(&g_ctiru_mu);
			return 1;
		}
		snprintf(g_ctiru_missing_path, sizeof(g_ctiru_missing_path), "%s", env);
		atomic_store_explicit(&g_ctiru_state, rc, memory_order_release);
		pthread_mutex_unlock(&g_ctiru_mu);
		return rc;
	}

	int rc = ns_ctiru_load_file(HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH);
	if (rc == 0) {
		(void)ns_ctiru_publish_shm(shm_key);
		atomic_store_explicit(&g_ctiru_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_ctiru_mu);
		return 1;
	}
	if (rc == -2) {
		snprintf(g_ctiru_missing_path, sizeof(g_ctiru_missing_path), "%s",
		         HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH);
		atomic_store_explicit(&g_ctiru_state, -2, memory_order_release);
		pthread_mutex_unlock(&g_ctiru_mu);
		return -2;
	}

	rc = ns_ctiru_load_file(HOLT_NETSUPPORT_CTIRU_STAGING_PATH);
	if (rc == 0) {
		atomic_store_explicit(&g_ctiru_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_ctiru_mu);
		return 1;
	}

	snprintf(g_ctiru_missing_path, sizeof(g_ctiru_missing_path), "%s",
	         rc == -2 ? HOLT_NETSUPPORT_CTIRU_STAGING_PATH : HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH);
	atomic_store_explicit(&g_ctiru_state, rc, memory_order_release);
	pthread_mutex_unlock(&g_ctiru_mu);
	return rc;
}

void holt_fp_netsupport_ctiru_reset(void) {
	pthread_mutex_lock(&g_ctiru_mu);
	ns_str_set_free(&g_ctiru_hosts);
	ns_str_set_free(&g_ctiru_urls);
	free(g_ctiru_host_hashes);
	free(g_ctiru_url_hashes);
	g_ctiru_host_hashes = NULL;
	g_ctiru_host_hash_count = 0;
	g_ctiru_url_hashes = NULL;
	g_ctiru_url_hash_count = 0;
	g_ctiru_missing_path[0] = '\0';
	atomic_store_explicit(&g_ctiru_state, 0, memory_order_release);
	pthread_mutex_unlock(&g_ctiru_mu);
}

int holt_fp_netsupport_ctiru_missing_path(char *out, size_t cap) {
	if (!out || cap == 0) return -1;
	pthread_mutex_lock(&g_ctiru_mu);
	snprintf(out, cap, "%s", g_ctiru_missing_path);
	pthread_mutex_unlock(&g_ctiru_mu);
	return 0;
}

int holt_fp_netsupport_ctiru_lookup(const char *canonical_url, const char *host) {
	if ((!canonical_url || !canonical_url[0]) && (!host || !host[0])) return -1;
	if (ns_ctiru_ensure_loaded() != 1) return -1;

	/* 1. Check host-only entries against exact host and parent-domain suffixes. */
	if (host && host[0]) {
		char norm_h[256];
		size_t hlen = strlen(host);
		if (hlen >= sizeof(norm_h)) hlen = sizeof(norm_h) - 1u;
		size_t o = 0;
		for (size_t i = 0; i < hlen; i++) {
			char c = (char)tolower((unsigned char)host[i]);
			if (c == ':' || c == '/' || c == '?' || c == '#') break;
			norm_h[o++] = c;
		}
		while (o > 0 && norm_h[o - 1u] == '.') o--;
		norm_h[o] = '\0';
		for (size_t start = 0; start < o; start++) {
			if (start > 0 && norm_h[start - 1u] != '.') continue;
			const char *cand = norm_h + start;
			if (!strchr(cand, '.')) break;
			if (ns_str_set_has(&g_ctiru_hosts, cand) ||
			    ns_hash_vec_has(g_ctiru_host_hashes, g_ctiru_host_hash_count, cand)) return 1;
		}
	}

	/* 2. Check path-specific entries against scheme-stripped canonical_url. */
	const char *target = (canonical_url && canonical_url[0]) ? canonical_url : host;
	if (target && target[0]) {
		char norm_u[1024];
		size_t ulen = ns_strip_scheme_lower(target, norm_u, sizeof(norm_u));
		if (ulen > 1u && norm_u[ulen - 1u] == '/') {
			norm_u[--ulen] = '\0';
		}
		if (ulen > 0 && (ns_str_set_has(&g_ctiru_urls, norm_u) ||
		                 ns_hash_vec_has(g_ctiru_url_hashes, g_ctiru_url_hash_count, norm_u))) return 1;
	}
	return 0;
}

int holt_fp_netsupport_ctiru_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                         const char *canonical_url, const char *host,
                                         holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !ns_ctiru_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_NETSUPPORT_CTIRU_SOURCE);

	int st = ns_ctiru_ensure_loaded();
	if (st != 1) {
		char missing[512] = { 0 };
		holt_fp_netsupport_ctiru_missing_path(missing, sizeof(missing));
		const char *looked = missing[0] ? missing : HOLT_NETSUPPORT_CTIRU_DEFAULT_PATH;
		out->verdict = HOLT_VERDICT_ERROR;
		if (st == -2) {
			snprintf(out->category, sizeof(out->category),
			         "NetSupport CTIRU List malformed (%.85s)", looked);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "NetSupport CTIRU List not found (looked in %.75s)", looked);
		}
		return 0;
	}

	int hit = holt_fp_netsupport_ctiru_lookup(canonical_url, host);
	if (hit < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "NetSupport CTIRU List lookup failed");
		return 0;
	}
	if (hit == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_NETSUPPORT_CTIRU_BLOCK_LABEL);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_NETSUPPORT_CTIRU_ALLOW_LABEL);
	}
	return 0;
}

int holt_fp_netsupport_ctiru_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_NETSUPPORT_CTIRU_SOURCE,
		.auth = "none",
		.check = holt_fp_netsupport_ctiru_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_NETSUPPORT_CTIRU_SLUG, &ops, NULL);
}
