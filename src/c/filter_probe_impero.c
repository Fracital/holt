/*
 * src/c/filter_probe_impero.c - Impero Backdrop MV3 classroom filter probe.
 *
 * Implements:
 *   - Pure C11 parsers for Backdrop cluster discovery, session login, and
 *     WebSocket "twin_desired" policy payloads (blockList, allowList, disableWeb).
 *   - Exact Impero Backdrop MV3 Browser._evaluateUrl / _matchList URL evaluation.
 *   - Credential-gated live Backdrop client (cluster discovery, manual or
 *     automatic_login with SHA-256 challenge-response, and WebSocket hub connect)
 *     plus optional static twin evaluation via HOLT_IMPERO_TWIN_JSON.
 *
 * When no Impero environment variables are set, holt_fp_impero_register()
 * returns 1 without registering a provider so holt reports Impero as unconfigured.
 */
#include "filter_probe_impero.h"
#include "holt/filter_creds.h"
#include "filter_probe_urlguard.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define IMPERO_CONNECT_TIMEOUT_MS 2000L
#define IMPERO_HTTP_TIMEOUT_MS    5000L
#define IMPERO_WS_TIMEOUT_MS      2500L
#define IMPERO_WS_POLL_NS         5000000L /* 5 ms */
#define IMPERO_TWIN_TTL_MS        60000u
#define IMPERO_DEFAULT_DEVICE_ID  "00000000-0000-4000-8000-000000000001"
#define IMPERO_USER_AGENT         "holt-impero-backdrop/1.0"

static pthread_mutex_t g_impero_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_impero_twin_cached = 0;
static holt_impero_twin g_impero_twin;
static char g_impero_cache_key[256];
static uint64_t g_impero_cache_exp_ms = 0;

void holt_fp_impero_cache_free(void) {
	pthread_mutex_lock(&g_impero_mu);
	g_impero_twin_cached = 0;
	memset(&g_impero_twin, 0, sizeof(g_impero_twin));
	g_impero_cache_key[0] = '\0';
	g_impero_cache_exp_ms = 0;
	pthread_mutex_unlock(&g_impero_mu);
}

int holt_fp_impero_is_configured(void) {
	const char *twin_json = holt_cred_get("HOLT_IMPERO_TWIN_JSON");
	if (twin_json && twin_json[0]) return 1;
	const char *school = holt_cred_get("HOLT_IMPERO_SCHOOL_CODE");
	const char *user = holt_cred_get("HOLT_IMPERO_USERNAME");
	return (school && school[0] && user && user[0]) ? 1 : 0;
}

static int impero_is_safe_host(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[len - 1u] == '.' || s[len - 1u] == '-') return 0;
	return 1;
}

/* Locate the value after `"key":` within [json, end) at any nesting depth. */
static const char *impero_json_find_key(const char *json, const char *end, const char *key) {
	if (!json || !end || !key || !*key || json >= end) return NULL;
	size_t klen = strlen(key);
	const char *p = json;
	while (p < end && *p) {
		if (*p != '"') {
			p++;
			continue;
		}
		const char *kstart = p + 1;
		p++;
		while (p < end && *p && *p != '"') {
			if (*p == '\\' && p + 1 < end && p[1]) p++;
			p++;
		}
		if (p >= end || *p != '"') return NULL;
		size_t cur_len = (size_t)(p - kstart);
		p++;
		while (p < end && *p && isspace((unsigned char)*p)) p++;
		if (p < end && *p == ':') {
			p++;
			while (p < end && *p && isspace((unsigned char)*p)) p++;
			if (cur_len == klen && memcmp(kstart, key, klen) == 0) {
				return p;
			}
		}
	}
	return NULL;
}

/* Parse a JSON string literal starting at *pp (which must point to '"'). */
static int impero_json_read_str(const char **pp, const char *end, char *out, size_t cap) {
	if (!pp || !*pp || *pp >= end || **pp != '"' || !out || cap == 0) return -1;
	const char *p = *pp + 1;
	size_t n = 0;
	while (p < end && *p && *p != '"') {
		char c = *p++;
		if (c == '\\' && p < end && *p) {
			char esc = *p++;
			if (esc == 'n') c = '\n';
			else if (esc == 'r') c = '\r';
			else if (esc == 't') c = '\t';
			else c = esc;
		}
		if (n + 1u < cap) out[n++] = c;
	}
	if (p >= end || *p != '"') return -1;
	out[n] = '\0';
	*pp = p + 1;
	return 0;
}

static int impero_json_extract_str(const char *json, const char *end, const char *key,
                                   char *out, size_t cap) {
	const char *v = impero_json_find_key(json, end, key);
	if (!v || v >= end || *v != '"') return -1;
	return impero_json_read_str(&v, end, out, cap);
}

static int impero_json_extract_bool(const char *json, const char *end, const char *key, int *out) {
	const char *v = impero_json_find_key(json, end, key);
	if (!v || v >= end || !out) return -1;
	if ((size_t)(end - v) >= 4u && memcmp(v, "true", 4u) == 0) {
		*out = 1;
		return 0;
	}
	if ((size_t)(end - v) >= 5u && memcmp(v, "false", 5u) == 0) {
		*out = 0;
		return 0;
	}
	return -1;
}

/* Find the matching closing brace/bracket for an opening '{' or '[' at start. */
static const char *impero_json_match_container(const char *start, const char *end) {
	if (!start || start >= end) return NULL;
	char open = *start;
	char close = (open == '{') ? '}' : (open == '[' ? ']' : '\0');
	if (!close) return NULL;
	int depth = 0;
	int in_str = 0;
	for (const char *p = start; p < end && *p; p++) {
		if (in_str) {
			if (*p == '\\' && p + 1 < end) {
				p++;
			} else if (*p == '"') {
				in_str = 0;
			}
			continue;
		}
		if (*p == '"') {
			in_str = 1;
		} else if (*p == open) {
			depth++;
		} else if (*p == close) {
			depth--;
			if (depth == 0) return p;
		}
	}
	return NULL;
}

/*
 * Parse a JSON array of strings ["a","b"] OR a JSON object of string values
 * {"0":"a","1":"b"} (matching Object.values(e.blockList ?? []) in serviceWorker.js).
 * Returns 0 on success, -1 on malformed container.
 */
static int impero_json_parse_str_collection(const char *val, const char *end,
                                            char out[][HOLT_IMPERO_MAX_ENTRY_LEN],
                                            size_t max_items, size_t *count_out) {
	if (!val || val >= end || !count_out) return -1;
	*count_out = 0;

	if ((size_t)(end - val) >= 4u && memcmp(val, "null", 4u) == 0) {
		return 0;
	}

	if (*val == '[') {
		const char *close = impero_json_match_container(val, end);
		if (!close) return -1;
		const char *p = val + 1;
		while (p < close) {
			while (p < close && (isspace((unsigned char)*p) || *p == ',')) p++;
			if (p >= close) break;
			if (*p != '"') return -1;
			char item[HOLT_IMPERO_MAX_ENTRY_LEN];
			if (impero_json_read_str(&p, close + 1, item, sizeof(item)) != 0) return -1;
			if (item[0] && *count_out < max_items) {
				snprintf(out[*count_out], HOLT_IMPERO_MAX_ENTRY_LEN, "%s", item);
				(*count_out)++;
			}
		}
		return 0;
	}

	if (*val == '{') {
		const char *close = impero_json_match_container(val, end);
		if (!close) return -1;
		const char *p = val + 1;
		while (p < close) {
			while (p < close && (isspace((unsigned char)*p) || *p == ',')) p++;
			if (p >= close) break;
			if (*p != '"') return -1;
			char key_skip[128];
			if (impero_json_read_str(&p, close + 1, key_skip, sizeof(key_skip)) != 0) return -1;
			while (p < close && isspace((unsigned char)*p)) p++;
			if (p >= close || *p != ':') return -1;
			p++;
			while (p < close && isspace((unsigned char)*p)) p++;
			if (p >= close || *p != '"') return -1;
			char item[HOLT_IMPERO_MAX_ENTRY_LEN];
			if (impero_json_read_str(&p, close + 1, item, sizeof(item)) != 0) return -1;
			if (item[0] && *count_out < max_items) {
				snprintf(out[*count_out], HOLT_IMPERO_MAX_ENTRY_LEN, "%s", item);
				(*count_out)++;
			}
		}
		return 0;
	}

	return -1;
}

int holt_fp_impero_parse_cluster_response(const char *body, size_t len,
                                          char *host_out, size_t host_cap) {
	if (!body || len == 0 || !host_out || host_cap < 4u) return -1;
	const char *end = body + len;

	int is_err = 0;
	if (impero_json_extract_bool(body, end, "error", &is_err) == 0 && is_err) {
		return -1;
	}

	char host[256];
	if (impero_json_extract_str(body, end, "cluster_hostname", host, sizeof(host)) != 0) {
		return -1;
	}
	if (!impero_is_safe_host(host, strlen(host))) return -1;
	int n = snprintf(host_out, host_cap, "%s", host);
	return (n > 0 && (size_t)n < host_cap) ? 0 : -1;
}

int holt_fp_impero_parse_session_response(const char *body, size_t len,
                                          char *session_id_out, size_t session_id_cap,
                                          char *hub_url_out, size_t hub_url_cap,
                                          char *hub_token_out, size_t hub_token_cap) {
	if (!body || len == 0 || !session_id_out || !hub_url_out || !hub_token_out) return -1;
	const char *end = body + len;

	int is_err = 0;
	if (impero_json_extract_bool(body, end, "error", &is_err) == 0 && is_err) {
		return -1;
	}

	if (impero_json_extract_str(body, end, "session_id", session_id_out, session_id_cap) != 0 ||
	    !session_id_out[0]) {
		return -1;
	}
	if (impero_json_extract_str(body, end, "hub_url", hub_url_out, hub_url_cap) != 0 ||
	    !hub_url_out[0]) {
		return -1;
	}
	if (!holt_fp_urlguard_check_wss_url_impl(hub_url_out)) {
		return -1;
	}
	if (impero_json_extract_str(body, end, "hub_token", hub_token_out, hub_token_cap) != 0 ||
	    !hub_token_out[0]) {
		return -1;
	}
	return 0;
}

int holt_fp_impero_parse_twin(const char *body, size_t len, holt_impero_twin *out) {
	if (!body || len == 0 || !out) return -1;
	memset(out, 0, sizeof(*out));

	const char *p = body;
	const char *end = body + len;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end || *p != '{') return -1;

	const char *obj_end = impero_json_match_container(p, end);
	if (!obj_end) return -1;

	const char *scope_start = p;
	const char *scope_end = obj_end + 1;

	/* If this is a WebSocket envelope with "method", require method == "twin_desired". */
	char method[64];
	if (impero_json_extract_str(scope_start, scope_end, "method", method, sizeof(method)) == 0) {
		if (strcmp(method, "twin_desired") != 0) return -1;
		const char *payload = impero_json_find_key(scope_start, scope_end, "payload");
		if (!payload || payload >= scope_end || *payload != '{') return -1;
		const char *pend = impero_json_match_container(payload, scope_end);
		if (!pend) return -1;
		scope_start = payload;
		scope_end = pend + 1;
	}

	int saw_any_field = 0;

	int dw = 0;
	if (impero_json_extract_bool(scope_start, scope_end, "disableWeb", &dw) == 0) {
		out->disable_web = dw;
		out->has_disable_web = 1;
		saw_any_field = 1;
	}

	const char *bl = impero_json_find_key(scope_start, scope_end, "blockList");
	if (bl && bl < scope_end) {
		if (impero_json_parse_str_collection(bl, scope_end, out->block_list,
		                                     HOLT_IMPERO_MAX_LIST_ITEMS,
		                                     &out->block_count) != 0) {
			return -1;
		}
		saw_any_field = 1;
	}

	const char *al = impero_json_find_key(scope_start, scope_end, "allowList");
	if (al && al < scope_end) {
		if (impero_json_parse_str_collection(al, scope_end, out->allow_list,
		                                     HOLT_IMPERO_MAX_LIST_ITEMS,
		                                     &out->allow_count) != 0) {
			return -1;
		}
		saw_any_field = 1;
	}

	return saw_any_field ? 0 : -1;
}

/* Case-insensitive substring search (ASCII). */
static int impero_contains_ci(const char *haystack, const char *needle) {
	if (!haystack || !needle) return 0;
	size_t nlen = strlen(needle);
	if (nlen == 0) return 1;
	size_t hlen = strlen(haystack);
	if (nlen > hlen) return 0;
	for (size_t i = 0; i + nlen <= hlen; i++) {
		size_t j = 0;
		while (j < nlen &&
		       tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j])) {
			j++;
		}
		if (j == nlen) return 1;
	}
	return 0;
}

/*
 * Matches Impero Backdrop MV3 Browser._matchList(url, list):
 *   !this.isWebDisabled && !url.startsWith("chrome://") &&
 *   list.some(entry => url.toLowerCase().includes(stripAsterisks(entry).toLowerCase()))
 */
static int impero_match_list(const char *url,
                             const char list[][HOLT_IMPERO_MAX_ENTRY_LEN],
                             size_t count) {
	if (!url || count == 0) return 0;
	if (strncmp(url, "chrome://", 9) == 0) return 0;
	for (size_t i = 0; i < count; i++) {
		char stripped[HOLT_IMPERO_MAX_ENTRY_LEN];
		size_t o = 0;
		for (const char *p = list[i]; *p && o + 1u < sizeof(stripped); p++) {
			if (*p != '*') stripped[o++] = *p;
		}
		stripped[o] = '\0';
		if (impero_contains_ci(url, stripped)) return 1;
	}
	return 0;
}

int holt_fp_impero_evaluate_url(const holt_impero_twin *twin, const char *url,
                                holt_filter_result *out) {
	if (!twin || !url || !url[0] || !out) return -1;

	/* Browser._isChromeUrl(url): chrome: or chrome-extension:// are never blocked. */
	if (strncmp(url, "chrome:", 7) == 0 || strncmp(url, "chrome-extension://", 19) == 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Chrome Internal");
		return 0;
	}

	if (twin->disable_web) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Web Disabled");
		return 0;
	}

	int is_blacklisted = impero_match_list(url, twin->block_list, twin->block_count);
	int is_whitelisted = impero_match_list(url, twin->allow_list, twin->allow_count);

	if (is_blacklisted) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Tutor Block List");
		return 0;
	}
	if (twin->allow_count > 0 && !is_whitelisted) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Not in Tutor Allow List");
		return 0;
	}
	if (twin->allow_count > 0 && is_whitelisted) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Tutor Allow List");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Allowed");
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct impero_buf {
	char *data;
	size_t len;
	size_t cap;
} impero_buf;

static size_t impero_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	impero_buf *b = (impero_buf *)ud;
	if (!b || !b->data || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	size_t avail = (b->len < b->cap - 1u) ? ((b->cap - 1u) - b->len) : 0u;
	size_t take = total < avail ? total : avail;
	if (take > 0) {
		memcpy(b->data + b->len, ptr, take);
		b->len += take;
		b->data[b->len] = '\0';
	}
	return total;
}

static uint64_t impero_mono_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int impero_http_request(const char *method, const char *url, const char *body,
                               const char *device_id, int with_backdrop_auth,
                               char *resp_out, size_t resp_cap, long *http_code_out) {
	if (!method || !url || !resp_out || resp_cap < 2u) return -1;
	if (!holt_fp_urlguard_check_https_url_impl(url)) return -1;
	resp_out[0] = '\0';
	if (http_code_out) *http_code_out = 0;

	CURL *c = curl_easy_init();
	if (!c) return -1;

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	char auth_hdr[256] = { 0 };
	if (with_backdrop_auth) {
		const char *client_tok = holt_cred_get(HOLT_IMPERO_CLIENT_TOKEN_ENV);
		if (!client_tok || !client_tok[0]) {
			client_tok = HOLT_IMPERO_CLIENT_TOKEN;
		}
		if (!client_tok || !client_tok[0] || !holt_fp_urlguard_header_val_ok_impl(client_tok)) {
			curl_slist_free_all(hdrs);
			curl_easy_cleanup(c);
			return -1;
		}
		int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", client_tok);
		if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
			holt_secure_zero(auth_hdr, sizeof(auth_hdr));
			curl_slist_free_all(hdrs);
			curl_easy_cleanup(c);
			return -1;
		}
		hdrs = curl_slist_append(hdrs, auth_hdr);
		hdrs = curl_slist_append(hdrs, "X-Impero-Api-Version: " HOLT_IMPERO_API_VERSION);
		if (device_id && device_id[0]) {
			if (!holt_fp_urlguard_header_val_ok_impl(device_id)) {
				holt_secure_zero(auth_hdr, sizeof(auth_hdr));
				curl_slist_free_all(hdrs);
				curl_easy_cleanup(c);
				return -1;
			}
			char dev_hdr[160];
			int dn = snprintf(dev_hdr, sizeof(dev_hdr), "X-Device-Id: %s", device_id);
			if (dn <= 0 || (size_t)dn >= sizeof(dev_hdr)) {
				holt_secure_zero(auth_hdr, sizeof(auth_hdr));
				curl_slist_free_all(hdrs);
				curl_easy_cleanup(c);
				return -1;
			}
			hdrs = curl_slist_append(hdrs, dev_hdr);
		}
	}

	impero_buf buf = { .data = resp_out, .len = 0, .cap = resp_cap };
	curl_easy_setopt(c, CURLOPT_URL, url);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_USERAGENT, IMPERO_USER_AGENT);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, impero_write_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, IMPERO_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, IMPERO_HTTP_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);

	if (strcmp(method, "POST") == 0) {
		curl_easy_setopt(c, CURLOPT_POST, 1L);
		curl_easy_setopt(c, CURLOPT_POSTFIELDS, body ? body : "");
		curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)(body ? strlen(body) : 0));
	}

	CURLcode res = curl_easy_perform(c);
	long code = 0;
	if (res == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
	}
	if (http_code_out) *http_code_out = code;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));

	return (res == CURLE_OK && code >= 200 && code < 300) ? 0 : -1;
}

static void impero_sha256_hex(const char *a, const char *b, char out[65]) {
	size_t alen = strlen(a);
	size_t blen = strlen(b);
	size_t total = alen + blen;
	uint8_t *buf = (uint8_t *)malloc(total > 0 ? total : 1u);
	if (!buf) {
		out[0] = '\0';
		return;
	}
	memcpy(buf, a, alen);
	memcpy(buf + alen, b, blen);
	uint8_t digest[HOLT_SHA256_LEN];
	holt_sha256(buf, total, digest);
	free(buf);
	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < HOLT_SHA256_LEN; i++) {
		out[i * 2u] = hex[(digest[i] >> 4) & 0x0Fu];
		out[i * 2u + 1u] = hex[digest[i] & 0x0Fu];
	}
	out[64] = '\0';
}

/* Connect to Backdrop Hub WebSocket and wait briefly for an initial twin_desired frame. */
static int impero_ws_fetch_twin(const char *hub_url, const char *device_id,
                                const char *hub_token, holt_impero_twin *twin_out) {
	if (!holt_fp_urlguard_check_wss_url_impl(hub_url)) return -1;

	char enc_dev[384];
	char enc_tok[1536];
	if (holt_fp_urlguard_percent_encode_impl(device_id, enc_dev, sizeof(enc_dev)) != 0 ||
	    holt_fp_urlguard_percent_encode_impl(hub_token, enc_tok, sizeof(enc_tok)) != 0) {
		holt_secure_zero(enc_tok, sizeof(enc_tok));
		return -1;
	}

	char ws_url[2048];
	int wn = snprintf(ws_url, sizeof(ws_url), "%s?device_id=%s&token=%s",
	                  hub_url, enc_dev, enc_tok);
	holt_secure_zero(enc_tok, sizeof(enc_tok));
	if (wn <= 0 || (size_t)wn >= sizeof(ws_url)) {
		holt_secure_zero(ws_url, sizeof(ws_url));
		return -1;
	}

	CURL *c = curl_easy_init();
	if (!c) {
		holt_secure_zero(ws_url, sizeof(ws_url));
		return -1;
	}

	curl_easy_setopt(c, CURLOPT_URL, ws_url);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "wss");
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(c, CURLOPT_CONNECT_ONLY, 2L);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, IMPERO_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, IMPERO_WS_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);

	CURLcode res = curl_easy_perform(c);
	holt_secure_zero(ws_url, sizeof(ws_url));
	if (res != CURLE_OK) {
		curl_easy_cleanup(c);
		return -1;
	}

	uint64_t deadline = impero_mono_ms() + (uint64_t)IMPERO_WS_TIMEOUT_MS;
	char frame[HOLT_IMPERO_RESP_CAP];
	int got_twin = 0;

	while (impero_mono_ms() < deadline) {
		size_t rlen = 0;
		const struct curl_ws_frame *meta = NULL;
		CURLcode wr = curl_ws_recv(c, frame, sizeof(frame) - 1u, &rlen, &meta);
		if (wr == CURLE_OK && rlen > 0) {
			frame[rlen] = '\0';
			if (holt_fp_impero_parse_twin(frame, rlen, twin_out) == 0) {
				got_twin = 1;
				break;
			}
		} else if (wr == CURLE_AGAIN) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = IMPERO_WS_POLL_NS };
			nanosleep(&ts, NULL);
		} else {
			break;
		}
	}

	curl_easy_cleanup(c);
	return got_twin ? 0 : -1;
}

static int impero_fetch_live_twin(const char *school_code, const char *username,
                                  const char *access_code, const char *device_id,
                                  holt_impero_twin *twin_out, char *err_out, size_t err_cap) {
	char cache_key[256];
	snprintf(cache_key, sizeof(cache_key), "%s:%s", school_code, username);
	uint64_t now = impero_mono_ms();

	pthread_mutex_lock(&g_impero_mu);
	if (g_impero_twin_cached && now < g_impero_cache_exp_ms &&
	    strcmp(g_impero_cache_key, cache_key) == 0) {
		*twin_out = g_impero_twin;
		pthread_mutex_unlock(&g_impero_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_impero_mu);

	/* Step 1: Cluster discovery. */
	char esc_school[128];
	char esc_dev[128];
	holt_json_escape(school_code, esc_school, sizeof(esc_school));
	holt_json_escape(device_id, esc_dev, sizeof(esc_dev));

	char req[1024];
	snprintf(req, sizeof(req), "{\"device_id\":\"%s\",\"school_code\":\"%s\"}",
	         esc_dev, esc_school);

	char resp[HOLT_IMPERO_RESP_CAP];
	long code = 0;
	if (impero_http_request("POST", HOLT_IMPERO_CLUSTERS_URL, req, NULL, 0,
	                        resp, sizeof(resp), &code) != 0) {
		snprintf(err_out, err_cap, "Probe error: Impero clusters HTTP %ld", code);
		return -1;
	}

	char cluster_host[256];
	if (holt_fp_impero_parse_cluster_response(resp, strlen(resp),
	                                          cluster_host, sizeof(cluster_host)) != 0) {
		snprintf(err_out, err_cap, "Probe error: Impero school code not found");
		return -1;
	}

	/* Step 2: Session login (manual if access_code is set, else automatic_login). */
	char esc_user[128];
	holt_json_escape(username, esc_user, sizeof(esc_user));

	char login_url[512];
	if (access_code && access_code[0]) {
		char esc_code[128];
		holt_json_escape(access_code, esc_code, sizeof(esc_code));
		snprintf(login_url, sizeof(login_url), "https://%s/devices/sessions", cluster_host);
		snprintf(req, sizeof(req),
		         "{\"device_id\":\"%s\",\"school_code\":\"%s\",\"username\":\"%s\","
		         "\"access_code\":\"%s\",\"operating_system\":\"chromeos\"}",
		         esc_dev, esc_school, esc_user, esc_code);
	} else {
		char enc_school_q[384];
		char enc_user_q[384];
		if (holt_fp_urlguard_percent_encode_impl(school_code, enc_school_q, sizeof(enc_school_q)) !=
		        0 ||
		    holt_fp_urlguard_percent_encode_impl(username, enc_user_q, sizeof(enc_user_q)) != 0) {
			snprintf(err_out, err_cap, "Probe error: Impero autologin query encode failure");
			return -1;
		}
		char key_url[1024];
		int kn = snprintf(
		    key_url, sizeof(key_url),
		    "https://%s/devices/automatic_login/key?school_code=%s&automatic_login_username=%s",
		    cluster_host, enc_school_q, enc_user_q);
		if (kn <= 0 || (size_t)kn >= sizeof(key_url)) {
			snprintf(err_out, err_cap, "Probe error: Impero autologin URL too long");
			return -1;
		}
		if (impero_http_request("GET", key_url, NULL, device_id, 1,
		                        resp, sizeof(resp), &code) != 0) {
			snprintf(err_out, err_cap, "Probe error: Impero autologin key HTTP %ld", code);
			return -1;
		}
		char login_key[256];
		if (impero_json_extract_str(resp, resp + strlen(resp), "key",
		                            login_key, sizeof(login_key)) != 0 || !login_key[0]) {
			holt_secure_zero(login_key, sizeof(login_key));
			snprintf(err_out, err_cap, "Probe error: Impero autologin key missing");
			return -1;
		}
		char digest[65];
		impero_sha256_hex(login_key, username, digest);
		holt_secure_zero(login_key, sizeof(login_key));
		snprintf(login_url, sizeof(login_url), "https://%s/devices/automatic_login", cluster_host);
		snprintf(req, sizeof(req),
		         "{\"school_code\":\"%s\",\"automatic_login_username\":\"%s\","
		         "\"automatic_login_hashed\":\"%s\",\"operating_system\":\"chromeos\","
		         "\"dynamic_peer_server\":true}",
		         esc_school, esc_user, digest);
		holt_secure_zero(digest, sizeof(digest));
	}

	if (impero_http_request("POST", login_url, req, device_id, 1,
	                        resp, sizeof(resp), &code) != 0) {
		holt_secure_zero(req, sizeof(req));
		snprintf(err_out, err_cap, "Probe error: Impero login HTTP %ld", code);
		return -1;
	}
	holt_secure_zero(req, sizeof(req));

	char session_id[128];
	char hub_url[512];
	char hub_token[512];
	if (holt_fp_impero_parse_session_response(resp, strlen(resp),
	                                          session_id, sizeof(session_id),
	                                          hub_url, sizeof(hub_url),
	                                          hub_token, sizeof(hub_token)) != 0) {
		holt_secure_zero(hub_token, sizeof(hub_token));
		snprintf(err_out, err_cap, "Probe error: Impero session parse failure");
		return -1;
	}

	/* Step 3: Fetch Device Twin over Backdrop Hub WebSocket. */
	holt_impero_twin twin;
	if (impero_ws_fetch_twin(hub_url, device_id, hub_token, &twin) != 0) {
		/* No twin_desired push within the window means no active tutor block/allow list. */
		memset(&twin, 0, sizeof(twin));
	}
	holt_secure_zero(hub_token, sizeof(hub_token));

	pthread_mutex_lock(&g_impero_mu);
	g_impero_twin = twin;
	snprintf(g_impero_cache_key, sizeof(g_impero_cache_key), "%s", cache_key);
	g_impero_cache_exp_ms = impero_mono_ms() + IMPERO_TWIN_TTL_MS;
	g_impero_twin_cached = 1;
	pthread_mutex_unlock(&g_impero_mu);

	*twin_out = twin;
	return 0;
}

#endif /* HOLT_HAVE_CURL */

#define IMPERO_TWIN_MAX_BYTES (256u * 1024u)

static char *impero_load_twin_source(const char *env_val, size_t *len_out) {
	if (!env_val || !env_val[0] || !len_out) return NULL;
	if (env_val[0] != '@') {
		size_t n = strlen(env_val);
		char *copy = (char *)malloc(n + 1u);
		if (!copy) return NULL;
		memcpy(copy, env_val, n + 1u);
		*len_out = n;
		return copy;
	}

	const char *path = env_val + 1;
	if (!path[0]) return NULL;
	FILE *fp = fopen(path, "rb");
	if (!fp) return NULL;

	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	long sz = ftell(fp);
	if (sz <= 0 || (size_t)sz > IMPERO_TWIN_MAX_BYTES) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);

	char *buf = (char *)malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t nr = fread(buf, 1u, (size_t)sz, fp);
	fclose(fp);
	if (nr != (size_t)sz) {
		free(buf);
		return NULL;
	}
	buf[nr] = '\0';
	*len_out = nr;
	return buf;
}

int holt_fp_impero_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!out) return -1;

	char target_url[512];
	if (canonical_url && canonical_url[0]) {
		snprintf(target_url, sizeof(target_url), "%s", canonical_url);
	} else if (host && host[0]) {
		snprintf(target_url, sizeof(target_url), "https://%s/", host);
	} else {
		return -1;
	}

	/* Mode 1: Direct Backdrop twin JSON or @path override via HOLT_IMPERO_TWIN_JSON. */
	const char *twin_json = holt_cred_get("HOLT_IMPERO_TWIN_JSON");
	if (twin_json && twin_json[0]) {
		size_t twin_len = 0;
		char *src = impero_load_twin_source(twin_json, &twin_len);
		if (!src) {
			snprintf(out->category, sizeof(out->category), "Probe error: Impero twin JSON unreadable");
			return -1;
		}
		holt_impero_twin twin;
		int prc = holt_fp_impero_parse_twin(src, twin_len, &twin);
		free(src);
		if (prc != 0) {
			snprintf(out->category, sizeof(out->category), "Probe error: Impero twin JSON invalid");
			return -1;
		}
		return holt_fp_impero_evaluate_url(&twin, target_url, out);
	}

	/* Mode 2: Live Backdrop tenant login + WebSocket hub twin. */
	const char *school = holt_cred_get("HOLT_IMPERO_SCHOOL_CODE");
	const char *user = holt_cred_get("HOLT_IMPERO_USERNAME");
	if (!school || !school[0] || !user || !user[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Needs HOLT_IMPERO_SCHOOL_CODE and HOLT_IMPERO_USERNAME (or HOLT_IMPERO_TWIN_JSON)");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	const char *access_code = holt_cred_get("HOLT_IMPERO_ACCESS_CODE");
	const char *device_id = holt_cred_get("HOLT_IMPERO_DEVICE_ID");
	if (!device_id || !device_id[0]) device_id = IMPERO_DEFAULT_DEVICE_ID;

	holt_impero_twin twin;
	char err[128];
	err[0] = '\0';
	if (impero_fetch_live_twin(school, user, access_code, device_id,
	                           &twin, err, sizeof(err)) != 0) {
		snprintf(out->category, sizeof(out->category), "%s",
		         err[0] ? err : "Probe error: Impero Backdrop request failed");
		return -1;
	}
	return holt_fp_impero_evaluate_url(&twin, target_url, out);
#else
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_impero_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!holt_fp_impero_is_configured()) {
		return 1;
	}
#ifndef HOLT_HAVE_CURL
	const char *twin_json = holt_cred_get("HOLT_IMPERO_TWIN_JSON");
	if (!twin_json || !twin_json[0]) {
		return 1;
	}
#endif
	holt_filter_provider_ops ops = {
		.name = "impero-backdrop",
		.auth = "env",
		.check = holt_fp_impero_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_IMPERO_SLUG, &ops, NULL);
}
