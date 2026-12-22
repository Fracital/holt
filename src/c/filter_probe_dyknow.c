/*
 * src/c/filter_probe_dyknow.c - Dyknow Cloud blocking plan and OAuth session probe.
 *
 * Mirrors the exact blocking-plan evaluation in Dyknow Cloud v7.11.38
 * (js/mjs/qsr/blockingManager.js and js/mjs/cabra/helper/urlFilter.js) and the
 * OAuth + Core API client flow (js/mjs/clients/oauth.js, js/mjs/clients/core.js).
 */
#include "filter_probe_dyknow.h"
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

#define DK_CONNECT_TIMEOUT_MS 2000L
#define DK_HTTP_TIMEOUT_MS    5000L
#define DK_TOKEN_CAP          2048u
#define DK_PLAN_MAX_BYTES     (256u * 1024u)
#define DK_USER_AGENT         "holt-dyknow-cloud/1.0"

static pthread_mutex_t g_dk_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_dk_token[DK_TOKEN_CAP];
static char g_dk_token_user[256];
static uint64_t g_dk_token_exp_ms = 0;

void holt_fp_dyknow_token_cache_free(void) {
	pthread_mutex_lock(&g_dk_mu);
	holt_secure_zero(g_dk_token, sizeof(g_dk_token));
	g_dk_token_user[0] = '\0';
	g_dk_token_exp_ms = 0;
	pthread_mutex_unlock(&g_dk_mu);
}

int holt_fp_dyknow_is_configured(void) {
	const char *plan = holt_cred_get("HOLT_DYKNOW_PLAN_JSON");
	if (plan && plan[0]) return 1;

	const char *tok = holt_cred_get("HOLT_DYKNOW_ACCESS_TOKEN");
	if (tok && tok[0]) return 1;

	const char *user = holt_cred_get("HOLT_DYKNOW_USERNAME");
	const char *ctok = holt_cred_get("HOLT_DYKNOW_CUSTOMER_TOKEN");
	if (user && user[0] && ctok && ctok[0]) return 1;

	return 0;
}

static int dk_is_safe_host(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[len - 1u] == '.' || s[len - 1u] == '-') return 0;
	return 1;
}

static int dk_json_append_escaped(char *out, size_t cap, size_t *pos, const char *s) {
	if (!s) s = "";
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		const char *esc = NULL;
		char buf[8];
		if (*p == '"') {
			esc = "\\\"";
		} else if (*p == '\\') {
			esc = "\\\\";
		} else if (*p == '\n') {
			esc = "\\n";
		} else if (*p == '\r') {
			esc = "\\r";
		} else if (*p == '\t') {
			esc = "\\t";
		} else if (*p < 0x20u) {
			snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)*p);
			esc = buf;
		}
		if (esc) {
			size_t elen = strlen(esc);
			if (*pos + elen >= cap) return -1;
			memcpy(out + *pos, esc, elen);
			*pos += elen;
		} else {
			if (*pos + 1u >= cap) return -1;
			out[(*pos)++] = (char)*p;
		}
	}
	out[*pos] = '\0';
	return 0;
}

static int dk_append_lit(char *out, size_t cap, size_t *pos, const char *lit) {
	size_t n = strlen(lit);
	if (*pos + n >= cap) return -1;
	memcpy(out + *pos, lit, n);
	*pos += n;
	out[*pos] = '\0';
	return 0;
}

int holt_fp_dyknow_build_oauth_body(const char *username, const char *password,
                                    const char *vanity, const char *customer_token,
                                    char *out, size_t cap) {
	if (!username || !username[0] || !out || cap < 128u) return -1;

	size_t pos = 0;
	out[0] = '\0';

	if (dk_append_lit(out, cap, &pos, "{\"grant_type\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, HOLT_DYKNOW_GRANT_TYPE) != 0 ||
	    dk_append_lit(out, cap, &pos, "\",\"username\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, username) != 0 ||
	    dk_append_lit(out, cap, &pos, "\",\"password\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, password ? password : "") != 0 ||
	    dk_append_lit(out, cap, &pos, "\",\"vanity\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, vanity ? vanity : "") != 0 ||
	    dk_append_lit(out, cap, &pos, "\",\"customer_token\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, customer_token ? customer_token : "") != 0 ||
	    dk_append_lit(out, cap, &pos,
	                  "\",\"device_token\":\"\",\"mac_addresses\":\"\",\"hostname\":\"\","
	                  "\"os_type\":\"chrome\",\"os_description\":\"Chrome OS\","
	                  "\"domain\":\"\",\"client_version\":\"") != 0 ||
	    dk_json_append_escaped(out, cap, &pos, HOLT_DYKNOW_CLIENT_VERSION) != 0 ||
	    dk_append_lit(out, cap, &pos, "\"}") != 0) {
		return -1;
	}
	return 0;
}

/* Skip a JSON string starting at *p == '"'. Returns pointer past closing '"', or NULL. */
static const char *dk_skip_string(const char *p, const char *end) {
	if (!p || p >= end || *p != '"') return NULL;
	p++;
	while (p < end && *p != '"') {
		if (*p == '\\') {
			p++;
			if (p >= end) return NULL;
		}
		p++;
	}
	if (p >= end || *p != '"') return NULL;
	return p + 1;
}

/* Skip any JSON value (object, array, string, primitive). Returns pointer past value, or NULL. */
static const char *dk_skip_value(const char *p, const char *end, int depth) {
	if (depth > 32) return NULL;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end) return NULL;

	if (*p == '"') {
		return dk_skip_string(p, end);
	}
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		p++;
		while (p < end) {
			while (p < end && isspace((unsigned char)*p)) p++;
			if (p >= end) return NULL;
			if (*p == close) return p + 1;
			if (open == '{') {
				p = dk_skip_string(p, end);
				if (!p) return NULL;
				while (p < end && isspace((unsigned char)*p)) p++;
				if (p >= end || *p != ':') return NULL;
				p++;
			}
			p = dk_skip_value(p, end, depth + 1);
			if (!p) return NULL;
			while (p < end && isspace((unsigned char)*p)) p++;
			if (p >= end) return NULL;
			if (*p == ',') {
				p++;
			} else if (*p == close) {
				return p + 1;
			} else {
				return NULL;
			}
		}
		return NULL;
	}
	/* number, true, false, null */
	while (p < end && !isspace((unsigned char)*p) && *p != ',' && *p != '}' && *p != ']') {
		p++;
	}
	return p;
}

/* Read a JSON string at p (which must point to '"') into out[0..cap-1]. */
static const char *dk_read_string(const char *p, const char *end, char *out, size_t cap) {
	if (!p || p >= end || *p != '"' || !out || cap == 0) return NULL;
	p++;
	size_t n = 0;
	while (p < end && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (p >= end) return NULL;
			char e = *p++;
			if (e == '"' || e == '\\' || e == '/') ch = e;
			else if (e == 'n') ch = '\n';
			else if (e == 'r') ch = '\r';
			else if (e == 't') ch = '\t';
			else ch = e;
		}
		if (n + 1u < cap) out[n++] = ch;
	}
	if (p >= end || *p != '"') return NULL;
	out[n] = '\0';
	return p + 1;
}

/*
 * Find a direct child key inside a JSON object starting at obj (pointing to '{').
 * Returns pointer to the value start (after ':'), or NULL if not found.
 */
static const char *dk_obj_find_key(const char *obj, const char *end, const char *key) {
	if (!obj || obj >= end) return NULL;
	const char *p = obj;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end || *p != '{') return NULL;
	p++;

	size_t klen = strlen(key);
	while (p < end) {
		while (p < end && isspace((unsigned char)*p)) p++;
		if (p >= end || *p == '}') return NULL;
		if (*p != '"') return NULL;

		const char *kstart = p + 1;
		const char *kend = dk_skip_string(p, end);
		if (!kend) return NULL;
		size_t cur_len = (size_t)((kend - 1) - kstart);
		p = kend;

		while (p < end && isspace((unsigned char)*p)) p++;
		if (p >= end || *p != ':') return NULL;
		p++;
		while (p < end && isspace((unsigned char)*p)) p++;
		if (p >= end) return NULL;

		if (cur_len == klen && memcmp(kstart, key, klen) == 0) {
			return p;
		}

		p = dk_skip_value(p, end, 0);
		if (!p) return NULL;
		while (p < end && isspace((unsigned char)*p)) p++;
		if (p < end && *p == ',') {
			p++;
		} else if (p < end && *p == '}') {
			return NULL;
		} else {
			return NULL;
		}
	}
	return NULL;
}

int holt_fp_dyknow_parse_oauth_response(const char *body, size_t len,
                                        char *token_out, size_t token_cap) {
	if (!body || len == 0 || !token_out || token_cap < 2u) return -1;
	const char *end = body + len;
	const char *val = dk_obj_find_key(body, end, "access_token");
	if (!val || *val != '"') return -1;
	if (!dk_read_string(val, end, token_out, token_cap)) return -1;
	return token_out[0] ? 0 : -1;
}

/* Case-insensitive substring search. */
static int dk_strcasestr_hit(const char *haystack, const char *needle) {
	if (!haystack || !needle || !needle[0]) return 0;
	size_t nlen = strlen(needle);
	for (const char *h = haystack; *h; h++) {
		if (strncasecmp(h, needle, nlen) == 0) return 1;
	}
	return 0;
}

/*
 * Match a Dyknow web-fragment rule against full URL, matching urlFilter.js:168-176:
 * case-insensitive substring match, and if identifier ends with '/', the trailing
 * '/' matches '/', '?', '#', ':', or end of URL.
 */
static int dk_match_web_fragment(const char *url, const char *ident) {
	if (!url || !ident || !ident[0]) return 0;
	size_t ilen = strlen(ident);
	if (ilen > 1u && ident[ilen - 1u] == '/') {
		size_t base_len = ilen - 1u;
		for (const char *h = url; *h; h++) {
			if (strncasecmp(h, ident, base_len) == 0) {
				char next = h[base_len];
				if (next == '\0' || next == '/' || next == '?' || next == '#' || next == ':') {
					return 1;
				}
			}
		}
		return 0;
	}
	return dk_strcasestr_hit(url, ident);
}

static int dk_is_core_whitelisted(const char *url, const char *host) {
	/* BlockingManager.coreUrlWhiteList + UrlFilter.filter() global allowlist. */
	if (host && dk_strcasestr_hit(host, "studentontask.com")) return 1;
	if (url && dk_match_web_fragment(url, "securly.com/blocked")) return 1;
	return 0;
}

int holt_fp_dyknow_eval_plan(const char *plan_json, size_t plan_len,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	if (!plan_json || plan_len == 0 || !host || !host[0] || !out) return -1;
	const char *end = plan_json + plan_len;
	const char *root = plan_json;
	while (root < end && isspace((unsigned char)*root)) root++;
	if (root >= end || *root != '{') return -1;

	/* Unwrap {"payload": {...}} if passed a QSR / cabra state wrapper. */
	const char *payload = dk_obj_find_key(root, end, "payload");
	if (payload && *payload == '{') {
		root = payload;
	}

	const char *type_val = dk_obj_find_key(root, end, "type");
	if (!type_val || *type_val != '"') return -1;
	char plan_type[32];
	if (!dk_read_string(type_val, end, plan_type, sizeof(plan_type))) return -1;

	int is_whitelist = 0;
	if (strcasecmp(plan_type, "whitelist") == 0) {
		is_whitelist = 1;
	} else if (strcasecmp(plan_type, "blacklist") == 0) {
		is_whitelist = 0;
	} else {
		return -1;
	}

	const char *eval_url = (canonical_url && canonical_url[0]) ? canonical_url : host;
	size_t rule_count = 0;
	int matched = 0;

	const char *bundles = dk_obj_find_key(root, end, "bundles");
	if (bundles) {
		if (*bundles != '[') return -1;
		const char *bp = bundles + 1;
		while (bp < end) {
			while (bp < end && isspace((unsigned char)*bp)) bp++;
			if (bp >= end) return -1;
			if (*bp == ']') break;
			if (*bp != '{') return -1;

			const char *bend = dk_skip_value(bp, end, 0);
			if (!bend) return -1;

			const char *apps = dk_obj_find_key(bp, bend, "applications");
			if (apps && *apps == '[') {
				const char *ap = apps + 1;
				while (ap < bend) {
					while (ap < bend && isspace((unsigned char)*ap)) ap++;
					if (ap >= bend) return -1;
					if (*ap == ']') break;
					if (*ap != '{') return -1;

					const char *aend = dk_skip_value(ap, bend, 0);
					if (!aend) return -1;

					const char *id_val = dk_obj_find_key(ap, aend, "identifier");
					const char *os_obj = dk_obj_find_key(ap, aend, "os");
					const char *os_type_val = (os_obj && *os_obj == '{')
					                              ? dk_obj_find_key(os_obj, aend, "type")
					                              : NULL;

					if (id_val && *id_val == '"' && os_type_val && *os_type_val == '"') {
						char ident[256];
						char os_type[32];
						if (dk_read_string(id_val, aend, ident, sizeof(ident)) &&
						    dk_read_string(os_type_val, aend, os_type, sizeof(os_type)) &&
						    ident[0]) {
							int is_web = (strcasecmp(os_type, "web") == 0 ||
							              strcasecmp(os_type, "chrome") == 0);
							int is_frag = (strcasecmp(os_type, "web-fragment") == 0);
							if (is_web || is_frag) {
								rule_count++;
								if (!matched) {
									if (is_frag) {
										matched = dk_match_web_fragment(eval_url, ident);
									} else {
										matched = dk_strcasestr_hit(host, ident);
									}
								}
							}
						}
					}

					ap = aend;
					while (ap < bend && isspace((unsigned char)*ap)) ap++;
					if (ap < bend && *ap == ',') ap++;
				}
			}

			bp = bend;
			while (bp < end && isspace((unsigned char)*bp)) bp++;
			if (bp < end && *bp == ',') bp++;
		}
	}

	if (rule_count == 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Dyknow Allow All");
		return 0;
	}

	if (dk_is_core_whitelisted(eval_url, host)) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Dyknow Core Whitelist");
		return 0;
	}

	if (is_whitelist) {
		out->verdict = matched ? HOLT_VERDICT_ALLOW : HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Dyknow Allow-Only Plan");
	} else {
		out->verdict = matched ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Dyknow Block-Only Plan");
	}
	return 0;
}

static char *dk_load_plan_source(const char *env_val, size_t *len_out) {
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
	if (sz <= 0 || (size_t)sz > DK_PLAN_MAX_BYTES) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);

	char *buf = (char *)malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t rd = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	if (rd != (size_t)sz) {
		free(buf);
		return NULL;
	}
	buf[rd] = '\0';
	*len_out = rd;
	return buf;
}

#ifdef HOLT_HAVE_CURL

typedef struct dk_buf {
	char *data;
	size_t len;
	size_t cap;
} dk_buf;

static size_t dk_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	dk_buf *b = (dk_buf *)userdata;
	size_t total = size * nmemb;
	if (total == 0) return 0;
	if (b->len + total >= b->cap) {
		size_t avail = (b->cap > b->len + 1u) ? (b->cap - b->len - 1u) : 0;
		if (avail > 0) {
			memcpy(b->data + b->len, ptr, avail);
			b->len += avail;
			b->data[b->len] = '\0';
		}
		return total;
	}
	memcpy(b->data + b->len, ptr, total);
	b->len += total;
	b->data[b->len] = '\0';
	return total;
}

static uint64_t dk_now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int dk_http_request(const char *method, const char *url, const char *body,
                           const char *auth_hdr, char *resp_out, size_t resp_cap,
                           long *http_code_out) {
	if (!method || !url || !holt_fp_urlguard_check_https_url_impl(url)) return -1;
	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	dk_buf buf = { .data = resp_out, .len = 0, .cap = resp_cap };
	if (resp_cap > 0) resp_out[0] = '\0';

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (body) {
		hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	}
	if (auth_hdr && auth_hdr[0]) {
		hdrs = curl_slist_append(hdrs, auth_hdr);
	}

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(curl, CURLOPT_USERAGENT, DK_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, DK_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, DK_HTTP_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, dk_curl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
	if (strcmp(method, "POST") == 0) {
		curl_easy_setopt(curl, CURLOPT_POST, 1L);
		curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
	}

	CURLcode rc = curl_easy_perform(curl);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
	}
	if (http_code_out) *http_code_out = code;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || code < 200 || code >= 300) return -1;
	return 0;
}

static int dk_get_oauth_token(const char *username, const char *password,
                              const char *vanity, const char *customer_token,
                              char *tok_out, size_t tok_cap) {
	uint64_t now = dk_now_ms();
	pthread_mutex_lock(&g_dk_mu);
	if (g_dk_token[0] && g_dk_token_exp_ms > now &&
	    strcmp(g_dk_token_user, username) == 0) {
		int n = snprintf(tok_out, tok_cap, "%s", g_dk_token);
		pthread_mutex_unlock(&g_dk_mu);
		return (n > 0 && (size_t)n < tok_cap) ? 0 : -1;
	}
	pthread_mutex_unlock(&g_dk_mu);

	const char *oauth_url = holt_cred_get("HOLT_DYKNOW_OAUTH_URL");
	if (!oauth_url || !oauth_url[0]) oauth_url = HOLT_DYKNOW_DEFAULT_OAUTH_URL;
	if (!holt_fp_urlguard_check_https_url_impl(oauth_url)) return -1;

	char req_body[1024];
	if (holt_fp_dyknow_build_oauth_body(username, password, vanity, customer_token,
	                                    req_body, sizeof(req_body)) != 0) {
		holt_secure_zero(req_body, sizeof(req_body));
		return -1;
	}

	const char *client_auth = holt_cred_get(HOLT_DYKNOW_CLIENT_BASIC_AUTH_ENV);
	if (!client_auth || !client_auth[0]) {
		client_auth = HOLT_DYKNOW_CLIENT_BASIC_AUTH;
	}
	if (!client_auth || !client_auth[0] || !holt_fp_urlguard_header_val_ok_impl(client_auth)) {
		holt_secure_zero(req_body, sizeof(req_body));
		return -1;
	}

	char auth_hdr[256];
	int an;
	if (strncasecmp(client_auth, "Basic ", 6) == 0) {
		an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: %s", client_auth);
	} else {
		an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Basic %s", client_auth);
	}
	if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
		holt_secure_zero(req_body, sizeof(req_body));
		holt_secure_zero(auth_hdr, sizeof(auth_hdr));
		return -1;
	}

	char resp[HOLT_DYKNOW_RESP_CAP];
	long code = 0;
	int req_rc = dk_http_request("POST", oauth_url, req_body, auth_hdr, resp, sizeof(resp), &code);
	holt_secure_zero(req_body, sizeof(req_body));
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));
	if (req_rc != 0) {
		holt_secure_zero(resp, sizeof(resp));
		return -1;
	}

	char tok[DK_TOKEN_CAP];
	if (holt_fp_dyknow_parse_oauth_response(resp, strlen(resp), tok, sizeof(tok)) != 0) {
		holt_secure_zero(resp, sizeof(resp));
		holt_secure_zero(tok, sizeof(tok));
		return -1;
	}
	holt_secure_zero(resp, sizeof(resp));

	pthread_mutex_lock(&g_dk_mu);
	snprintf(g_dk_token, sizeof(g_dk_token), "%s", tok);
	snprintf(g_dk_token_user, sizeof(g_dk_token_user), "%s", username);
	g_dk_token_exp_ms = now + 1800u * 1000u;
	pthread_mutex_unlock(&g_dk_mu);

	int n = snprintf(tok_out, tok_cap, "%s", tok);
	holt_secure_zero(tok, sizeof(tok));
	return (n > 0 && (size_t)n < tok_cap) ? 0 : -1;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_dyknow_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !dk_is_safe_host(host, strlen(host))) return -1;

	const char *plan_env = holt_cred_get("HOLT_DYKNOW_PLAN_JSON");
	if (plan_env && plan_env[0]) {
		size_t plen = 0;
		char *plan_buf = dk_load_plan_source(plan_env, &plen);
		if (!plan_buf) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: failed to load HOLT_DYKNOW_PLAN_JSON");
			return -1;
		}
		int rc = holt_fp_dyknow_eval_plan(plan_buf, plen, canonical_url, host, out);
		free(plan_buf);
		if (rc != 0) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: invalid Dyknow blocking plan JSON");
		}
		return rc;
	}

	const char *direct_tok = holt_cred_get("HOLT_DYKNOW_ACCESS_TOKEN");
	const char *username = holt_cred_get("HOLT_DYKNOW_USERNAME");
	const char *customer_token = holt_cred_get("HOLT_DYKNOW_CUSTOMER_TOKEN");
	if ((!direct_tok || !direct_tok[0]) &&
	    (!username || !username[0] || !customer_token || !customer_token[0])) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Needs HOLT_DYKNOW_PLAN_JSON or HOLT_DYKNOW_USERNAME + HOLT_DYKNOW_CUSTOMER_TOKEN");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	char tok[DK_TOKEN_CAP];
	if (direct_tok && direct_tok[0]) {
		int n = snprintf(tok, sizeof(tok), "%s", direct_tok);
		if (n <= 0 || (size_t)n >= sizeof(tok)) {
			holt_secure_zero(tok, sizeof(tok));
			return -1;
		}
	} else {
		const char *password = holt_cred_get("HOLT_DYKNOW_PASSWORD");
		const char *vanity = holt_cred_get("HOLT_DYKNOW_VANITY");
		if (dk_get_oauth_token(username, password, vanity, customer_token,
		                       tok, sizeof(tok)) != 0) {
			holt_secure_zero(tok, sizeof(tok));
			snprintf(out->category, sizeof(out->category), "Probe error: Dyknow OAuth failure");
			return -1;
		}
	}

	const char *api_base = holt_cred_get("HOLT_DYKNOW_API_BASE");
	if (!api_base || !api_base[0]) api_base = HOLT_DYKNOW_DEFAULT_API_BASE;
	if (!holt_fp_urlguard_check_https_url_impl(api_base)) {
		holt_secure_zero(tok, sizeof(tok));
		snprintf(out->category, sizeof(out->category), "Probe error: Dyknow API base invalid");
		return -1;
	}
	size_t blen = strlen(api_base);
	while (blen > 0 && api_base[blen - 1u] == '/') blen--;

	char enc_tok[DK_TOKEN_CAP * 3u];
	if (holt_fp_urlguard_percent_encode_impl(tok, enc_tok, sizeof(enc_tok)) != 0) {
		holt_secure_zero(tok, sizeof(tok));
		holt_secure_zero(enc_tok, sizeof(enc_tok));
		snprintf(out->category, sizeof(out->category), "Probe error: Dyknow token encode failure");
		return -1;
	}
	holt_secure_zero(tok, sizeof(tok));

	char user_url[DK_TOKEN_CAP * 3u + 320u];
	int un = snprintf(user_url, sizeof(user_url),
	                  "%.*s/v1/users/get?id=me&access_token=%s",
	                  (int)blen, api_base, enc_tok);
	holt_secure_zero(enc_tok, sizeof(enc_tok));
	if (un <= 0 || (size_t)un >= sizeof(user_url)) {
		holt_secure_zero(user_url, sizeof(user_url));
		return -1;
	}

	char resp[HOLT_DYKNOW_RESP_CAP];
	long code = 0;
	int req_rc = dk_http_request("GET", user_url, NULL, NULL, resp, sizeof(resp), &code);
	holt_secure_zero(user_url, sizeof(user_url));
	if (req_rc != 0) {
		if (code == 401) {
			holt_fp_dyknow_token_cache_free();
		}
		snprintf(out->category, sizeof(out->category), "Probe error: Dyknow HTTP %ld", code);
		return -1;
	}

	/*
	 * Authenticated against api.dyknow.me/v1/users/get, but Dyknow has no static
	 * URL categorization endpoint; blocking only occurs during an active teacher
	 * classroom broadcast (SignalR dyknow.me/application_blocking). Without a
	 * seeded HOLT_DYKNOW_PLAN_JSON, UrlFilter.isAllowAll() allows all URLs.
	 */
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Dyknow Cloud: no active blocking plan");
	return 0;
#else
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_dyknow_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!holt_fp_dyknow_is_configured()) {
		return 1;
	}
	holt_filter_provider_ops ops = {
		.name = "dyknow-cloud-plan",
		.auth = "env",
		.check = holt_fp_dyknow_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DYKNOW_SLUG, &ops, NULL);
}
