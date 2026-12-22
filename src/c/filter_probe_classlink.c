/*
 * src/c/filter_probe_classlink.c - ClassLink Analytics+ credential-ready probe.
 *
 * ClassLink Analytics+ (v0.6.6) and ClassLink OneClick (v12.7) are SSO and
 * usage-analytics extensions with zero webRequest/DNR blocking capability and
 * no URL categorization API. This provider implements the exact Analytics+
 * ingest request shapes so the slot lights up when HOLT_CLASSLINK_GWS_TOKEN or
 * HOLT_CLASSLINK_ANON_TOKEN is set, while reporting telemetry-only responses
 * honestly as HOLT_VERDICT_UNKNOWN.
 */
#include "filter_probe_classlink.h"
#include "holt/filter_creds.h"
#include "filter_probe_urlguard.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define CL_CONNECT_TIMEOUT_MS 2000L
#define CL_HTTP_TIMEOUT_MS    5000L
#define CL_USER_AGENT         "holt-classlink-analytics/1.0"

int holt_fp_classlink_is_configured(void) {
	const char *gws = holt_cred_get("HOLT_CLASSLINK_GWS_TOKEN");
	const char *anon = holt_cred_get("HOLT_CLASSLINK_ANON_TOKEN");
	return ((gws && gws[0]) || (anon && anon[0])) ? 1 : 0;
}

static int cl_is_safe_host(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[len - 1u] == '.' || s[len - 1u] == '-') return 0;
	return 1;
}

static int cl_is_safe_base_url(const char *base, size_t len) {
	if (!base || len < 9u || len > 256u) return 0;
	char buf[257];
	memcpy(buf, base, len);
	buf[len] = '\0';
	for (size_t i = 8u; i < len; i++) {
		unsigned char c = (unsigned char)buf[i];
		if (c == '?' || c == '#') return 0;
	}
	return holt_fp_urlguard_check_https_url_impl(buf);
}

static int cl_url_encode(const char *in, char *out, size_t cap) {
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

int holt_fp_classlink_build_launch_url(const char *api_base, const char *anon_token,
                                       char *out, size_t cap) {
	if (!out || cap < 32u) return -1;
	const char *base = (api_base && api_base[0]) ? api_base : HOLT_CLASSLINK_DEFAULT_API_BASE;
	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;
	if (!cl_is_safe_base_url(base, blen)) return -1;

	int n;
	if (anon_token && anon_token[0]) {
		char enc[512];
		if (cl_url_encode(anon_token, enc, sizeof(enc)) != 0) return -1;
		n = snprintf(out, cap, "%.*s%s?token=%s", (int)blen, base,
		             HOLT_CLASSLINK_ANON_LAUNCH_PATH, enc);
	} else {
		n = snprintf(out, cap, "%.*s%s", (int)blen, base, HOLT_CLASSLINK_URL_LAUNCH_PATH);
	}
	if (n <= 0 || (size_t)n >= cap) return -1;
	return 0;
}

/* Skip a JSON value starting at `p` (object, array, string, or primitive). */
static const char *cl_json_skip_value(const char *p) {
	if (!p) return NULL;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p == '"') {
		p++;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		return (*p == '"') ? (p + 1) : NULL;
	}
	if (*p == '{' || *p == '[') {
		char open_ch = *p;
		char close_ch = (open_ch == '{') ? '}' : ']';
		int depth = 1;
		p++;
		while (*p && depth > 0) {
			if (*p == '"') {
				p = cl_json_skip_value(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == open_ch) depth++;
			else if (*p == close_ch) depth--;
			p++;
		}
		return (depth == 0) ? p : NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
	return p;
}

/* Locate the value after a top-level `"key":` in a NUL-terminated JSON object. */
static const char *cl_json_find_key_value(const char *json, const char *key) {
	if (!json || !key || !*key) return NULL;
	const char *p = json;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '{') return NULL;
	p++;
	size_t klen = strlen(key);
	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (*p == '}' || *p == '\0') return NULL;
		if (*p != '"') return NULL;
		const char *kstart = p + 1;
		p++;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		if (*p != '"') return NULL;
		size_t cur_len = (size_t)(p - kstart);
		p++;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p != ':') return NULL;
		p++;
		while (*p && isspace((unsigned char)*p)) p++;
		if (cur_len == klen && memcmp(kstart, key, klen) == 0) {
			return p;
		}
		p = cl_json_skip_value(p);
		if (!p) return NULL;
	}
	return NULL;
}

static int cl_json_extract_string(const char *json, const char *key, char *out, size_t cap) {
	const char *v = cl_json_find_key_value(json, key);
	if (!v || *v != '"' || !out || cap == 0) return -1;
	v++;
	size_t k = 0;
	while (*v && *v != '"') {
		if (*v == '\\' && v[1]) v++;
		if (k + 1u < cap) out[k++] = *v;
		v++;
	}
	if (*v != '"') return -1;
	out[k] = '\0';
	return 0;
}

static int cl_json_extract_int(const char *json, const char *key, int *out) {
	const char *v = cl_json_find_key_value(json, key);
	if (!v || !out) return -1;
	char *end = NULL;
	long val = strtol(v, &end, 10);
	if (end == v) return -1;
	*out = (int)val;
	return 0;
}

static int cl_json_extract_bool(const char *json, const char *key, int *out) {
	const char *v = cl_json_find_key_value(json, key);
	if (!v || !out) return -1;
	if (strncmp(v, "true", 4) == 0 && !isalnum((unsigned char)v[4])) {
		*out = 1;
		return 0;
	}
	if (strncmp(v, "false", 5) == 0 && !isalnum((unsigned char)v[5])) {
		*out = 0;
		return 0;
	}
	return -1;
}

int holt_fp_classlink_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[HOLT_CLASSLINK_RESP_CAP];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *p = buf;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '{') return -1;

	/* Reject API error payloads such as {"statusCode":401,"error":"Unauthorized",...}. */
	int status_code = 0;
	if (cl_json_extract_int(buf, "statusCode", &status_code) == 0 && status_code >= 400) {
		return -1;
	}
	char err_str[64];
	if (cl_json_extract_string(buf, "error", err_str, sizeof(err_str)) == 0 && err_str[0]) {
		return -1;
	}

	/* Support explicit verdict fields if ClassLink or a custom endpoint returns them. */
	char cat[128] = { 0 };
	(void)cl_json_extract_string(buf, "category", cat, sizeof(cat));

	int blocked_flag = 0;
	if (cl_json_extract_bool(buf, "blocked", &blocked_flag) == 0) {
		out->verdict = blocked_flag ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         cat[0] ? cat : (blocked_flag ? "Blocked" : "Allowed"));
		return 0;
	}

	char action[64] = { 0 };
	if (cl_json_extract_string(buf, "action", action, sizeof(action)) == 0 ||
	    cl_json_extract_string(buf, "verdict", action, sizeof(action)) == 0) {
		if (strcasecmp(action, "block") == 0 || strcasecmp(action, "blocked") == 0 ||
		    strcasecmp(action, "deny") == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Blocked");
			return 0;
		}
		if (strcasecmp(action, "allow") == 0 || strcasecmp(action, "allowed") == 0 ||
		    strcasecmp(action, "pass") == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Allowed");
			return 0;
		}
		if (strcasecmp(action, "warn") == 0) {
			out->verdict = HOLT_VERDICT_WARN;
			snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Warn");
			return 0;
		}
	}

	/* Standard Analytics+ telemetry ingest response: {"domainToken":"...","sessionId":"..."}. */
	char domain_tok[256] = { 0 };
	char session_id[128] = { 0 };
	if (cl_json_extract_string(buf, "domainToken", domain_tok, sizeof(domain_tok)) == 0 &&
	    cl_json_extract_string(buf, "sessionId", session_id, sizeof(session_id)) == 0 &&
	    domain_tok[0] && session_id[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Analytics telemetry only (no URL verdict)");
		return 0;
	}

	return -1;
}

#ifdef HOLT_HAVE_CURL

struct cl_buf {
	char *data;
	size_t len;
	size_t cap;
};

static size_t cl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	struct cl_buf *b = (struct cl_buf *)userdata;
	if (!b || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t n = size * nmemb;
	if (b->len + n + 1u > b->cap) {
		size_t avail = (b->cap > b->len + 1u) ? (b->cap - b->len - 1u) : 0;
		if (avail > 0) {
			memcpy(b->data + b->len, ptr, avail);
			b->len += avail;
			b->data[b->len] = '\0';
		}
		return n;
	}
	memcpy(b->data + b->len, ptr, n);
	b->len += n;
	b->data[b->len] = '\0';
	return n;
}

static int cl_http_post(const char *url, const char *body, const char *auth_hdr,
                        const char *attr_hdr, char *resp_out, size_t resp_cap, long *code_out) {
	if (!url || !holt_fp_urlguard_check_https_url_impl(url)) return -1;
	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct cl_buf buf = { resp_out, 0, resp_cap };
	if (resp_cap > 0) resp_out[0] = '\0';

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json;charset=UTF-8");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (auth_hdr && auth_hdr[0]) {
		hdrs = curl_slist_append(hdrs, auth_hdr);
	}
	if (attr_hdr && attr_hdr[0]) {
		hdrs = curl_slist_append(hdrs, attr_hdr);
	}

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(body));
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, CL_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, CL_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, CL_HTTP_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);

	CURLcode rc = curl_easy_perform(curl);
	long code = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (code_out) *code_out = code;
	if (rc != CURLE_OK) return -1;
	return (code == 200) ? 0 : -1;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_classlink_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !cl_is_safe_host(host, strlen(host))) return -1;

	const char *gws = holt_cred_get("HOLT_CLASSLINK_GWS_TOKEN");
	const char *anon = holt_cred_get("HOLT_CLASSLINK_ANON_TOKEN");
	int use_gws = (gws && gws[0]) ? 1 : 0;
	int use_anon = (!use_gws && anon && anon[0]) ? 1 : 0;

	if (!use_gws && !use_anon) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Needs HOLT_CLASSLINK_GWS_TOKEN or HOLT_CLASSLINK_ANON_TOKEN "
		         "(Analytics+ telemetry only; no URL filter)");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	const char *api_base = holt_cred_get("HOLT_CLASSLINK_API_URL");
	char url[1024];
	if (holt_fp_classlink_build_launch_url(api_base, use_anon ? anon : NULL, url, sizeof(url)) !=
	    0) {
		snprintf(out->category, sizeof(out->category), "Probe error: ClassLink API URL invalid");
		return -1;
	}

	char req_body[384];
	int bn;
	if (use_anon) {
		bn = snprintf(req_body, sizeof(req_body), "{\"domain\":\"%s\",\"IPAddress\":\"0.0.0.0\"}",
		              host);
	} else {
		bn = snprintf(req_body, sizeof(req_body), "{\"domain\":\"%s\"}", host);
	}
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	char auth_hdr[1024] = { 0 };
	char attr_hdr[1024] = { 0 };
	if (use_gws) {
		if (!holt_fp_urlguard_header_val_ok_impl(gws)) {
			snprintf(out->category, sizeof(out->category), "Probe error: ClassLink token invalid");
			return -1;
		}
		int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: gws %s", gws);
		if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
			holt_secure_zero(auth_hdr, sizeof(auth_hdr));
			return -1;
		}
		const char *note = holt_cred_get("HOLT_CLASSLINK_ATTRIBUTION_NOTE");
		if (note && note[0]) {
			if (!holt_fp_urlguard_header_val_ok_impl(note)) {
				holt_secure_zero(auth_hdr, sizeof(auth_hdr));
				snprintf(out->category, sizeof(out->category),
				         "Probe error: ClassLink attribution header invalid");
				return -1;
			}
			int nn = snprintf(attr_hdr, sizeof(attr_hdr), "X-A-Plus-Attribution: %s", note);
			if (nn <= 0 || (size_t)nn >= sizeof(attr_hdr)) {
				holt_secure_zero(auth_hdr, sizeof(auth_hdr));
				holt_secure_zero(attr_hdr, sizeof(attr_hdr));
				return -1;
			}
		}
	}

	char resp[HOLT_CLASSLINK_RESP_CAP];
	long code = 0;
	int post_rc = cl_http_post(url, req_body, auth_hdr[0] ? auth_hdr : NULL,
	                           attr_hdr[0] ? attr_hdr : NULL, resp, sizeof(resp), &code);
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));
	holt_secure_zero(attr_hdr, sizeof(attr_hdr));
	holt_secure_zero(url, sizeof(url));
	if (post_rc != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: ClassLink HTTP %ld", code);
		return -1;
	}

	if (holt_fp_classlink_parse_response(resp, strlen(resp), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: ClassLink parse failure");
		return -1;
	}
	return 0;
#else
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_classlink_register(holt_filter_engine *eng) {
	if (!eng) return -1;
#ifdef HOLT_HAVE_CURL
	if (!holt_fp_classlink_is_configured()) {
		return 1;
	}
	holt_filter_provider_ops ops = {
		.name = "classlink-analytics-api",
		.auth = "env",
		.check = holt_fp_classlink_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_CLASSLINK_SLUG, &ops, NULL);
#else
	return 1;
#endif
}
