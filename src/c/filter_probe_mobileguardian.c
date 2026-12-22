/*
 * src/c/filter_probe_mobileguardian.c - Mobile Guardian URL filter API probe.
 *
 * Implements the Mobile Guardian urlIsAllowed API recovered from the official
 * Mobile Guardian client package (com.mobiflock.mobileguardian v2.10.74):
 *
 *   GET https://<api_host>/json?sig=<device_signature>&ver=2.0&action=urlIsAllowed&uri=<url>
 *
 * Response shapes observed and recovered from UrlCheck / DataHelp /
 * BooleanTypeAdapterNew / UrlCheckDeserializer:
 *   Blocked:
 *     {"status":1,"message":"Blocked","data":{"categories":["Pornography"],
 *      "full_message":"Blocked by category","profile":"Default","url":""}}
 *   Allowed:
 *     {"status":0,"message":"Allowed","data":{"categories":["Education"]}}
 *   Unenrolled / unconfigured device sig:
 *     {"status":0,"message":"No Config","data":"No webfilter configuration for this device"}
 *   Missing sig:
 *     {"error":{"code":"MG-EXCEPTION","http_code":400,"message":"..."}}
 *
 * When HOLT_MOBILEGUARDIAN_DEVICE_SIG is absent or empty,
 * holt_fp_mobileguardian_register() returns 1 without registering a provider
 * so holt reports Mobile Guardian as unconfigured.
 */
#include "filter_probe_mobileguardian.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define MG_CONNECT_TIMEOUT_MS 2000L
#define MG_HTTP_TIMEOUT_MS    5000L
#define MG_USER_AGENT         "holt-mobileguardian/1.0"

int holt_fp_mobileguardian_is_configured(void) {
	const char *sig = holt_cred_get("HOLT_MOBILEGUARDIAN_DEVICE_SIG");
	return (sig && sig[0]) ? 1 : 0;
}

static int mg_is_safe_host(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[len - 1u] == '.' || s[len - 1u] == '-') return 0;
	return 1;
}

static int mg_url_encode(const char *src, char *out, size_t cap) {
	static const char hex[] = "0123456789ABCDEF";
	if (!src || !out || cap == 0) return -1;
	size_t pos = 0;
	for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (pos + 1u >= cap) return -1;
			out[pos++] = (char)c;
		} else {
			if (pos + 3u >= cap) return -1;
			out[pos++] = '%';
			out[pos++] = hex[(c >> 4) & 0x0Fu];
			out[pos++] = hex[c & 0x0Fu];
		}
	}
	out[pos] = '\0';
	return 0;
}

int holt_fp_mobileguardian_build_url(const char *api_base, const char *sig,
                                     const char *target_url, char *out, size_t cap) {
	if (!sig || !sig[0] || !target_url || !target_url[0] || !out || cap < 64u) return -1;

	const char *base = (api_base && api_base[0]) ? api_base : HOLT_MOBILEGUARDIAN_DEFAULT_API_BASE;
	if (strncasecmp(base, "https://", 8) == 0) {
		base += 8;
	} else if (strncasecmp(base, "http://", 7) == 0) {
		return -1;
	}

	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;
	/* Allow callers to pass ".../json" explicitly without doubling the path. */
	if (blen > 5u && strncasecmp(base + blen - 5u, "/json", 5) == 0) {
		blen -= 5u;
		while (blen > 0 && base[blen - 1u] == '/') blen--;
	}
	if (!mg_is_safe_host(base, blen)) return -1;

	char enc_sig[512];
	char enc_uri[1024];
	if (mg_url_encode(sig, enc_sig, sizeof(enc_sig)) != 0) return -1;
	if (mg_url_encode(target_url, enc_uri, sizeof(enc_uri)) != 0) return -1;

	int n = snprintf(out, cap,
	                 "https://%.*s/json?sig=%s&ver=%s&action=%s&uri=%s",
	                 (int)blen, base, enc_sig,
	                 HOLT_MOBILEGUARDIAN_API_VERSION,
	                 HOLT_MOBILEGUARDIAN_API_ACTION,
	                 enc_uri);
	if (n <= 0 || (size_t)n >= cap) return -1;
	return 0;
}

/* Skip a JSON value starting at *pp (object, array, string, or primitive). */
static const char *mg_json_skip_value(const char *p) {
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
				p = mg_json_skip_value(p);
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

/*
 * Find top-level key in a JSON object starting at `obj` (pointing at '{').
 * Returns pointer to the start of the key's value, or NULL if not found.
 */
static const char *mg_json_obj_find(const char *obj, const char *key) {
	if (!obj || !key || !*key) return NULL;
	const char *p = obj;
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
		p = mg_json_skip_value(p);
		if (!p) return NULL;
	}
	return NULL;
}

/* Parse a JSON string starting at `p` (must point to '"') into `out`. */
static int mg_json_read_string(const char *p, char *out, size_t cap, const char **end_out) {
	if (!p || *p != '"' || !out || cap == 0) return -1;
	p++;
	size_t pos = 0;
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\' && *p) {
			char esc = *p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'n':  ch = ' '; break;
			case 'r':  ch = ' '; break;
			case 't':  ch = ' '; break;
			default:   ch = esc; break;
			}
		}
		if (pos + 1u < cap) {
			out[pos++] = ch;
		}
	}
	if (*p != '"') return -1;
	out[pos] = '\0';
	if (end_out) *end_out = p + 1;
	return 0;
}

/* Join a JSON string array starting at `p` (must point to '[') with ", ". */
static int mg_json_read_string_array(const char *p, char *out, size_t cap) {
	if (!p || *p != '[' || !out || cap == 0) return -1;
	p++;
	out[0] = '\0';
	size_t pos = 0;
	int count = 0;
	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (*p == ']') return count;
		if (*p != '"') return -1;
		char item[128];
		const char *next = NULL;
		if (mg_json_read_string(p, item, sizeof(item), &next) != 0) return -1;
		p = next;
		if (item[0] != '\0') {
			size_t ilen = strlen(item);
			if (count > 0) {
				if (pos + 2u < cap) {
					out[pos++] = ',';
					out[pos++] = ' ';
				}
			}
			for (size_t i = 0; i < ilen && pos + 1u < cap; i++) {
				out[pos++] = item[i];
			}
			out[pos] = '\0';
			count++;
		}
	}
	return -1;
}

static int mg_is_no_config_str(const char *s) {
	if (!s || !s[0]) return 0;
	if (strcasecmp(s, "No Config") == 0) return 1;
	if (strstr(s, "No webfilter configuration") != NULL) return 1;
	if (strstr(s, "no webfilter configuration") != NULL) return 1;
	return 0;
}

int holt_fp_mobileguardian_parse_response(const char *body, size_t len,
                                          holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	/* Copy to NUL-terminated buffer so all string helpers stay bounded. */
	char buf[HOLT_MOBILEGUARDIAN_RESP_CAP];
	size_t copy_len = (len < sizeof(buf) - 1u) ? len : (sizeof(buf) - 1u);
	memcpy(buf, body, copy_len);
	buf[copy_len] = '\0';

	const char *p = buf;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '{') return -1;

	/* Reject explicit API error payloads: {"error":{"code":"MG-EXCEPTION",...}} */
	if (mg_json_obj_find(p, "error") != NULL) return -1;

	/* Parse `status`: integer (0/1) or boolean (false/true). */
	const char *status_v = mg_json_obj_find(p, "status");
	if (!status_v) return -1;

	int is_blocked = -1;
	if (strncmp(status_v, "true", 4) == 0 &&
	    (status_v[4] == '\0' || status_v[4] == ',' || status_v[4] == '}' ||
	     isspace((unsigned char)status_v[4]))) {
		is_blocked = 1;
	} else if (strncmp(status_v, "false", 5) == 0 &&
	           (status_v[5] == '\0' || status_v[5] == ',' || status_v[5] == '}' ||
	            isspace((unsigned char)status_v[5]))) {
		is_blocked = 0;
	} else if (isdigit((unsigned char)*status_v)) {
		char *endptr = NULL;
		long sval = strtol(status_v, &endptr, 10);
		if (endptr == status_v ||
		    (*endptr != '\0' && *endptr != ',' && *endptr != '}' &&
		     !isspace((unsigned char)*endptr))) {
			return -1;
		}
		if (sval == 0) {
			is_blocked = 0;
		} else if (sval == 1) {
			is_blocked = 1;
		} else {
			return -1;
		}
	} else {
		return -1;
	}

	char msg[128];
	msg[0] = '\0';
	const char *msg_v = mg_json_obj_find(p, "message");
	if (msg_v && *msg_v == '"') {
		if (mg_json_read_string(msg_v, msg, sizeof(msg), NULL) != 0) {
			msg[0] = '\0';
		}
	}

	/*
	 * An unenrolled or unconfigured device signature returns:
	 *   {"status":0,"message":"No Config","data":"No webfilter configuration for this device"}
	 * Fail closed (error) rather than reporting a false ALLOW.
	 */
	if (mg_is_no_config_str(msg)) return -1;

	char cats[128];
	char full_msg[128];
	cats[0] = '\0';
	full_msg[0] = '\0';

	const char *data_v = mg_json_obj_find(p, "data");
	if (data_v) {
		if (*data_v == '"') {
			char data_str[192];
			if (mg_json_read_string(data_v, data_str, sizeof(data_str), NULL) == 0) {
				if (mg_is_no_config_str(data_str)) return -1;
			}
		} else if (*data_v == '{') {
			const char *cats_v = mg_json_obj_find(data_v, "categories");
			if (cats_v && *cats_v == '[') {
				if (mg_json_read_string_array(cats_v, cats, sizeof(cats)) < 0) {
					cats[0] = '\0';
				}
			}
			const char *fm_v = mg_json_obj_find(data_v, "full_message");
			if (fm_v && *fm_v == '"') {
				if (mg_json_read_string(fm_v, full_msg, sizeof(full_msg), NULL) != 0) {
					full_msg[0] = '\0';
				}
			}
		}
	}

	out->verdict = is_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	const char *label = NULL;
	if (cats[0] != '\0') {
		label = cats;
	} else if (full_msg[0] != '\0') {
		label = full_msg;
	} else if (msg[0] != '\0') {
		label = msg;
	} else {
		label = is_blocked ? "Blocked" : "Allowed";
	}
	snprintf(out->category, sizeof(out->category), "%s", label);
	return 0;
}

#ifdef HOLT_HAVE_CURL

struct mg_buf {
	char *data;
	size_t len;
	size_t cap;
};

static size_t mg_curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
	struct mg_buf *b = (struct mg_buf *)userdata;
	size_t n = size * nmemb;
	if (!b || !b->data || b->cap == 0) return 0;
	size_t avail = (b->cap - 1u > b->len) ? (b->cap - 1u - b->len) : 0u;
	size_t take = (n < avail) ? n : avail;
	if (take > 0) {
		memcpy(b->data + b->len, ptr, take);
		b->len += take;
		b->data[b->len] = '\0';
	}
	return n;
}

static int mg_http_get(const char *url, char *resp, size_t resp_cap, long *http_code_out) {
	if (!url || !resp || resp_cap == 0) return -1;
	resp[0] = '\0';
	if (http_code_out) *http_code_out = 0;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct mg_buf buf = { .data = resp, .len = 0, .cap = resp_cap };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, MG_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, MG_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, MG_HTTP_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, mg_curl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);

	CURLcode rc = curl_easy_perform(curl);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
	}
	if (http_code_out) *http_code_out = code;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || code < 200L || code >= 300L) return -1;
	return 0;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_mobileguardian_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !mg_is_safe_host(host, strlen(host))) return -1;

	const char *sig = holt_cred_get("HOLT_MOBILEGUARDIAN_DEVICE_SIG");
	if (!sig || !sig[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Needs HOLT_MOBILEGUARDIAN_DEVICE_SIG (enrolled Mobile Guardian device signature)");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	char target[512];
	if (canonical_url &&
	    (strncasecmp(canonical_url, "https://", 8) == 0 ||
	     strncasecmp(canonical_url, "http://", 7) == 0)) {
		int tn = snprintf(target, sizeof(target), "%s", canonical_url);
		if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;
	} else {
		int tn = snprintf(target, sizeof(target), "https://%s/", host);
		if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;
	}

	const char *api_base = holt_cred_get("HOLT_MOBILEGUARDIAN_API_BASE");
	char url[2048];
	if (holt_fp_mobileguardian_build_url(api_base, sig, target, url, sizeof(url)) != 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Mobile Guardian API base invalid");
		return -1;
	}

	char resp[HOLT_MOBILEGUARDIAN_RESP_CAP];
	long code = 0;
	if (mg_http_get(url, resp, sizeof(resp), &code) != 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Mobile Guardian HTTP %ld", code);
		return -1;
	}

	if (holt_fp_mobileguardian_parse_response(resp, strlen(resp), out) != 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Mobile Guardian unconfigured sig or parse failure");
		return -1;
	}
	return 0;
#else
	(void)canonical_url;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_mobileguardian_register(holt_filter_engine *eng) {
	if (!eng) return -1;
#ifdef HOLT_HAVE_CURL
	if (!holt_fp_mobileguardian_is_configured()) {
		return 1;
	}
	holt_filter_provider_ops ops = {
		.name = "mobileguardian-api",
		.auth = "env",
		.check = holt_fp_mobileguardian_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_MOBILEGUARDIAN_SLUG, &ops, NULL);
#else
	return 1;
#endif
}
