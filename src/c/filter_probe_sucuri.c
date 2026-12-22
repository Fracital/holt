/*
 * src/c/filter_probe_sucuri.c - Sucuri SiteCheck v3 URL probe.
 */
#include "filter_probe_sucuri.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int sc_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static const char *sc_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

/* Locate the value start for a direct key inside the JSON object starting at obj. */
static const char *sc_find_object_key(const char *obj, const char *key) {
	if (!obj || !key) return NULL;
	const char *p = sc_skip_ws(obj);
	if (*p != '{') return NULL;
	p++;

	size_t klen = strlen(key);
	int depth = 1;
	while (*p && depth > 0) {
		p = sc_skip_ws(p);
		if (*p == '"') {
			const char *kstart = p + 1;
			p++;
			while (*p && *p != '"') {
				if (*p == '\\' && p[1]) p++;
				p++;
			}
			size_t cur_len = (size_t)(p - kstart);
			if (*p == '"') p++;
			p = sc_skip_ws(p);
			if (*p == ':') {
				p = sc_skip_ws(p + 1);
				if (depth == 1 && cur_len == klen && memcmp(kstart, key, klen) == 0) {
					return p;
				}
				continue;
			}
			continue;
		}
		if (*p == '{' || *p == '[') {
			depth++;
		} else if (*p == '}' || *p == ']') {
			depth--;
		}
		p++;
	}
	return NULL;
}

int holt_fp_sucuri_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !sc_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_SUCURI_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_SUCURI_ENDPOINT;

	int un = snprintf(url_out, cap, "%s?scan=%s", endpoint, host);
	return (un > 0 && (size_t)un < cap) ? 0 : -1;
}

int holt_fp_sucuri_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sucuri empty response");
		return -1;
	}

	char buf[16384];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *bl = sc_find_object_key(buf, "blacklists");
	if (bl && *bl == '[') {
		const char *entry = sc_skip_ws(bl + 1);
		if (*entry == '{') {
			char vendor[64] = { 0 };
			(void)holt_json_get_string(entry, "vendor", vendor, sizeof(vendor));
			out->verdict = HOLT_VERDICT_BLOCK;
			if (vendor[0]) {
				snprintf(out->category, sizeof(out->category), "Blacklisted (%s)", vendor);
			} else {
				snprintf(out->category, sizeof(out->category), "Blacklisted");
			}
			return 0;
		}
	}

	const char *warnings = sc_find_object_key(buf, "warnings");
	if (warnings && *warnings == '{') {
		const char *sec_warn = sc_find_object_key(warnings, "security");
		if (sec_warn && *sec_warn == '{') {
			const char *malware = sc_find_object_key(sec_warn, "malware");
			if (malware) {
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "Malware Detected");
				return 0;
			}
		}
	}

	const char *ratings = sc_find_object_key(buf, "ratings");
	if (ratings && *ratings == '{') {
		const char *sec_rating = sc_find_object_key(ratings, "security");
		if (sec_rating && *sec_rating == '{') {
			char rating[16] = { 0 };
			if (holt_json_get_string(sec_rating, "rating", rating, sizeof(rating)) == 0 &&
			    rating[0]) {
				char ch = (char)toupper((unsigned char)rating[0]);
				if (ch == 'D' || ch == 'E') {
					out->verdict = HOLT_VERDICT_WARN;
					snprintf(out->category, sizeof(out->category), "Security Rating %c", ch);
					return 0;
				}
				if (ch == 'A' || ch == 'B' || ch == 'C') {
					out->verdict = HOLT_VERDICT_ALLOW;
					snprintf(out->category, sizeof(out->category), "Clean (Rating %c)", ch);
					return 0;
				}
			}
		}
	}

	if (holt_json_has_key(buf, "site")) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: Sucuri unexpected response");
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct sc_resp_buf {
	char data[16384];
	size_t len;
} sc_resp_buf;

static size_t sc_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	sc_resp_buf *rb = (sc_resp_buf *)userdata;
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

int holt_fp_sucuri_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !sc_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SUCURI_SOURCE);

	char url[512];
	if (holt_fp_sucuri_build_url(host, url, sizeof(url)) != 0) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	sc_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sc_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 6000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sucuri transport failure");
		return -1;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sucuri HTTP %ld", status);
		return -1;
	}

	return holt_fp_sucuri_parse_response(rb.data, rb.len, out);
}

int holt_fp_sucuri_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SUCURI_SOURCE,
		.auth = "none",
		.check = holt_fp_sucuri_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SUCURI_SLUG, &ops, NULL);
}

#else

int holt_fp_sucuri_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_sucuri_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
