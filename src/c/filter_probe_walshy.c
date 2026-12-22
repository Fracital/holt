/*
 * src/c/filter_probe_walshy.c - Walshy bad domain probe.
 *
 * Route (unauthenticated POST):
 *   POST https://bad-domains.walshy.dev/check
 *   body {"domain":"<host>"}
 *
 * The body is {"badDomain":true|false}. When it is true the answer also
 * carries a "detection" field naming where the domain was seen, for example
 * "discord".
 */
#include "filter_probe_walshy.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int wsh_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_walshy_build_body(const char *host, char *body_out, size_t cap) {
	if (!host || !host[0] || !body_out || cap == 0 || !wsh_is_safe_host(host)) return -1;

	int n = snprintf(body_out, cap, "{\"domain\":\"%s\"}", host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

/* Reads a JSON string value for key, unescaping the two escapes that matter here. */
static const char *wsh_find_string(const char *body, size_t len, const char *key, char *out,
                                  size_t out_cap) {
	if (!body || !key || !out || out_cap == 0) return NULL;

	size_t klen = strlen(key);
	for (size_t i = 0; i + klen < len; i++) {
		if (body[i] != '"') continue;
		if (memcmp(body + i + 1, key, klen) != 0) continue;
		if (body[i + 1 + klen] != '"') continue;

		size_t j = i + 2 + klen;
		while (j < len && isspace((unsigned char)body[j])) j++;
		if (j >= len || body[j] != ':') continue;
		j++;
		while (j < len && isspace((unsigned char)body[j])) j++;
		if (j >= len || body[j] != '"') continue;
		j++;

		size_t o = 0;
		while (j < len && body[j] != '"') {
			char c = body[j];
			if (c == '\\' && j + 1 < len) {
				j++;
				char e = body[j];
				c = (e == 'n') ? '\n' : (e == 't') ? '\t' : (e == 'r') ? '\r' : e;
			}
			if (o + 1 < out_cap) out[o++] = c;
			j++;
		}
		out[o] = '\0';
		return out;
	}
	return NULL;
}

/* Finds the boolean value of key, for example "badDomain":true. */
static int wsh_find_bool(const char *body, size_t len, const char *key, int *out_val) {
	if (!body || !key || !out_val) return -1;

	size_t klen = strlen(key);
	for (size_t i = 0; i + klen < len; i++) {
		if (body[i] != '"') continue;
		if (memcmp(body + i + 1, key, klen) != 0) continue;
		if (body[i + 1 + klen] != '"') continue;

		size_t j = i + 2 + klen;
		while (j < len && isspace((unsigned char)body[j])) j++;
		if (j >= len || body[j] != ':') continue;
		j++;
		while (j < len && isspace((unsigned char)body[j])) j++;
		if (j >= len) return -1;

		if (strncmp(body + j, "true", 4) == 0) {
			*out_val = 1;
			return 0;
		}
		if (strncmp(body + j, "false", 5) == 0) {
			*out_val = 0;
			return 0;
		}
		return -1;
	}
	return -1;
}

int holt_fp_walshy_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Walshy empty response");
		return -1;
	}

	int bad = 0;
	if (wsh_find_bool(body, len, "badDomain", &bad) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Walshy malformed body");
		return -1;
	}

	if (bad) {
		char detection[64];
		if (wsh_find_string(body, len, "detection", detection, sizeof(detection)) && detection[0]) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Bad Domain (%s)", detection);
		} else {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Bad Domain");
		}
		return 0;
	}

	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Not Listed");
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct wsh_resp_buf {
	char data[4096];
	size_t len;
} wsh_resp_buf;

static size_t wsh_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	wsh_resp_buf *rb = (wsh_resp_buf *)userdata;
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

int holt_fp_walshy_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !wsh_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_WALSHY_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_WALSHY_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_WALSHY_ENDPOINT;

	char req_body[512];
	if (holt_fp_walshy_build_body(host, req_body, sizeof(req_body)) != 0) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	wsh_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *hdrs = curl_slist_append(NULL, "Content-Type: application/json");
	if (hdrs) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(req_body));
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wsh_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);
	if (hdrs) curl_slist_free_all(hdrs);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Walshy transport failure");
		return -1;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Walshy HTTP %ld", status);
		return -1;
	}

	return holt_fp_walshy_parse_response(rb.data, rb.len, out);
}

int holt_fp_walshy_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_WALSHY_SOURCE,
		.auth = "none",
		.check = holt_fp_walshy_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_WALSHY_SLUG, &ops, NULL);
}

#else

int holt_fp_walshy_check(void *ud, const holt_filter_vendor_info *vendor,
                         const char *canonical_url, const char *host,
                         holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_walshy_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
