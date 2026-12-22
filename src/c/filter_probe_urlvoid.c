/*
 * src/c/filter_probe_urlvoid.c - URLVoid multi-engine scan HTML probe.
 */
#include "filter_probe_urlvoid.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int uv_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static const char *uv_find_bytes(const char *hay, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen == 0 || hay_len < nlen) return NULL;
	size_t limit = hay_len - nlen;
	for (size_t i = 0; i <= limit; i++) {
		if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
			return hay + i;
		}
	}
	return NULL;
}

int holt_fp_urlvoid_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !uv_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_URLVOID_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_URLVOID_ENDPOINT;

	int n = snprintf(url_out, cap, "%s/%s/", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_urlvoid_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: URLVoid empty response");
		return -1;
	}

	if (uv_find_bytes(body, len, "Report Not Found") != NULL ||
	    uv_find_bytes(body, len, "Report not found") != NULL) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Not scanned");
		return 0;
	}

	const char *prefix = "<span class=\"label label-";
	size_t prefix_len = strlen(prefix);
	const char *end = body + len;
	const char *cur = body;

	while (cur < end) {
		size_t rem = (size_t)(end - cur);
		const char *p = uv_find_bytes(cur, rem, prefix);
		if (!p) break;

		const char *cls = p + prefix_len;
		size_t cls_rem = (size_t)(end - cls);
		int valid_cls = 0;
		if (cls_rem >= 7 && memcmp(cls, "success", 7) == 0) valid_cls = 1;
		else if (cls_rem >= 6 && memcmp(cls, "danger", 6) == 0) valid_cls = 1;
		else if (cls_rem >= 7 && memcmp(cls, "warning", 7) == 0) valid_cls = 1;

		cur = cls;
		if (!valid_cls) continue;

		const char *gt = memchr(cls, '>', cls_rem < 64u ? cls_rem : 64u);
		if (!gt) continue;

		const char *q = gt + 1;
		while (q < end && isspace((unsigned char)*q)) q++;
		if (q >= end || !isdigit((unsigned char)*q)) continue;

		long detected = 0;
		while (q < end && isdigit((unsigned char)*q)) {
			detected = detected * 10 + (*q - '0');
			if (detected > 10000) break;
			q++;
		}
		if (q >= end || *q != '/') continue;
		q++;
		if (q >= end || !isdigit((unsigned char)*q)) continue;

		long total = 0;
		while (q < end && isdigit((unsigned char)*q)) {
			total = total * 10 + (*q - '0');
			if (total > 10000) break;
			q++;
		}
		while (q < end && isspace((unsigned char)*q)) q++;

		if (total > 0 && (size_t)(end - q) >= 7 && memcmp(q, "</span>", 7) == 0) {
			if (detected >= 2) {
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category),
				         "Malicious (%ld/%ld engines)", detected, total);
			} else if (detected == 1) {
				out->verdict = HOLT_VERDICT_WARN;
				snprintf(out->category, sizeof(out->category),
				         "Suspicious (1/%ld engines)", total);
			} else {
				out->verdict = HOLT_VERDICT_ALLOW;
				snprintf(out->category, sizeof(out->category),
				         "Clean (0/%ld)", total);
			}
			return 0;
		}
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: URLVoid score not found");
	return -1;
}

#ifdef HOLT_HAVE_CURL

#define HOLT_URLVOID_MAX_BODY 65536u

typedef struct uv_resp_buf {
	char *data;
	size_t cap;
	size_t len;
} uv_resp_buf;

static size_t uv_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	uv_resp_buf *rb = (uv_resp_buf *)userdata;
	size_t total = size * nmemb;
	size_t avail = (rb->len < rb->cap - 1u) ? (rb->cap - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

int holt_fp_urlvoid_check(void *ud, const holt_filter_vendor_info *vendor,
                          const char *canonical_url, const char *host,
                          holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !uv_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_URLVOID_SOURCE);

	char url[768];
	if (holt_fp_urlvoid_build_url(host, url, sizeof(url)) != 0) return -1;

	char *buf = (char *)malloc(HOLT_URLVOID_MAX_BODY);
	if (!buf) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: URLVoid out of memory");
		return -1;
	}
	buf[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(buf);
		return -1;
	}

	uv_resp_buf rb = { .data = buf, .cap = HOLT_URLVOID_MAX_BODY, .len = 0 };

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, uv_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 6000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: URLVoid transport failure");
		return -1;
	}
	if (status != 200) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: URLVoid HTTP %ld", status);
		return -1;
	}

	int prc = holt_fp_urlvoid_parse_response(rb.data, rb.len, out);
	free(buf);
	return prc;
}

int holt_fp_urlvoid_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_URLVOID_SOURCE,
		.auth = "none",
		.check = holt_fp_urlvoid_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_URLVOID_SLUG, &ops, NULL);
}

#else

int holt_fp_urlvoid_check(void *ud, const holt_filter_vendor_info *vendor,
                          const char *canonical_url, const char *host,
                          holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_urlvoid_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
