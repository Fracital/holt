/*
 * src/c/filter_probe_scamadviser.c - ScamAdviser trust-score HTML probe.
 */
#include "filter_probe_scamadviser.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int sa_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static int sa_starts_with_ci(const char *s, size_t rem, const char *lit) {
	size_t n = strlen(lit);
	if (rem < n) return 0;
	for (size_t i = 0; i < n; i++) {
		if (tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i])) return 0;
	}
	return 1;
}

static const char *sa_find_bytes(const char *hay, size_t hay_len, const char *needle) {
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

static int sa_contains_ci(const char *hay, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen == 0 || hay_len < nlen) return 0;
	size_t limit = hay_len - nlen;
	for (size_t i = 0; i <= limit; i++) {
		if (sa_starts_with_ci(hay + i, hay_len - i, needle)) return 1;
	}
	return 0;
}

static const char *sa_skip_delim(const char *p, const char *end) {
	while (p < end) {
		size_t rem = (size_t)(end - p);
		if (isspace((unsigned char)*p) || *p == '"') {
			p++;
		} else if (rem >= 2 && p[0] == '\\' && p[1] == '"') {
			p += 2;
		} else if (rem >= 6 && memcmp(p, "&quot;", 6) == 0) {
			p += 6;
		} else {
			break;
		}
	}
	return p;
}

int holt_fp_scamadviser_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !sa_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_SCAMADVISER_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_SCAMADVISER_ENDPOINT;

	int n = snprintf(url_out, cap, "%s/%s", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_scamadviser_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: ScamAdviser empty response");
		return -1;
	}

	const char *key = "trustScoreColor";
	size_t key_len = strlen(key);
	const char *end = body + len;
	const char *cur = body;

	while (cur < end) {
		const char *p = sa_find_bytes(cur, (size_t)(end - cur), key);
		if (!p) break;

		p += key_len;
		cur = p;

		p = sa_skip_delim(p, end);
		if (p >= end || *p != ':') continue;
		p++;
		p = sa_skip_delim(p, end);

		size_t rem = (size_t)(end - p);
		if (sa_starts_with_ci(p, rem, "red")) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Low Trust (Red)");
			return 0;
		}
		if (sa_starts_with_ci(p, rem, "yellow")) {
			out->verdict = HOLT_VERDICT_WARN;
			snprintf(out->category, sizeof(out->category), "Medium Trust (Yellow)");
			return 0;
		}
		if (sa_starts_with_ci(p, rem, "green")) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "High Trust (Green)");
			return 0;
		}
	}

	if (sa_contains_ci(body, len, "<html") ||
	    sa_contains_ci(body, len, "<!doctype") ||
	    sa_contains_ci(body, len, "scamadviser")) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unscored");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: ScamAdviser non-HTML response");
	return -1;
}

#ifdef HOLT_HAVE_CURL

#define HOLT_SCAMADVISER_MAX_BODY 262144u

typedef struct sa_resp_buf {
	char *data;
	size_t cap;
	size_t len;
} sa_resp_buf;

static size_t sa_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	sa_resp_buf *rb = (sa_resp_buf *)userdata;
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

int holt_fp_scamadviser_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !sa_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SCAMADVISER_SOURCE);

	char url[768];
	if (holt_fp_scamadviser_build_url(host, url, sizeof(url)) != 0) return -1;

	char *buf = (char *)malloc(HOLT_SCAMADVISER_MAX_BODY);
	if (!buf) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: ScamAdviser out of memory");
		return -1;
	}
	buf[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(buf);
		return -1;
	}

	sa_resp_buf rb = { .data = buf, .cap = HOLT_SCAMADVISER_MAX_BODY, .len = 0 };

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sa_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	// The check page is a full Inertia render of the site's shell: measured from the
	// edge it takes 2.1s to 5.7s, so a shorter budget turned every run into a timeout
	// and ScamAdviser was the only vendor that reported an error on a clean host.
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 8000L);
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
		snprintf(out->category, sizeof(out->category),
		         rc == CURLE_OPERATION_TIMEDOUT
		             ? "Probe error: ScamAdviser timeout"
		             : "Probe error: ScamAdviser transport failure");
		return -1;
	}
	if (status != 200) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: ScamAdviser HTTP %ld", status);
		return -1;
	}

	int prc = holt_fp_scamadviser_parse_response(rb.data, rb.len, out);
	free(buf);
	return prc;
}

int holt_fp_scamadviser_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SCAMADVISER_SOURCE,
		.auth = "none",
		.check = holt_fp_scamadviser_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SCAMADVISER_SLUG, &ops, NULL);
}

#else

int holt_fp_scamadviser_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_scamadviser_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
