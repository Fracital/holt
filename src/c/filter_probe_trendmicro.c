/*
 * src/c/filter_probe_trendmicro.c - Trend Micro Site Safety Center HTML probe.
 */
#include "filter_probe_trendmicro.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int tm_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

int holt_fp_trendmicro_cat_is_blocked(const char *cat) {
	if (!cat || !cat[0]) return 0;
	static const char *const k_blocked[] = {
		"Pornography",
		"Adult / Mature Content",
		"Gambling",
		"Disease Vector",
		"Malware",
		"Phishing",
		"Scam",
		"Illegal Drugs",
		"Weapons",
		"Violence / Hate / Racism",
		"Proxy Avoidance",
		"Hacking",
		"Illegal",
		"Nudity",
		"Spyware",
		"Malicious",
	};
	for (size_t i = 0; i < sizeof(k_blocked) / sizeof(k_blocked[0]); i++) {
		if (tm_ci_eq(cat, k_blocked[i])) return 1;
	}
	return 0;
}

static void tm_trim(char *s) {
	size_t len = strlen(s);
	while (len > 0 && isspace((unsigned char)s[len - 1u])) s[--len] = '\0';
	size_t start = 0;
	while (s[start] && isspace((unsigned char)s[start])) start++;
	if (start > 0) memmove(s, s + start, len - start + 1u);
}

static const char *tm_extract_class_text(const char *p, const char *cls_pat,
                                         char *out, size_t cap) {
	const char *hit = strstr(p, cls_pat);
	if (!hit) return NULL;
	const char *gt = strchr(hit, '>');
	if (!gt) return NULL;
	gt++;
	const char *lt = strchr(gt, '<');
	if (!lt) return NULL;
	size_t n = (size_t)(lt - gt);
	if (n >= cap) n = cap - 1u;
	memcpy(out, gt, n);
	out[n] = '\0';
	tm_trim(out);
	return lt;
}

int holt_fp_trendmicro_parse_html(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char *buf = malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	char rating[64] = { 0 };
	if (!tm_extract_class_text(buf, "class=\"labeltitleresult\"", rating, sizeof(rating)) ||
	    !rating[0]) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Trend Micro missing rating");
		return -1;
	}

	char first_cat[128] = { 0 };
	char blocked_cat[128] = { 0 };
	const char *p = buf;
	char cat_tmp[128];
	while ((p = tm_extract_class_text(p, "class=\"labeltitlesmallresult\"",
	                                  cat_tmp, sizeof(cat_tmp))) != NULL) {
		if (cat_tmp[0]) {
			if (!first_cat[0]) snprintf(first_cat, sizeof(first_cat), "%s", cat_tmp);
			if (!blocked_cat[0] && holt_fp_trendmicro_cat_is_blocked(cat_tmp)) {
				snprintf(blocked_cat, sizeof(blocked_cat), "%s", cat_tmp);
			}
		}
	}
	free(buf);

	/* Untested (e.g. nonexistent domains -> Newly Observed Domain) must be UNKNOWN, never BLOCK. */
	if (tm_ci_eq(rating, "Untested")) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s",
		         first_cat[0] ? first_cat : "Untested");
		return 0;
	}

	if (tm_ci_eq(rating, "Dangerous") || tm_ci_eq(rating, "Suspicious")) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         blocked_cat[0] ? blocked_cat : (first_cat[0] ? first_cat : rating));
		return 0;
	}

	if (blocked_cat[0]) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", blocked_cat);
	} else if (first_cat[0]) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", first_cat);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", rating);
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct tm_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} tm_resp_buf;

static size_t tm_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	tm_resp_buf *rb = (tm_resp_buf *)userdata;
	size_t total = size * nmemb;
	if (!rb->data) return total;
	size_t avail = (rb->len < rb->cap - 1u) ? (rb->cap - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

static int tm_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_trendmicro_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !tm_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_TRENDMICRO_SOURCE);

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	/* Enable in-memory cookie engine so step 1 session cookie carries into step 2 POST. */
	curl_easy_setopt(curl, CURLOPT_COOKIEFILE, "");
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 6000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");

	tm_resp_buf discard = { NULL, 0, 0 };
	curl_easy_setopt(curl, CURLOPT_URL, HOLT_TRENDMICRO_INDEX_URL);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, tm_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &discard);
	CURLcode rc1 = curl_easy_perform(curl);
	if (rc1 != CURLE_OK) {
		curl_easy_cleanup(curl);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Trend Micro session failed");
		return -1;
	}

	char post_body[384];
	int pn = snprintf(post_body, sizeof(post_body), "urlname=%s&getinfo=Check+Now", host);
	if (pn <= 0 || (size_t)pn >= sizeof(post_body)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	const size_t cap = 262144u;
	char *html = malloc(cap);
	if (!html) {
		curl_easy_cleanup(curl);
		return -1;
	}
	html[0] = '\0';
	tm_resp_buf rb = { html, 0, cap };

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_TRENDMICRO_RESULT_URL);
	curl_easy_setopt(curl, CURLOPT_REFERER, HOLT_TRENDMICRO_INDEX_URL);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);

	CURLcode rc2 = curl_easy_perform(curl);
	long status = 0;
	if (rc2 == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc2 != CURLE_OK || status != 200 || rb.len == 0) {
		free(html);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Trend Micro HTTP %ld", status);
		return -1;
	}

	int prc = holt_fp_trendmicro_parse_html(rb.data, rb.len, out);
	free(html);
	return prc;
}

int holt_fp_trendmicro_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_TRENDMICRO_SOURCE,
		.auth = "none",
		.check = holt_fp_trendmicro_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_TRENDMICRO_SLUG, &ops, NULL);
}

#else

int holt_fp_trendmicro_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_trendmicro_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
