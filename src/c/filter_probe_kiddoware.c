/*
 * src/c/filter_probe_kiddoware.c - Kiddoware Safe Browser URL classification probe.
 */
#include "filter_probe_kiddoware.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int kw_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static void kw_normalize_category(const char *raw, char *out, size_t cap) {
	if (!out || cap == 0) return;
	if (!raw || !raw[0]) {
		out[0] = '\0';
		return;
	}
	static const struct {
		const char *slug;
		const char *label;
	} k_map[] = {
		{ "searchengines", "Search Engines" },
		{ "search", "Search" },
		{ "porn", "Pornography" },
		{ "pornography", "Pornography" },
		{ "games", "Games" },
		{ "socialnetworking", "Social Networking" },
		{ "socialnetworks", "Social Networks" },
		{ "socialmedia", "Social Media" },
		{ "computersandsoftware", "Computers & Software" },
		{ "newsandmedia", "News & Media" },
		{ "streamingmedia", "Streaming Media" },
		{ "filesharing", "File Sharing" },
		{ "peertopeer", "Peer to Peer" },
		{ "cloudstorage", "Cloud Storage" },
		{ "informationtechnology", "Information Technology" },
		{ "alcoholandtobacco", "Alcohol & Tobacco" },
		{ "hatespeech", "Hate Speech" },
		{ "gambling", "Gambling" },
		{ "malware", "Malware" },
		{ "phishing", "Phishing" },
		{ "adult", "Adult Content" },
		{ "drugs", "Drugs" },
		{ "weapons", "Weapons" },
		{ "violence", "Violence" },
		{ "proxy", "Proxy" },
		{ "proxies", "Proxies" },
		{ "general", "General" },
		{ "education", "Education" },
		{ "entertainment", "Entertainment" },
		{ "shopping", "Shopping" },
		{ "sports", "Sports" },
		{ "health", "Health" },
		{ "finance", "Finance" },
		{ "business", "Business" },
		{ "news", "News" },
		{ "technology", "Technology" },
		{ "travel", "Travel" },
		{ "uncategorized", "Uncategorized" },
	};
	for (size_t i = 0; i < sizeof(k_map) / sizeof(k_map[0]); i++) {
		if (kw_ci_eq(raw, k_map[i].slug)) {
			snprintf(out, cap, "%s", k_map[i].label);
			return;
		}
	}
	size_t o = 0;
	int cap_next = 1;
	for (const unsigned char *p = (const unsigned char *)raw; *p && o + 1u < cap; p++) {
		unsigned char c = *p;
		if (c == '-' || c == '_' || isspace(c)) {
			if (o > 0 && out[o - 1u] != ' ') out[o++] = ' ';
			cap_next = 1;
		} else {
			out[o++] = cap_next ? (char)toupper(c) : (char)tolower(c);
			cap_next = 0;
		}
	}
	while (o > 0 && out[o - 1u] == ' ') o--;
	out[o] = '\0';
}

static int kw_cat_is_blocked(const char *cat) {
	if (!cat || !cat[0]) return 0;
	return kw_ci_eq(cat, "porn") || kw_ci_eq(cat, "gambling") ||
	       kw_ci_eq(cat, "malware") || kw_ci_eq(cat, "proxy") ||
	       kw_ci_eq(cat, "phishing") || kw_ci_eq(cat, "adult") ||
	       kw_ci_eq(cat, "drugs") || kw_ci_eq(cat, "weapons");
}

int holt_fp_kiddoware_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int64_t allowed = -1;
	if (holt_json_get_int64(buf, "allowed", &allowed) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Kiddoware missing allowed");
		return -1;
	}

	char cat[128] = { 0 };
	char rule[64] = { 0 };
	char kw[64] = { 0 };
	(void)holt_json_get_string(buf, "category", cat, sizeof(cat));
	(void)holt_json_get_string(buf, "rule", rule, sizeof(rule));
	(void)holt_json_get_string(buf, "keyword", kw, sizeof(kw));

	/* The "rule" field is an internal code ("bb", "personal_keywords"), not a category.
	 * It is only the fallback label when the vendor named nothing else, and a raw code
	 * in the category string reads as noise to the fleet's keyword scan. */
	const char *label = cat[0] ? cat : (kw[0] ? kw : "Uncategorized");
	char norm_label[128];
	kw_normalize_category(label, norm_label, sizeof(norm_label));
	if (allowed == 0 || kw_cat_is_blocked(cat)) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	snprintf(out->category, sizeof(out->category), "%s", norm_label[0] ? norm_label : "Uncategorized");
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct kw_resp_buf {
	char data[4096];
	size_t len;
} kw_resp_buf;

static size_t kw_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	kw_resp_buf *rb = (kw_resp_buf *)userdata;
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

static int kw_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_kiddoware_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !kw_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_KIDDOWARE_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_KIDDOWARE_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_KIDDOWARE_ENDPOINT;
	const char *fb_id = holt_cred_get("HOLT_KIDDOWARE_FIREBASE_ID");
	if (!fb_id || !fb_id[0]) fb_id = HOLT_KIDDOWARE_FIREBASE_ID;
	const char *key = holt_cred_get("HOLT_KIDDOWARE_KEY");
	if (!key || !key[0]) key = HOLT_KIDDOWARE_KEY;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char target[320];
	snprintf(target, sizeof(target), "https://%s/", host);
	char *enc_url = curl_easy_escape(curl, target, 0);
	char *enc_key = curl_easy_escape(curl, key, 0);
	if (!enc_url || !enc_key) {
		if (enc_url) curl_free(enc_url);
		if (enc_key) curl_free(enc_key);
		curl_easy_cleanup(curl);
		return -1;
	}

	char url[1024];
	int un = snprintf(url, sizeof(url),
	                  "%s?url=%s&firebaseId=%s&key=%s&deviceId=holt-probe-001",
	                  endpoint, enc_url, fb_id, enc_key);
	curl_free(enc_url);
	curl_free(enc_key);
	if (un <= 0 || (size_t)un >= sizeof(url)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	kw_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, kw_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Kiddoware HTTP %ld", status);
		return -1;
	}

	return holt_fp_kiddoware_parse_response(rb.data, rb.len, out);
}

int holt_fp_kiddoware_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_KIDDOWARE_SOURCE,
		.auth = "none",
		.check = holt_fp_kiddoware_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_KIDDOWARE_SLUG, &ops, NULL);
}

#else

int holt_fp_kiddoware_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_kiddoware_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
