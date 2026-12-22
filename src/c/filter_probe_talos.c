/*
 * src/c/filter_probe_talos.c - Cisco Talos Intelligence public AUP category probe.
 */
#include "filter_probe_talos.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int talos_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

int holt_fp_talos_cat_is_blocked(const char *cat) {
	if (!cat || !cat[0]) return 0;
	static const char *const k_blocked[] = {
		"Pornography",
		"Adult",
		"Gambling",
		"Illegal Drugs",
		"Weapons",
		"Violence",
		"Hate Speech",
		"Hacking",
		"Proxy Avoidance",
		"Anonymizers",
		"Terrorism",
		"Child Abuse Content",
		"Malware",
		"Phishing",
		"Illegal Activities",
		"Nudity",
		"Extreme",
	};
	for (size_t i = 0; i < sizeof(k_blocked) / sizeof(k_blocked[0]); i++) {
		if (talos_ci_eq(cat, k_blocked[i])) return 1;
	}
	return 0;
}

static const char *talos_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *talos_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = talos_skip_ws(p + pn);
		if (*after == ':') return talos_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

static int talos_parse_str(const char *p, char *out, size_t cap) {
	if (!p || *p != '"' || !out || cap == 0) return -1;
	p++;
	size_t o = 0;
	while (*p && *p != '"') {
		char c = *p++;
		if (c == '\\' && *p) c = *p++;
		if (o + 1u < cap) out[o++] = c;
	}
	out[o] = '\0';
	return (*p == '"') ? 0 : -1;
}

int holt_fp_talos_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[16384];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	if (!talos_find_key(buf, "reputation")) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Talos missing reputation");
		return -1;
	}

	const char *aup = talos_find_key(buf, "aup_cat");
	if (!aup || *aup != '[') {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	char first_cat[128] = { 0 };
	char blocked_cat[128] = { 0 };
	int cat_count = 0;

	const char *p = aup + 1;
	int depth = 1;
	while (*p && depth > 0) {
		if (*p == '[') { depth++; p++; continue; }
		if (*p == ']') { depth--; p++; continue; }
		if (strncmp(p, "\"name\"", 6) == 0) {
			const char *after = talos_skip_ws(p + 6);
			if (*after == ':') {
				char nm[128] = { 0 };
				if (talos_parse_str(talos_skip_ws(after + 1), nm, sizeof(nm)) == 0 && nm[0]) {
					if (cat_count == 0) snprintf(first_cat, sizeof(first_cat), "%s", nm);
					if (!blocked_cat[0] && holt_fp_talos_cat_is_blocked(nm)) {
						snprintf(blocked_cat, sizeof(blocked_cat), "%s", nm);
					}
					cat_count++;
				}
			}
		}
		p++;
	}

	if (blocked_cat[0]) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", blocked_cat);
	} else if (first_cat[0]) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", first_cat);
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct talos_resp_buf {
	char data[16384];
	size_t len;
} talos_resp_buf;

static size_t talos_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	talos_resp_buf *rb = (talos_resp_buf *)userdata;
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

static int talos_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_talos_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !talos_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_TALOS_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_TALOS_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_TALOS_ENDPOINT;

	char url[512];
	int un = snprintf(url, sizeof(url), "%s?url=%s", endpoint, host);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	talos_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "curl/8.5.0");
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, talos_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Talos HTTP %ld", status);
		return -1;
	}

	return holt_fp_talos_parse_response(rb.data, rb.len, out);
}

int holt_fp_talos_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_TALOS_SOURCE,
		.auth = "none",
		.check = holt_fp_talos_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_TALOS_SLUG, &ops, NULL);
}

#else

int holt_fp_talos_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_talos_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
