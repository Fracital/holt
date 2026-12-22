/*
 * src/c/filter_probe_blockp.c - BlockP URL classification probe.
 *
 * Endpoint:
 *   GET https://classify-api.blockp.io/lookup?domain=<host>
 *   Authorization: Bearer <vendor-shipped token or HOLT_BLOCKP_TOKEN>
 */
#include "filter_probe_blockp.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int bp_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

int holt_fp_blockp_group_is_blocked(const char *group) {
	if (!group || !group[0]) return 0;
	static const char *const k_blocked[] = {
		"Adult",
		"Gambling",
		"Malware",
		"Phishing",
		"Drugs",
		"Weapons",
		"Violence",
		"Proxy",
		"Security",
		"Illegal",
		"Hate",
		"Self-Harm",
	};
	for (size_t i = 0; i < sizeof(k_blocked) / sizeof(k_blocked[0]); i++) {
		if (bp_ci_eq(group, k_blocked[i])) return 1;
	}
	/* The vendor also names a group "Proxy & VPN", so an exact match on "Proxy" misses
	 * it. A group that carries a proxy or vpn word is a proxy group whatever else it
	 * says, so the words are looked for one by one instead of as one exact name. */
	static const char *const k_blocked_words[] = { "proxy", "vpn" };
	char words[128];
	snprintf(words, sizeof(words), "%s", group);
	char *save = NULL;
	for (char *tok = strtok_r(words, " &/,|+-", &save); tok; tok = strtok_r(NULL, " &/,|+-", &save)) {
		for (size_t i = 0; i < sizeof(k_blocked_words) / sizeof(k_blocked_words[0]); i++) {
			if (bp_ci_eq(tok, k_blocked_words[i])) return 1;
		}
	}
	return 0;
}

static const char *bp_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *bp_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = bp_skip_ws(p + pn);
		if (*after == ':') return bp_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

static int bp_parse_json_str(const char *p, char *out, size_t cap) {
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

int holt_fp_blockp_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *ok_p = bp_find_key(buf, "success");
	if (!ok_p || strncmp(ok_p, "true", 4) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: BlockP success=false");
		return -1;
	}

	const char *data_p = bp_find_key(buf, "data");
	if (!data_p || *data_p != '{') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: BlockP missing data");
		return -1;
	}

	char group[64];
	group[0] = '\0';
	const char *grp_p = bp_find_key(data_p, "group");
	if (grp_p && *grp_p == '"') {
		(void)bp_parse_json_str(grp_p, group, sizeof(group));
	}

	int is_adult = 0;
	int is_nudity = 0;
	char rating_val[32];
	rating_val[0] = '\0';
	const char *rat_p = bp_find_key(data_p, "rating");
	if (rat_p && *rat_p == '{') {
		const char *ad_p = bp_find_key(rat_p, "adult");
		if (ad_p && strncmp(ad_p, "true", 4) == 0) is_adult = 1;
		const char *nu_p = bp_find_key(rat_p, "nudity");
		if (nu_p && strncmp(nu_p, "true", 4) == 0) is_nudity = 1;
		const char *rv_p = bp_find_key(rat_p, "value");
		if (rv_p && *rv_p == '"') {
			(void)bp_parse_json_str(rv_p, rating_val, sizeof(rating_val));
		}
	}

	char cats_out[128];
	cats_out[0] = '\0';
	size_t cats_len = 0;
	int cat_count = 0;
	const char *cat_p = bp_find_key(data_p, "category");
	if (cat_p && *cat_p == '[') {
		const char *p = bp_skip_ws(cat_p + 1);
		while (*p && *p != ']') {
			if (*p != '"') break;
			p++;
			char item[64];
			size_t ilen = 0;
			while (*p && *p != '"') {
				char c = *p++;
				if (c == '\\' && *p) c = *p++;
				if (ilen + 1u < sizeof(item)) item[ilen++] = c;
			}
			item[ilen] = '\0';
			if (*p == '"') p++;
			if (ilen > 0) {
				if (cats_len + 1u < sizeof(cats_out)) {
					int w = snprintf(cats_out + cats_len, sizeof(cats_out) - cats_len,
					                 "%s%s", cat_count > 0 ? ", " : "", item);
					if (w > 0) {
						size_t rem = sizeof(cats_out) - cats_len - 1u;
						cats_len += ((size_t)w < rem) ? (size_t)w : rem;
					}
				}
				cat_count++;
			}
			p = bp_skip_ws(p);
			if (*p == ',') p = bp_skip_ws(p + 1);
		}
	}

	const char *label = cats_out[0] ? cats_out : (group[0] ? group : "Uncategorized");
	if (is_adult || is_nudity || holt_fp_blockp_group_is_blocked(group)) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (rating_val[0]) {
			snprintf(out->category, sizeof(out->category), "%s (%s)", label, rating_val);
		} else {
			snprintf(out->category, sizeof(out->category), "%s", label);
		}
	} else if (cat_count > 0 || group[0]) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", label);
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", label);
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct bp_resp_buf {
	char data[8192];
	size_t len;
} bp_resp_buf;

static size_t bp_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	bp_resp_buf *rb = (bp_resp_buf *)userdata;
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

static int bp_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_blockp_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !bp_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_BLOCKP_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_BLOCKP_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_BLOCKP_ENDPOINT;
	const char *token = holt_cred_get(HOLT_BLOCKP_TOKEN_ENV);
	if (!token || !token[0]) token = HOLT_BLOCKP_DEFAULT_TOKEN;

	char url[512];
	int un = snprintf(url, sizeof(url), "%s?domain=%s", endpoint, host);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	char auth_hdr[256];
	int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", token);
	if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, auth_hdr);
	headers = curl_slist_append(headers, "Accept: application/json");

	bp_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, bp_write_cb);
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
	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: BlockP HTTP %ld", status);
		return -1;
	}

	return holt_fp_blockp_parse_response(rb.data, rb.len, out);
}

int holt_fp_blockp_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_BLOCKP_SOURCE,
		.auth = "none",
		.check = holt_fp_blockp_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_BLOCKP_SLUG, &ops, NULL);
}

#else

int holt_fp_blockp_probe_check(void *ud, const holt_filter_vendor_info *vendor,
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

int holt_fp_blockp_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
