/*
 * src/c/filter_probe_fortiguard_vrquery.c - FortiGuard YouTube Video Rating API probe.
 */
#include "filter_probe_fortiguard_vrquery.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int valid_yt_id(const char *vid) {
	if (!vid || !vid[0]) return 0;
	size_t n = 0;
	for (const char *p = vid; *p; p++, n++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '-' || c == '_')) return 0;
	}
	return n >= 6u && n <= 32u;
}

int holt_fp_fortiguard_vrquery_build_url(const char *video_id, const char *cltkey,
                                         char *url_out, size_t cap) {
	if (!valid_yt_id(video_id) || !url_out || cap == 0) return -1;
	const char *base = holt_cred_get("HOLT_FORTIGUARD_VRQUERY_URL");
	if (!base || !base[0]) base = HOLT_FORTIGUARD_VRQUERY_URL;
	const char *key = (cltkey && cltkey[0]) ? cltkey : "";
	int n = snprintf(url_out, cap,
	                 "%s?protver=1.0&cltkey=%s&clttype=chrome&type=vr&catver=10&vid=youtube:%s",
	                 base, key, video_id);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

const char *holt_fp_fortiguard_vr_cat_name(int cat_id) {
	switch (cat_id) {
	case 1:  return "Drug Abuse";
	case 2:  return "Hacking";
	case 3:  return "Illegal or Unethical";
	case 4:  return "Discrimination";
	case 5:  return "Explicit Violence";
	case 6:  return "Extremist Groups";
	case 7:  return "Proxy Avoidance";
	case 8:  return "Plagiarism";
	case 9:  return "Child Sexual Abuse";
	case 11: return "Gambling";
	case 12: return "Pornography";
	case 13: return "Nudity and Risque";
	case 14: return "Weapons (Sales)";
	case 15: return "Marijuana";
	case 16: return "Sex Education";
	case 17: return "Alcohol";
	case 18: return "Tobacco";
	case 19: return "Lingerie and Swimsuit";
	case 20: return "Games";
	case 23: return "Education";
	case 24: return "News and Media";
	case 25: return "Streaming Media and Download";
	case 26: return "Malicious Websites";
	case 30: return "Entertainment";
	case 37: return "Social Networking";
	case 59: return "Proxy Avoidance";
	case 61: return "Phishing";
	case 65: return "Self Harm";
	case 83: return "Child Education";
	default: return NULL;
	}
}

static int vr_is_blocked_cat(int cat_id) {
	switch (cat_id) {
	case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8:
	case 9: case 11: case 12: case 13: case 14: case 15: case 20:
	case 26: case 59: case 61: case 65:
		return 1;
	default:
		return 0;
	}
}

static int vr_parse_int(const char *body, size_t len, const char *key, int *out_val) {
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\"", key);
	const char *p = strstr(body, needle);
	const char *end = body + len;
	if (!p || p >= end) return -1;
	p += strlen(needle);
	while (p < end && (*p == ' ' || *p == '\t' || *p == ':' || *p == '[')) p++;
	if (p >= end || (!isdigit((unsigned char)*p) && *p != '-')) return -1;
	char *ep = NULL;
	long v = strtol(p, &ep, 10);
	if (ep == p) return -1;
	*out_val = (int)v;
	return 0;
}

int holt_fp_fortiguard_vrquery_parse_response(const char *body, size_t len,
                                              holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: FortiGuard vrquery empty");
		return -1;
	}
	int status = -1;
	if (vr_parse_int(body, len, "status", &status) != 0 || status != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: FortiGuard vrquery status %d", status);
		return -1;
	}
	int cat_id = -1;
	if (vr_parse_int(body, len, "category", &cat_id) != 0 || cat_id <= 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unrated Video");
		return 0;
	}
	const char *name = holt_fp_fortiguard_vr_cat_name(cat_id);
	out->verdict = vr_is_blocked_cat(cat_id) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	if (name) {
		snprintf(out->category, sizeof(out->category), "%s", name);
	} else {
		snprintf(out->category, sizeof(out->category), "FortiGuard Video %d", cat_id);
	}
	return 0;
}

static int vr_extract_yt_id(const char *canonical_url, char *vid_out, size_t cap) {
	if (!canonical_url || !vid_out || cap < 8u) return -1;
	const char *p = strstr(canonical_url, "youtube.com/watch");
	if (p) {
		const char *v = strstr(p, "?v=");
		if (!v) v = strstr(p, "&v=");
		if (!v) return -1;
		p = v + 3;
	} else {
		p = strstr(canonical_url, "youtu.be/");
		if (!p) return -1;
		p += 9;
	}
	size_t n = 0;
	while (p[n] && p[n] != '&' && p[n] != '?' && p[n] != '#' && p[n] != '/' && n + 1u < cap) {
		vid_out[n] = p[n];
		n++;
	}
	vid_out[n] = '\0';
	return valid_yt_id(vid_out) ? 0 : -1;
}

#ifdef HOLT_HAVE_CURL
typedef struct vr_resp_buf {
	char data[4096];
	size_t len;
} vr_resp_buf;

static size_t vr_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	vr_resp_buf *rb = (vr_resp_buf *)userdata;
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
#endif

int holt_fp_fortiguard_vrquery_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)host;
	if (!out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_FORTIGUARD_VRQUERY_SOURCE);
	char vid[40] = { 0 };
	if (vr_extract_yt_id(canonical_url, vid, sizeof(vid)) != 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Requires YouTube video URL");
		return 0;
	}
#ifdef HOLT_HAVE_CURL
	const char *cltkey = holt_cred_get("HOLT_FORTIGUARD_VRQUERY_KEY");
	char url[512];
	if (holt_fp_fortiguard_vrquery_build_url(vid, cltkey ? cltkey : "", url, sizeof(url)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: FortiGuard vrquery URL build");
		return -1;
	}
	CURL *curl = curl_easy_init();
	if (!curl) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: curl init");
		return -1;
	}
	vr_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, vr_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);
	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: FortiGuard vrquery HTTP %ld", status);
		return -1;
	}
	return holt_fp_fortiguard_vrquery_parse_response(rb.data, rb.len, out);
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_fortiguard_vrquery_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_FORTIGUARD_VRQUERY_SOURCE,
		.auth = "none",
		.check = holt_fp_fortiguard_vrquery_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_FORTIGUARD_VRQUERY_SLUG, &ops, NULL);
}
