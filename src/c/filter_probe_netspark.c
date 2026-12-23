/*
 * src/c/filter_probe_netspark.c - NetSpark dynamic content filtering probe.
 */
#include "filter_probe_netspark.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

int holt_fp_netspark_is_configured(void) {
	const char *cookie = holt_cred_get("HOLT_NETSPARK_SESSION_COOKIE");
	const char *tok = holt_cred_get("HOLT_NETSPARK_TOKEN");
	const char *key = holt_cred_get("HOLT_NETSPARK_API_KEY");
	return ((cookie && cookie[0]) || (tok && tok[0]) || (key && key[0])) ? 1 : 0;
}

const char *holt_fp_netspark_cat_name(int cat_id) {
	switch (cat_id) {
	case 1:  return "Adult Content";
	case 2:  return "Pornography";
	case 3:  return "Nudity & Immodesty";
	case 4:  return "Gambling";
	case 5:  return "Drugs & Alcohol";
	case 6:  return "Violence & Gore";
	case 7:  return "Weapons";
	case 8:  return "Hate & Extremism";
	case 9:  return "Self Harm";
	case 10: return "Malware";
	case 11: return "Phishing";
	case 12: return "Proxy & VPN Bypass";
	case 13: return "Hacking";
	case 14: return "Games";
	case 15: return "Social Networking";
	case 16: return "Streaming Video";
	case 17: return "Dating";
	case 18: return "Shopping";
	case 19: return "News & Media";
	case 20: return "Education";
	case 21: return "Business & Finance";
	case 22: return "Technology";
	case 23: return "Search Engines";
	case 24: return "Webmail & Chat";
	case 99: return "Uncategorized";
	default: return NULL;
	}
}

int holt_fp_netspark_is_blocked_cat(int cat_id) {
	switch (cat_id) {
	case 1:  /* Adult Content */
	case 2:  /* Pornography */
	case 3:  /* Nudity & Immodesty */
	case 4:  /* Gambling */
	case 5:  /* Drugs & Alcohol */
	case 6:  /* Violence & Gore */
	case 7:  /* Weapons */
	case 8:  /* Hate & Extremism */
	case 9:  /* Self Harm */
	case 10: /* Malware */
	case 11: /* Phishing */
	case 12: /* Proxy & VPN Bypass */
	case 13: /* Hacking */
	case 14: /* Games */
	case 17: /* Dating */
		return 1;
	default:
		return 0;
	}
}

static int ns_parse_int_field(const char *body, size_t len, const char *key, int *val_out) {
	if (!body || !key || !val_out) return -1;
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\"", key);
	const char *p = strstr(body, needle);
	if (!p || (size_t)(p - body) >= len) return -1;
	p += strlen(needle);
	const char *end = body + len;
	while (p < end && (*p == ' ' || *p == '\t' || *p == ':' || *p == '[')) p++;
	if (p >= end || (!isdigit((unsigned char)*p) && *p != '-')) return -1;
	char *ep = NULL;
	long v = strtol(p, &ep, 10);
	if (ep == p) return -1;
	*val_out = (int)v;
	return 0;
}

int holt_fp_netspark_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: NetSpark empty response");
		return -1;
	}

	/* Detect unauthenticated redirect landing page (302 -> en/index.php) rather than
	 * mistaking a login form for a clean allow verdict. */
	if (strstr(body, "en/index.php") != NULL ||
	    (strstr(body, "<form") != NULL && strstr(body, "password") != NULL)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: NetSpark session cookie expired or login redirect");
		return -1;
	}

	int cat_id = -1;
	if (ns_parse_int_field(body, len, "category_id", &cat_id) != 0 &&
	    ns_parse_int_field(body, len, "categoryId", &cat_id) != 0 &&
	    ns_parse_int_field(body, len, "category", &cat_id) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: NetSpark missing category id");
		return -1;
	}

	const char *name = holt_fp_netspark_cat_name(cat_id);
	if (cat_id == 99 || cat_id <= 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", name ? name : "Uncategorized");
		return 0;
	}

	int blocked = holt_fp_netspark_is_blocked_cat(cat_id);
	if (strstr(body, "\"action\":\"block\"") != NULL || strstr(body, "\"blocked\":true") != NULL) {
		blocked = 1;
	}
	out->verdict = blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	if (name) {
		snprintf(out->category, sizeof(out->category), "%s", name);
	} else {
		snprintf(out->category, sizeof(out->category), "NetSpark Category %d", cat_id);
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL
typedef struct ns_resp_buf {
	char data[8192];
	size_t len;
} ns_resp_buf;

static size_t ns_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	ns_resp_buf *rb = (ns_resp_buf *)ud;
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

int holt_fp_netspark_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_NETSPARK_SOURCE);
	if (!holt_fp_netspark_is_configured()) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured (missing NetSpark credentials)");
		return -1;
	}
#ifdef HOLT_HAVE_CURL
	const char *ep = holt_cred_get("HOLT_NETSPARK_ENDPOINT");
	if (!ep || !ep[0]) ep = HOLT_NETSPARK_DEFAULT_ENDPOINT;
	const char *cookie = holt_cred_get("HOLT_NETSPARK_SESSION_COOKIE");
	if (!cookie || !cookie[0]) cookie = holt_cred_get("HOLT_NETSPARK_TOKEN");
	if (!cookie || !cookie[0]) cookie = holt_cred_get("HOLT_NETSPARK_API_KEY");
	char url[768];
	int n = 0;
	if (strchr(ep, '?') != NULL) {
		n = snprintf(url, sizeof(url), "%s%s", ep, host);
	} else {
		n = snprintf(url, sizeof(url), "%s?my_block_host=%s", ep, host);
	}
	if (n <= 0 || (size_t)n >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;
	ns_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json, text/html");
	char cookie_hdr[1024];
	if (strchr(cookie, '=') != NULL) {
		snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s", cookie);
	} else {
		snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: PHPSESSID=%s", cookie);
	}
	hdrs = curl_slist_append(hdrs, cookie_hdr);
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ns_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4000L);
	CURLcode crc = curl_easy_perform(curl);
	long status = 0;
	char *eff_url = NULL;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &eff_url);
	int landed_on_login = (eff_url && strstr(eff_url, "en/index.php") != NULL);
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);
	if (crc != CURLE_OK || status < 200 || status >= 300) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: NetSpark HTTP %ld", status);
		return -1;
	}
	if (landed_on_login) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: NetSpark redirected to en/index.php (session cookie required)");
		return -1;
	}
	return holt_fp_netspark_parse_response(rb.data, rb.len, out);
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl unavailable");
	return -1;
#endif
}

int holt_fp_netspark_register(holt_filter_engine *eng) {
	if (!eng || !holt_fp_netspark_is_configured()) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_NETSPARK_SOURCE,
		.auth = "session-cookie",
		.check = holt_fp_netspark_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_NETSPARK_SLUG, &ops, NULL);
}
