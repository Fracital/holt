/*
 * src/c/filter_probe_forcepoint.c - Forcepoint URL Database category lookup probe.
 */
#include "filter_probe_forcepoint.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

int holt_fp_forcepoint_is_configured(void) {
	const char *feed = holt_cred_get("HOLT_FORCEPOINT_FEED_URL");
	if (feed && feed[0]) return 1;
	const char *key = holt_cred_get("HOLT_FORCEPOINT_API_KEY");
	const char *ep = holt_cred_get("HOLT_FORCEPOINT_ENDPOINT");
	return (key && key[0] && ep && ep[0]) ? 1 : 0;
}

const char *holt_fp_forcepoint_cat_name(int cat_id) {
	switch (cat_id) {
	case 1:   return "Adult Material";
	case 2:   return "Business and Economy";
	case 3:   return "Education";
	case 4:   return "Financial Data and Services";
	case 5:   return "Government";
	case 6:   return "Health";
	case 7:   return "Information Technology";
	case 8:   return "Internet Communication";
	case 9:   return "Job Search";
	case 10:  return "Militancy and Extremist";
	case 11:  return "News and Media";
	case 12:  return "Entertainment";
	case 13:  return "Gambling";
	case 14:  return "Games";
	case 15:  return "Illegal or Questionable";
	case 16:  return "Intolerance";
	case 17:  return "Racism and Hate";
	case 18:  return "Religion";
	case 19:  return "Shopping";
	case 20:  return "Society and Lifestyles";
	case 21:  return "Special Events";
	case 22:  return "Sports";
	case 23:  return "Tasteless";
	case 24:  return "Travel";
	case 25:  return "Vehicles";
	case 26:  return "Violence";
	case 27:  return "Weapons";
	case 28:  return "Abortion";
	case 29:  return "Advocacy Groups";
	case 30:  return "Drugs";
	case 31:  return "Proxy Avoidance";
	case 32:  return "Search Engines and Portals";
	case 33:  return "Sex Education";
	case 34:  return "Web Advertisements";
	case 35:  return "Web Hosting";
	case 36:  return "Web Chat";
	case 37:  return "Hacking";
	case 38:  return "Message Boards and Forums";
	case 39:  return "Streaming Media";
	case 40:  return "Web Email";
	case 41:  return "Peer-to-Peer File Sharing";
	case 42:  return "Personals and Dating";
	case 43:  return "Social Networking";
	case 44:  return "Spyware";
	case 45:  return "Malicious Web Sites";
	case 46:  return "Phishing and Other Frauds";
	case 47:  return "Keyloggers";
	case 48:  return "Potentially Unwanted Software";
	case 49:  return "Bot Networks";
	case 50:  return "Compromised Websites";
	case 51:  return "Cryptomining";
	case 52:  return "Dynamic DNS";
	case 53:  return "Newly Registered Websites";
	case 54:  return "Parked Domain";
	case 55:  return "Suspicious Content";
	case 56:  return "Unauthorized Mobile Marketplaces";
	case 57:  return "Alcohol and Tobacco";
	case 58:  return "Marijuana";
	case 59:  return "Nudity";
	case 60:  return "Pornography";
	case 61:  return "Sex";
	case 62:  return "Lingerie and Swimsuit";
	case 63:  return "Self Harm";
	case 64:  return "Terrorism";
	case 65:  return "Generative AI";
	case 66:  return "URL Shorteners";
	case 67:  return "File Download Services";
	case 68:  return "Cloud Storage";
	case 69:  return "VPN and Anonymizers";
	case 70:  return "Command and Control";
	case 95:  return "Uncategorized";
	default:  return NULL;
	}
}

int holt_fp_forcepoint_is_blocked_cat(int cat_id) {
	switch (cat_id) {
	case 1:  /* Adult Material */
	case 10: /* Militancy and Extremist */
	case 13: /* Gambling */
	case 14: /* Games */
	case 15: /* Illegal or Questionable */
	case 16: /* Intolerance */
	case 17: /* Racism and Hate */
	case 23: /* Tasteless */
	case 26: /* Violence */
	case 27: /* Weapons */
	case 30: /* Drugs */
	case 31: /* Proxy Avoidance */
	case 37: /* Hacking */
	case 41: /* Peer-to-Peer File Sharing */
	case 42: /* Personals and Dating */
	case 44: /* Spyware */
	case 45: /* Malicious Web Sites */
	case 46: /* Phishing and Other Frauds */
	case 47: /* Keyloggers */
	case 48: /* Potentially Unwanted Software */
	case 49: /* Bot Networks */
	case 50: /* Compromised Websites */
	case 51: /* Cryptomining */
	case 55: /* Suspicious Content */
	case 58: /* Marijuana */
	case 59: /* Nudity */
	case 60: /* Pornography */
	case 61: /* Sex */
	case 63: /* Self Harm */
	case 64: /* Terrorism */
	case 69: /* VPN and Anonymizers */
	case 70: /* Command and Control */
		return 1;
	default:
		return 0;
	}
}

static int parse_first_int_field(const char *body, size_t len, const char *key, int *val_out) {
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

int holt_fp_forcepoint_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Forcepoint empty response");
		return -1;
	}

	int cat_id = -1;
	if (parse_first_int_field(body, len, "category_id", &cat_id) != 0 &&
	    parse_first_int_field(body, len, "categoryId", &cat_id) != 0 &&
	    parse_first_int_field(body, len, "categories", &cat_id) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Forcepoint missing category id");
		return -1;
	}

	const char *name = holt_fp_forcepoint_cat_name(cat_id);
	if (cat_id == 95 || cat_id <= 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", name ? name : "Uncategorized");
		return 0;
	}

	out->verdict = holt_fp_forcepoint_is_blocked_cat(cat_id) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	if (name) {
		snprintf(out->category, sizeof(out->category), "%s", name);
	} else {
		snprintf(out->category, sizeof(out->category), "Forcepoint Category %d", cat_id);
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL
typedef struct fp_resp_buf {
	char data[8192];
	size_t len;
} fp_resp_buf;

static size_t fp_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	fp_resp_buf *rb = (fp_resp_buf *)ud;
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

int holt_fp_forcepoint_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_FORCEPOINT_SOURCE);
	if (!holt_fp_forcepoint_is_configured()) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured (missing Forcepoint credentials)");
		return -1;
	}
#ifdef HOLT_HAVE_CURL
	const char *ep = holt_cred_get("HOLT_FORCEPOINT_FEED_URL");
	if (!ep || !ep[0]) ep = holt_cred_get("HOLT_FORCEPOINT_ENDPOINT");
	const char *key = holt_cred_get("HOLT_FORCEPOINT_API_KEY");
	char url[768];
	int n = snprintf(url, sizeof(url), "%s?host=%s", ep, host);
	if (n <= 0 || (size_t)n >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;
	fp_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (key && key[0]) {
		char auth[256];
		snprintf(auth, sizeof(auth), "Authorization: Bearer %s", key);
		hdrs = curl_slist_append(hdrs, auth);
	}
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, fp_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4000L);
	CURLcode crc = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);
	if (crc != CURLE_OK || status < 200 || status >= 300) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Forcepoint HTTP %ld", status);
		return -1;
	}
	return holt_fp_forcepoint_parse_response(rb.data, rb.len, out);
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl unavailable");
	return -1;
#endif
}

int holt_fp_forcepoint_register(holt_filter_engine *eng) {
	if (!eng || !holt_fp_forcepoint_is_configured()) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_FORCEPOINT_SOURCE,
		.auth = "api-key",
		.check = holt_fp_forcepoint_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_FORCEPOINT_SLUG, &ops, NULL);
}
