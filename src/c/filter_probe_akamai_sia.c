/*
 * src/c/filter_probe_akamai_sia.c - Akamai Secure Internet Access (SIA / ETP)
 * category lookup probe.
 */
#include "filter_probe_akamai_sia.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

int holt_fp_akamai_sia_is_configured(void) {
	const char *ckey = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	if (!ckey || !ckey[0]) ckey = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_KEY");
	if (!ckey || !ckey[0]) ckey = holt_cred_get("HOLT_AKAMAI_SIA_TOKEN");
	const char *csec = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_SECRET");
	return (ckey && ckey[0] && csec && csec[0]) ? 1 : 0;
}

int holt_fp_akamai_sia_build_edgegrid_auth(const char *client_key,
                                           const char *client_secret,
                                           const char *api_host,
                                           const char *path_and_query,
                                           const char *timestamp,
                                           const char *nonce,
                                           char *auth_out, size_t auth_cap,
                                           char *x_akamai_out, size_t x_akamai_cap) {
	if (!client_key || !client_key[0] || !client_secret || !client_secret[0] ||
	    !api_host || !api_host[0] || !path_and_query || !path_and_query[0] ||
	    !timestamp || !timestamp[0] || !nonce || !nonce[0] ||
	    !auth_out || auth_cap < 128u || !x_akamai_out || x_akamai_cap < 128u) {
		return -1;
	}

	/* 1. Derived signing key = Base64(HMAC-SHA256(client_secret, timestamp)). */
	uint8_t sk_raw[HOLT_SHA256_LEN];
	holt_hmac_sha256((const uint8_t *)client_secret, strlen(client_secret),
	                 (const uint8_t *)timestamp, strlen(timestamp), sk_raw);
	char sk_b64[64];
	int sk_len = holt_b64_encode(sk_raw, sizeof(sk_raw), sk_b64, sizeof(sk_b64));
	if (sk_len <= 0) return -1;

	/* 2. Build unsigned EdgeGrid auth prefix and canonical data-to-sign. */
	char auth_prefix[512];
	int pn = snprintf(auth_prefix, sizeof(auth_prefix),
	                  "EG1-HMAC-SHA256 client=%s,ts=%s,nonce=%s,",
	                  client_key, timestamp, nonce);
	if (pn <= 0 || (size_t)pn >= sizeof(auth_prefix)) return -1;

	char data_to_sign[1536];
	int dn = snprintf(data_to_sign, sizeof(data_to_sign),
	                  "GET\thttps\t%s\t%s\t\t\t%s",
	                  api_host, path_and_query, auth_prefix);
	if (dn <= 0 || (size_t)dn >= sizeof(data_to_sign)) return -1;

	/* 3. Signature = Base64(HMAC-SHA256(signing_key, data_to_sign)). */
	uint8_t sig_raw[HOLT_SHA256_LEN];
	holt_hmac_sha256((const uint8_t *)sk_b64, (size_t)sk_len,
	                 (const uint8_t *)data_to_sign, (size_t)dn, sig_raw);
	char sig_b64[64];
	int sig_len = holt_b64_encode(sig_raw, sizeof(sig_raw), sig_b64, sizeof(sig_b64));
	if (sig_len <= 0) return -1;

	int an = snprintf(auth_out, auth_cap, "%ssignature=%s", auth_prefix, sig_b64);
	if (an <= 0 || (size_t)an >= auth_cap) return -1;

	int xn = snprintf(x_akamai_out, x_akamai_cap, "%ssignature=%s", auth_prefix, sig_b64);
	if (xn <= 0 || (size_t)xn >= x_akamai_cap) return -1;
	return 0;
}

const char *holt_fp_akamai_sia_cat_name(int cat_id) {
	switch (cat_id) {
	case 1:  return "Malware";
	case 2:  return "Phishing";
	case 3:  return "Command and Control";
	case 4:  return "DNS Data Exfiltration";
	case 5:  return "Botnet";
	case 6:  return "Cryptomining";
	case 7:  return "Spyware & Adware";
	case 8:  return "Newly Seen Domains";
	case 9:  return "Adult Content";
	case 10: return "Pornography";
	case 11: return "Gambling";
	case 12: return "Games";
	case 13: return "Anonymizers & Proxies";
	case 14: return "VPN Services";
	case 15: return "Hacking";
	case 16: return "Drugs";
	case 17: return "Alcohol & Tobacco";
	case 18: return "Weapons";
	case 19: return "Violence & Hate";
	case 20: return "Self Harm";
	case 21: return "Dating & Personals";
	case 22: return "Social Networking";
	case 23: return "Streaming Media";
	case 24: return "File Sharing & P2P";
	case 25: return "Education";
	case 26: return "Business & Economy";
	case 27: return "News & Media";
	case 28: return "Government";
	case 29: return "Health";
	case 30: return "Shopping";
	case 31: return "Search Engines";
	case 32: return "Information Technology";
	case 33: return "Webmail & Chat";
	case 34: return "Generative AI";
	case 35: return "Dynamic DNS";
	case 99: return "Uncategorized";
	default: return NULL;
	}
}

int holt_fp_akamai_sia_is_blocked_cat(int cat_id) {
	switch (cat_id) {
	case 1:  /* Malware */
	case 2:  /* Phishing */
	case 3:  /* Command and Control */
	case 4:  /* DNS Data Exfiltration */
	case 5:  /* Botnet */
	case 6:  /* Cryptomining */
	case 7:  /* Spyware & Adware */
	case 9:  /* Adult Content */
	case 10: /* Pornography */
	case 11: /* Gambling */
	case 12: /* Games */
	case 13: /* Anonymizers & Proxies */
	case 14: /* VPN Services */
	case 15: /* Hacking */
	case 16: /* Drugs */
	case 18: /* Weapons */
	case 19: /* Violence & Hate */
	case 20: /* Self Harm */
	case 24: /* File Sharing & P2P */
		return 1;
	default:
		return 0;
	}
}

static int ak_parse_int_field(const char *body, size_t len, const char *key, int *val_out) {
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

int holt_fp_akamai_sia_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Akamai SIA empty response");
		return -1;
	}

	int cat_id = -1;
	if (ak_parse_int_field(body, len, "category_id", &cat_id) != 0 &&
	    ak_parse_int_field(body, len, "categoryId", &cat_id) != 0 &&
	    ak_parse_int_field(body, len, "categories", &cat_id) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Akamai SIA missing category id");
		return -1;
	}

	const char *name = holt_fp_akamai_sia_cat_name(cat_id);
	if (cat_id == 99 || cat_id <= 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", name ? name : "Uncategorized");
		return 0;
	}

	out->verdict = holt_fp_akamai_sia_is_blocked_cat(cat_id) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	if (name) {
		snprintf(out->category, sizeof(out->category), "%s", name);
	} else {
		snprintf(out->category, sizeof(out->category), "Akamai SIA Category %d", cat_id);
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL
typedef struct ak_resp_buf {
	char data[8192];
	size_t len;
} ak_resp_buf;

static size_t ak_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	ak_resp_buf *rb = (ak_resp_buf *)ud;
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

int holt_fp_akamai_sia_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_AKAMAI_SIA_SOURCE);
	if (!holt_fp_akamai_sia_is_configured()) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured (missing Akamai SIA credentials)");
		return -1;
	}
#ifdef HOLT_HAVE_CURL
	const char *api_host = holt_cred_get("HOLT_AKAMAI_SIA_HOST");
	if (!api_host || !api_host[0]) api_host = HOLT_AKAMAI_SIA_DEFAULT_HOST;
	const char *ckey = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_TOKEN");
	if (!ckey || !ckey[0]) ckey = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_KEY");
	if (!ckey || !ckey[0]) ckey = holt_cred_get("HOLT_AKAMAI_SIA_TOKEN");
	const char *csec = holt_cred_get("HOLT_AKAMAI_SIA_CLIENT_SECRET");
	char path_q[384];
	int pqn = snprintf(path_q, sizeof(path_q), "/etp-report/v3/domains/%s", host);
	if (pqn <= 0 || (size_t)pqn >= sizeof(path_q)) return -1;
	char url[768];
	int n = snprintf(url, sizeof(url), "https://%s%s", api_host, path_q);
	if (n <= 0 || (size_t)n >= sizeof(url)) return -1;

	time_t now_t = time(NULL);
	struct tm utc_tm;
	gmtime_r(&now_t, &utc_tm);
	char ts[96];
	strftime(ts, sizeof(ts), "%Y%m%dT%H:%M:%S+0000", &utc_tm);
	uint8_t nbuf[16] = { 0 };
	(void)holt_rand_bytes(nbuf, sizeof(nbuf));
	char nonce[40];
	snprintf(nonce, sizeof(nonce),
	         "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
	         nbuf[0], nbuf[1], nbuf[2], nbuf[3], nbuf[4], nbuf[5], nbuf[6], nbuf[7],
	         nbuf[8], nbuf[9], nbuf[10], nbuf[11], nbuf[12], nbuf[13], nbuf[14], nbuf[15]);

	char eg_auth[768];
	char eg_xauth[768];
	if (holt_fp_akamai_sia_build_edgegrid_auth(ckey, csec, api_host, path_q, ts, nonce,
	                                           eg_auth, sizeof(eg_auth),
	                                           eg_xauth, sizeof(eg_xauth)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Akamai EdgeGrid sign failed");
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;
	ak_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	char auth_hdr[820];
	char xauth_hdr[820];
	snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: %s", eg_auth);
	snprintf(xauth_hdr, sizeof(xauth_hdr), "X-Akamai-Authorization: %s", eg_xauth);
	hdrs = curl_slist_append(hdrs, auth_hdr);
	hdrs = curl_slist_append(hdrs, xauth_hdr);
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ak_write_cb);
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
		snprintf(out->category, sizeof(out->category), "Probe error: Akamai SIA HTTP %ld", status);
		return -1;
	}
	return holt_fp_akamai_sia_parse_response(rb.data, rb.len, out);
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl unavailable");
	return -1;
#endif
}

int holt_fp_akamai_sia_register(holt_filter_engine *eng) {
	if (!eng || !holt_fp_akamai_sia_is_configured()) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_AKAMAI_SIA_SOURCE,
		.auth = "edgegrid",
		.check = holt_fp_akamai_sia_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_AKAMAI_SIA_SLUG, &ops, NULL);
}
