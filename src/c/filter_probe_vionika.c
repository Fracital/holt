/*
 * src/c/filter_probe_vionika.c - Vionika Web Filter URL classification probe.
 *
 * Endpoint (POST only; GET returns 404):
 *   POST https://www.vionika.com/services/examine/domain
 *   {"domainName":"<host>","key":"<key>","v":"1"}
 *
 * Category table: 46 entries from Web Filter for Chrome (elebdopnkeckgfhkeeefmpmjjglandmi)
 * options.js at byte offset 13145, plus 11 commonly returned IDs mapped from live checks.
 * Unmapped IDs are reported as "Vionika category <id>".
 */
#include "filter_probe_vionika.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

typedef struct vionika_cat_entry {
	int id;
	const char *title;
} vionika_cat_entry;

static const vionika_cat_entry k_vionika_cats[] = {
	{ 1,     "Video & Streaming" },
	{ 4,     "Developer & Security" },
	{ 11,    "Education" },
	{ 16,    "Higher Education" },
	{ 1000,  "Unclassified" },
	{ 1002,  "Security Research" },
	{ 10002, "Prone to Bad Content" },
	{ 10010, "Uncategorized" },
	{ 1003,  "Finance & Banking" },
	{ 1004,  "Software & SaaS" },
	{ 1005,  "Computers & Internet" },
	{ 1007,  "Shopping" },
	{ 1009,  "Travel & Vacation" },
	{ 1011,  "Pornography" },
	{ 1016,  "Trading & Investment" },
	{ 1017,  "Education & Learning" },
	{ 1040,  "Higher Education" },
	{ 1062,  "Nudity" },
	{ 10007, "Unsafe Search Engines" },
	{ 1029,  "Reference" },
	{ 1031,  "File Sharing Sites" },
	{ 1027,  "Gambling" },
	{ 1010,  "Drugs" },
	{ 1076,  "Alcohol & Tobacco" },
	{ 1008,  "Cult & Occult" },
	{ 1014,  "Social Networking" },
	{ 1018,  "Dating" },
	{ 1019,  "Sex Education" },
	{ 1020,  "Religion" },
	{ 1021,  "Entertainment & Arts" },
	{ 1022,  "Personal Sites & Blogs" },
	{ 1025,  "Streaming Media" },
	{ 1026,  "Job Search" },
	{ 1030,  "Shareware & Freeware" },
	{ 1033,  "Hacking" },
	{ 1034,  "Games" },
	{ 1036,  "Weapons" },
	{ 1037,  "Pay to Surf" },
	{ 1038,  "Hunting & Fishing" },
	{ 1042,  "Sports" },
	{ 1044,  "Questionable" },
	{ 1046,  "Hate & Racism" },
	{ 1047,  "Personal Storage" },
	{ 1048,  "Violence & Suicide" },
	{ 1049,  "Keyloggers & Monitoring" },
	{ 1050,  "Search Engines" },
	{ 1052,  "Web Ads" },
	{ 1053,  "Plagiarism" },
	{ 1054,  "Gross" },
	{ 1056,  "Malware Sites" },
	{ 1057,  "Phishing & Other Frauds" },
	{ 1058,  "VPN or Proxy Sites" },
	{ 1059,  "Spyware & Adware" },
	{ 1060,  "Music & Audio" },
	{ 1061,  "Government" },
	{ 1063,  "News & Media" },
	{ 1064,  "Illegal" },
	{ 1066,  "Internet Communications" },
	{ 1067,  "Bot Nets" },
	{ 1068,  "Abortion" },
	{ 1069,  "Health & Medicine" },
	{ 1071,  "Spam URLs" },
	{ 1075,  "Parked Domains" },
	{ 1078,  "Image & Video Search" },
	{ 1079,  "Fashion & Beauty" },
	{ 2002,  "Web Hosting Sites" },
};

const char *holt_fp_vionika_cat_name(int id) {
	for (size_t i = 0; i < sizeof(k_vionika_cats) / sizeof(k_vionika_cats[0]); i++) {
		if (k_vionika_cats[i].id == id) return k_vionika_cats[i].title;
	}
	return NULL;
}

size_t holt_fp_vionika_cat_count(void) {
	return sizeof(k_vionika_cats) / sizeof(k_vionika_cats[0]);
}

int holt_fp_vionika_is_prohibited(int id) {
	switch (id) {
	case 1011:  /* Pornography */
	case 1062:  /* Nudity */
	case 10002: /* Prone to Bad Content */
	case 10007: /* Unsafe Search Engines */
	case 1031:  /* File Sharing Sites */
	case 1058:  /* VPN or Proxy Sites */
	case 1056:  /* Malware Sites */
	case 1057:  /* Phishing & Other Frauds */
	case 1067:  /* Bot Nets */
	case 1071:  /* Spam URLs */
	case 1059:  /* Spyware & Adware */
	case 1049:  /* Keyloggers & Monitoring */
	case 1027:  /* Gambling */
	case 1010:  /* Drugs */
	case 1036:  /* Weapons */
	case 1046:  /* Hate & Racism */
	case 1048:  /* Violence & Suicide */
	case 1064:  /* Illegal */
	case 1033:  /* Hacking */
		return 1;
	default:
		return 0;
	}
}

static const char *vk_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *vk_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = vk_skip_ws(p + pn);
		if (*after == ':') return vk_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

int holt_fp_vionika_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *rc_p = vk_find_key(buf, "resultCode");
	if (!rc_p) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Vionika missing resultCode");
		return -1;
	}
	char *endp = NULL;
	long rcode = strtol(rc_p, &endp, 10);
	if (endp == rc_p) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Vionika invalid resultCode");
		return -1;
	}
	if (rcode == -10) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Vionika bad key");
		return -1;
	}
	if (rcode == -15) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Vionika missing key");
		return -1;
	}
	if (rcode != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Vionika resultCode %ld", rcode);
		return -1;
	}

	const char *ca_p = vk_find_key(buf, "categories");
	if (!ca_p || *ca_p != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Vionika missing categories");
		return -1;
	}

	int cat_count = 0;
	int blocked = 0;
	long first_id = -1;
	long first_prohibited_id = -1;

	const char *p = vk_skip_ws(ca_p + 1);
	while (*p && *p != ']') {
		char *num_end = NULL;
		long cid = strtol(p, &num_end, 10);
		if (num_end == p) break;
		p = vk_skip_ws(num_end);

		if (cat_count == 0) first_id = cid;
		if (holt_fp_vionika_is_prohibited((int)cid)) {
			if (!blocked) first_prohibited_id = cid;
			blocked = 1;
		}
		cat_count++;

		if (*p == ',') p = vk_skip_ws(p + 1);
	}

	/* Report the decisive category (first prohibited ID in vendor order when blocked,
	 * otherwise first returned ID). Unnamed IDs are labeled "Vionika category <id>"
	 * so a bare integer is never emitted as a category name. */
	if (blocked) {
		const char *name = holt_fp_vionika_cat_name((int)first_prohibited_id);
		out->verdict = HOLT_VERDICT_BLOCK;
		if (name) {
			snprintf(out->category, sizeof(out->category), "%s", name);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Vionika category %ld", first_prohibited_id);
		}
	} else if (cat_count > 0) {
		const char *name = holt_fp_vionika_cat_name((int)first_id);
		out->verdict = HOLT_VERDICT_ALLOW;
		if (name) {
			snprintf(out->category, sizeof(out->category), "%s", name);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Vionika category %ld", first_id);
		}
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct vk_resp_buf {
	char data[4096];
	size_t len;
} vk_resp_buf;

static size_t vk_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	vk_resp_buf *rb = (vk_resp_buf *)userdata;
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

static int vk_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_vionika_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !vk_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_VIONIKA_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_VIONIKA_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_VIONIKA_ENDPOINT;
	const char *key = holt_cred_get(HOLT_VIONIKA_KEY_ENV);
	if (!key || !key[0]) key = HOLT_VIONIKA_DEFAULT_KEY;

	char key_esc[256];
	holt_json_escape(key, key_esc, sizeof(key_esc));

	char payload[512];
	int pn = snprintf(payload, sizeof(payload),
	                  "{\"domainName\":\"%s\",\"key\":\"%s\",\"v\":\"1\"}", host, key_esc);
	if (pn <= 0 || (size_t)pn >= sizeof(payload)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");
	headers = curl_slist_append(headers, "Accept: application/json");

	vk_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, vk_write_cb);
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
		         "Probe error: Vionika HTTP %ld", status);
		return -1;
	}

	return holt_fp_vionika_parse_response(rb.data, rb.len, out);
}

int holt_fp_vionika_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_VIONIKA_SOURCE,
		.auth = "none",
		.check = holt_fp_vionika_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_VIONIKA_SLUG, &ops, NULL);
}

#else

int holt_fp_vionika_probe_check(void *ud, const holt_filter_vendor_info *vendor,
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

int holt_fp_vionika_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
