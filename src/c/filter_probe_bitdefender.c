/*
 * src/c/filter_probe_bitdefender.c - Bitdefender TrafficLight public URL check probe.
 *
 * Endpoint:
 *   GET https://nimbus.bitdefender.net/url/status?url=<host>
 *
 * No credential or header is required. Verdict rule:
 *   - status_code != 0 or malformed JSON -> HOLT_VERDICT_ERROR
 *   - Any category in the blocked set OR domain_grey == true -> HOLT_VERDICT_BLOCK
 *   - Non-empty categories outside the blocked set -> HOLT_VERDICT_ALLOW
 *   - Empty categories and domain_grey == false -> HOLT_VERDICT_UNKNOWN
 */
#include "filter_probe_bitdefender.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int bd_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

int holt_fp_bitdefender_cat_is_blocked(const char *cat) {
	if (!cat || !cat[0]) return 0;
	static const char *const k_blocked[] = {
		"porn",
		"gambling",
		"malware",
		"phishing",
		"adult",
		"drugs",
		"weapons",
		"violence",
		"proxy",
		"illegal",
		"hate",
		"extremism",
		"fraud",
		"scam",
		"spyware",
		"spam",
		"botnet",
		"cryptomining",
		"suspicious",
	};
	for (size_t i = 0; i < sizeof(k_blocked) / sizeof(k_blocked[0]); i++) {
		if (bd_ci_eq(cat, k_blocked[i])) return 1;
	}
	return 0;
}

static void bd_normalize_category(const char *raw, char *out, size_t cap) {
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
		{ "computers", "Computers" },
		{ "software", "Software" },
		{ "technology", "Technology" },
		{ "internet", "Internet" },
		{ "informationtechnology", "Information Technology" },
		{ "webhosting", "Web Hosting" },
		{ "newsandmedia", "News & Media" },
		{ "news", "News" },
		{ "entertainment", "Entertainment" },
		{ "streaming", "Streaming" },
		{ "streamingmedia", "Streaming Media" },
		{ "audioandvideo", "Audio & Video" },
		{ "music", "Music" },
		{ "movies", "Movies" },
		{ "education", "Education" },
		{ "reference", "Reference" },
		{ "business", "Business" },
		{ "finance", "Finance" },
		{ "banking", "Banking" },
		{ "shopping", "Shopping" },
		{ "ecommerce", "E-Commerce" },
		{ "travel", "Travel" },
		{ "health", "Health" },
		{ "sports", "Sports" },
		{ "government", "Government" },
		{ "politics", "Politics" },
		{ "religion", "Religion" },
		{ "lifestyle", "Lifestyle" },
		{ "realestate", "Real Estate" },
		{ "jobsearch", "Job Search" },
		{ "jobs", "Jobs" },
		{ "dating", "Dating" },
		{ "personals", "Personals" },
		{ "forums", "Forums" },
		{ "blogs", "Blogs" },
		{ "chat", "Chat" },
		{ "email", "Email" },
		{ "webmail", "Webmail" },
		{ "messaging", "Messaging" },
		{ "filesharing", "File Sharing" },
		{ "peertopeer", "Peer to Peer" },
		{ "p2p", "Peer to Peer" },
		{ "downloads", "Downloads" },
		{ "cloudstorage", "Cloud Storage" },
		{ "gambling", "Gambling" },
		{ "malware", "Malware" },
		{ "phishing", "Phishing" },
		{ "adult", "Adult Content" },
		{ "drugs", "Drugs" },
		{ "weapons", "Weapons" },
		{ "violence", "Violence" },
		{ "proxy", "Proxy" },
		{ "proxies", "Proxies" },
		{ "anonymizer", "Anonymizer" },
		{ "illegal", "Illegal" },
		{ "hate", "Hate Speech" },
		{ "hatespeech", "Hate Speech" },
		{ "extremism", "Extremism" },
		{ "fraud", "Fraud" },
		{ "scam", "Scam" },
		{ "spyware", "Spyware" },
		{ "adware", "Adware" },
		{ "spam", "Spam" },
		{ "botnet", "Botnet" },
		{ "cryptomining", "Cryptomining" },
		{ "suspicious", "Suspicious" },
		{ "advertising", "Advertising" },
		{ "ads", "Advertising" },
		{ "analytics", "Analytics" },
		{ "misc", "Misc" },
		{ "miscellaneous", "Miscellaneous" },
		{ "general", "General" },
		{ "uncategorized", "Uncategorized" },
		{ "unclassified", "Unclassified" },
		{ "parked", "Parked Domain" },
		{ "parkeddomain", "Parked Domain" },
		{ "alcohol", "Alcohol" },
		{ "tobacco", "Tobacco" },
		{ "alcoholandtobacco", "Alcohol & Tobacco" },
		{ "domain_grey", "Grey-Market Domain" },
	};
	for (size_t i = 0; i < sizeof(k_map) / sizeof(k_map[0]); i++) {
		if (bd_ci_eq(raw, k_map[i].slug)) {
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

static const char *bd_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *bd_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = bd_skip_ws(p + pn);
		if (*after == ':') return bd_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

int holt_fp_bitdefender_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *sc_p = bd_find_key(buf, "status_code");
	if (!sc_p) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: missing status_code");
		return -1;
	}
	char *endp = NULL;
	long status_code = strtol(sc_p, &endp, 10);
	if (endp == sc_p) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid status_code");
		return -1;
	}
	if (status_code < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Bitdefender status_code %ld", status_code);
		return -1;
	}

	char status_msg[64];
	status_msg[0] = '\0';
	const char *sm_p = bd_find_key(buf, "status_message");
	if (sm_p && *sm_p == '"') {
		sm_p++;
		size_t o = 0;
		while (*sm_p && *sm_p != '"' && o + 1u < sizeof(status_msg)) {
			status_msg[o++] = *sm_p++;
		}
		status_msg[o] = '\0';
	}

	int domain_grey = 0;
	const char *dg_p = bd_find_key(buf, "domain_grey");
	if (dg_p && strncmp(dg_p, "true", 4) == 0) {
		domain_grey = 1;
	}

	char cats_out[128];
	cats_out[0] = '\0';
	size_t cats_len = 0;
	int cat_count = 0;
	int any_blocked = 0;

	const char *ca_p = bd_find_key(buf, "categories");
	if (ca_p && *ca_p == '[') {
		const char *p = bd_skip_ws(ca_p + 1);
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
				if (holt_fp_bitdefender_cat_is_blocked(item)) {
					any_blocked = 1;
				}
				char norm_item[64];
				bd_normalize_category(item, norm_item, sizeof(norm_item));
				if (cats_len + 1u < sizeof(cats_out)) {
					int w = snprintf(cats_out + cats_len, sizeof(cats_out) - cats_len,
					                 "%s%s", cat_count > 0 ? ", " : "", norm_item);
					if (w > 0) {
						size_t rem = sizeof(cats_out) - cats_len - 1u;
						cats_len += ((size_t)w < rem) ? (size_t)w : rem;
					}
				}
				cat_count++;
			}

			p = bd_skip_ws(p);
			if (*p == ',') p = bd_skip_ws(p + 1);
		}
	}

	/* status_code > 0 (e.g. 1 with status_message "malware") is a positive threat finding;
	 * status_code == 0 ("not found" on threat list) still carries content categories. */
	int has_finding_msg = (status_code > 0 && status_msg[0] && !bd_ci_eq(status_msg, "not found"));
	if (status_code > 0 || any_blocked || domain_grey) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (has_finding_msg && (!cats_out[0] || bd_ci_eq(cats_out, "misc"))) {
			char norm_msg[64];
			bd_normalize_category(status_msg, norm_msg, sizeof(norm_msg));
			snprintf(out->category, sizeof(out->category), "%s", norm_msg);
		} else if (cats_out[0]) {
			snprintf(out->category, sizeof(out->category), "%s", cats_out);
		} else if (status_msg[0]) {
			char norm_msg[64];
			bd_normalize_category(status_msg, norm_msg, sizeof(norm_msg));
			snprintf(out->category, sizeof(out->category), "%s", norm_msg);
		} else {
			snprintf(out->category, sizeof(out->category), "Grey-Market Domain");
		}
	} else if (cat_count > 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", cats_out);
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct bd_resp_buf {
	char data[8192];
	size_t len;
} bd_resp_buf;

static size_t bd_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	bd_resp_buf *rb = (bd_resp_buf *)userdata;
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

static int bd_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_bitdefender_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !bd_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_BITDEFENDER_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_BITDEFENDER_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_BITDEFENDER_ENDPOINT;

	char url[512];
	int un = snprintf(url, sizeof(url), "%s?url=%s", endpoint, host);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	bd_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, bd_write_cb);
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
		         "Probe error: Bitdefender HTTP %ld", status);
		return -1;
	}

	return holt_fp_bitdefender_parse_response(rb.data, rb.len, out);
}

int holt_fp_bitdefender_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_BITDEFENDER_SOURCE,
		.auth = "none",
		.check = holt_fp_bitdefender_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_BITDEFENDER_SLUG, &ops, NULL);
}

#else

int holt_fp_bitdefender_probe_check(void *ud, const holt_filter_vendor_info *vendor,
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

int holt_fp_bitdefender_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
