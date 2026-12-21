/*
 * src/c/filter_probe_interclass.c - InterCLASS Filtering Service (ICFS) URL check probe.
 *
 * Recovered from the InterCLASS Filtering Service MV3 Chrome extension bundle
 * (catalog id jbddgjglgkkneonnineaohdhabjbgopi, v6.5.2026.1203, src/scripts/api.ts
 * and src/dataAccess/env_mgr.ts):
 *
 *   POST https://wf.interclasscloud.com/url_check/v3
 *   Headers:
 *     Accept: application/json
 *     Cache-Control: no-cache
 *     Content-Type: application/json;charset=UTF-8
 *   Body:
 *     {"user_mailaddress":"probe@example.invalid","target_url":"https://<host>/",
 *      "category_list":"101,102,...,2403","alert_category_list":[],
 *      "org_id":-1,"group_id":-1,"parent_org_id":-1}
 *
 * Authentication: none. The endpoint validates that user_mailaddress is non-empty
 * (returning HTTP 400 {"Category":null,"check_result":"INVALID_PARAM"} when empty)
 * and accepts the extension's default org_id/group_id/parent_org_id of -1.
 *
 * Category discovery: the server evaluates target_url against the client-supplied
 * category_list and returns {"Category":["<id>",...],"check_result":"BLOCK"} when
 * any listed category matches, or {"Category":[],"check_result":"PASS"} when none
 * match. Sending all 150 numeric leaf categories from filter_category.json (< 20000,
 * excluding 999999 Uncategorized) causes the server to reveal the exact category ID(s)
 * for every categorized domain while returning PASS + [] for uncategorized domains.
 * Our parser then maps the returned category ID(s) to English names and applies the
 * standard K-12 blocked category policy.
 */
#include "filter_probe_interclass.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define IC_CONNECT_TIMEOUT_MS 2000L
#define IC_HTTP_TIMEOUT_MS    4000L
#define IC_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

/* All 150 numeric leaf category IDs from filter_category.json (101..2403). */
static const char k_all_leaf_categories[] =
    "101,102,103,104,105,106,107,"
    "201,202,"
    "301,302,303,304,305,306,"
    "401,"
    "501,502,503,504,505,506,507,508,509,510,511,"
    "601,602,"
    "701,702,703,704,"
    "801,802,803,804,805,806,"
    "901,902,903,904,905,906,907,908,909,910,911,912,913,914,915,916,917,918,919,920,921,"
    "1001,1002,1003,1004,"
    "1101,1102,1103,1104,1105,"
    "1201,1202,"
    "1301,1302,1303,1304,1305,1306,"
    "1401,1402,1403,1404,1405,1406,1407,1408,1409,1410,1411,1412,1413,1414,1415,1416,1417,1418,1419,"
    "1501,1502,1503,1504,1505,1506,1507,1508,1509,1510,1511,1512,1513,1514,1515,1516,1517,1518,"
    "1601,1602,1603,1604,1605,1606,"
    "1701,1702,1703,1704,1705,1706,"
    "1801,1802,1803,1804,1805,"
    "1901,1902,"
    "2001,"
    "2101,2102,"
    "2201,2202,2203,2204,2205,2206,2207,"
    "2301,2302,2303,2304,"
    "2401,2402,2403";

const char *holt_fp_interclass_cat_name(int id) {
	if (id < 100 || id > 999999) {
		return "Unknown";
	}
	switch (id) {
	/* 100: Illegal */
	case 100: return "Illegal Activity";
	case 101: return "Illegal Activity";
	case 102: return "Copyright Infringement";
	case 103: return "Child Pornography";
	case 104: return "Illegal Drugs";
	case 105: return "Drug Abuse";
	case 106: return "Self Harm";
	case 107: return "Online Casino";

	/* 200: Adult & Fetishism */
	case 200: return "Pornography";
	case 201: return "Pornography";
	case 202: return "Fetishism";

	/* 300: Security */
	case 300: return "Security";
	case 301: return "Hacking & Cracking";
	case 302: return "Malware";
	case 303: return "Drive-By Downloads";
	case 304: return "Phishing & Fraud";
	case 305: return "Open Proxy";
	case 306: return "Filter Avoidance";

	/* 400: Dating */
	case 400: return "Dating";
	case 401: return "Dating";

	/* 500: Finance */
	case 500: return "Finance";
	case 501: return "Financial Information";
	case 502: return "Investing";
	case 503: return "Insurance Applications";
	case 504: return "Financial Services";
	case 505: return "Securities & Futures";
	case 506: return "Insurance";
	case 507: return "Banking";
	case 508: return "Loans & Payments";
	case 509: return "Loyalty & Rewards";
	case 510: return "Memberships";
	case 511: return "Real Estate";

	/* 600: Gambling */
	case 600: return "Gambling";
	case 601: return "Gambling";
	case 602: return "Lottery & Sports Betting";

	/* 700: Shopping */
	case 700: return "Shopping";
	case 701: return "Retail & Shopping";
	case 702: return "Commercial Facilities";
	case 703: return "Online Shopping";
	case 704: return "Auctions";

	/* 800: Communication */
	case 800: return "Communication";
	case 801: return "Social Networking";
	case 802: return "Forums & Chat";
	case 803: return "Q&A Sites";
	case 804: return "Blogs";
	case 805: return "Webmail";
	case 806: return "Mailing Lists";

	/* 900: IT Services */
	case 900: return "IT Services";
	case 901: return "Email Newsletters";
	case 902: return "Web Archive & Cache";
	case 903: return "Dictionary & Translation";
	case 904: return "Web Translation";
	case 905: return "Encyclopedia";
	case 906: return "Bookmarks & Links";
	case 907: return "URL Shorteners";
	case 908: return "Video Streaming";
	case 909: return "Live Video";
	case 910: return "Cloud Storage";
	case 911: return "Reviews & Comments";
	case 912: return "Location Services";
	case 913: return "P2P File Sharing";
	case 914: return "Domain Parking";
	case 915: return "Web Applications";
	case 916: return "Software Downloads";
	case 917: return "Updates & Drivers";
	case 918: return "Digital Assets";
	case 919: return "IT & Technology";
	case 920: return "Dynamic DNS";
	case 921: return "AI Services";

	/* 1000: ISP, Portal & Hosting */
	case 1000: return "Portals & Hosting";
	case 1001: return "ISP";
	case 1002: return "Portal Sites";
	case 1003: return "Search Engines";
	case 1004: return "Web Hosting";

	/* 1100: Business & Economy */
	case 1100: return "Business";
	case 1101: return "Jobs & Careers";
	case 1102: return "Business Seminars";
	case 1103: return "Business & Economy";
	case 1104: return "Business Organizations";
	case 1105: return "Side Business";

	/* 1200: Extreme Content */
	case 1200: return "Extreme Content";
	case 1201: return "Extremism & Cults";
	case 1202: return "Gore & Violence";

	/* 1300: Mature */
	case 1300: return "Mature";
	case 1301: return "Weapons";
	case 1302: return "Illicit Information";
	case 1303: return "Hate & Advocacy";
	case 1304: return "Alcohol & Tobacco";
	case 1305: return "Adult Nightlife";
	case 1306: return "Other Mature";

	/* 1400: Hobbies & Entertainment */
	case 1400: return "Entertainment";
	case 1401: return "Games";
	case 1402: return "TV & Radio";
	case 1403: return "Movies & Theater";
	case 1404: return "Music";
	case 1405: return "Books & Magazines";
	case 1406: return "Comics & Anime";
	case 1407: return "Celebrities";
	case 1408: return "Swimsuit & Gravure";
	case 1409: return "Fashion & Beauty";
	case 1410: return "Cosplay";
	case 1411: return "Fortune Telling";
	case 1412: return "Sports & Leisure";
	case 1413: return "Pets & Animals";
	case 1414: return "Toys & Models";
	case 1415: return "Amusement";
	case 1416: return "DIY & Gardening";
	case 1417: return "Sweepstakes";
	case 1418: return "General Entertainment";
	case 1419: return "Other Entertainment";

	/* 1500: Lifestyle */
	case 1500: return "Lifestyle";
	case 1501: return "Transportation";
	case 1502: return "Automotive";
	case 1503: return "Other Vehicles";
	case 1504: return "Maps";
	case 1505: return "Travel & Lodging";
	case 1506: return "Utilities";
	case 1507: return "Postal & Logistics";
	case 1508: return "Local & Community";
	case 1509: return "Home & Living";
	case 1510: return "Home Services";
	case 1511: return "Events";
	case 1512: return "Public Facilities";
	case 1513: return "Templates";
	case 1514: return "Food & Dining";
	case 1515: return "Matchmaking";
	case 1516: return "Ceremonies";
	case 1517: return "Parenting";
	case 1518: return "Religion";

	/* 1600: Health & Medical */
	case 1600: return "Health";
	case 1601: return "Medical";
	case 1602: return "Nursing & Welfare";
	case 1603: return "Wellness";
	case 1604: return "Sex Education";
	case 1605: return "Cosmetic Surgery";
	case 1606: return "Mental Health";

	/* 1700: Education & Science */
	case 1700: return "Education";
	case 1701: return "Schools & Education";
	case 1702: return "Learning";
	case 1703: return "Science & Research";
	case 1704: return "Language & Training";
	case 1705: return "Arts & Culture";
	case 1706: return "Museums";

	/* 1800: Government & Politics */
	case 1800: return "Government";
	case 1801: return "Government & Local";
	case 1802: return "Political Parties";
	case 1803: return "Diplomacy & International";
	case 1804: return "Military & Defense";
	case 1805: return "Political Commentary";

	/* 1900: Advertising */
	case 1900: return "Advertising";
	case 1901: return "Marketing";
	case 1902: return "Online Ads";

	/* 2000: Spam */
	case 2000: return "Spam";
	case 2001: return "Spam";

	/* 2100: News */
	case 2100: return "News";
	case 2101: return "News";
	case 2102: return "Weather & Disasters";

	/* 2200: Services */
	case 2200: return "Services";
	case 2201: return "Legal Services";
	case 2202: return "Accounting & Tax";
	case 2203: return "Investigation Services";
	case 2204: return "Design";
	case 2205: return "Consulting";
	case 2206: return "Translation Services";
	case 2207: return "Other Services";

	/* 2300: Industry */
	case 2300: return "Industry";
	case 2301: return "Agriculture & Fisheries";
	case 2302: return "Construction";
	case 2303: return "Manufacturing";
	case 2304: return "Other Industry";

	/* 2400: System Content */
	case 2400: return "System Content";
	case 2401: return "Image Servers";
	case 2402: return "CDN";
	case 2403: return "Other System Content";

	/* Special codes */
	case 20076: return "Unsupported URL";
	case 20083: return "Private IP Address";
	case 999990:
	case 999999: return "Uncategorized";

	default: return "Unknown";
	}
}

int holt_fp_interclass_cat_is_blocked(int id) {
	if (id >= 100 && id <= 107) return 1;   /* Illegal, CSAM, Drugs, Suicide, Online Casino */
	if (id >= 200 && id <= 202) return 1;   /* Pornography, Fetishism */
	if (id >= 300 && id <= 306) return 1;   /* Cracking, Malware, DBD, Phishing, Proxy, Avoidance */
	if (id == 400 || id == 401) return 1;   /* Dating */
	if (id >= 600 && id <= 602) return 1;   /* Gambling, Lottery */
	if (id == 913) return 1;                /* P2P File Sharing */
	if (id >= 1200 && id <= 1202) return 1; /* Extremism, Gore & Violence */
	if (id >= 1300 && id <= 1306) return 1; /* Weapons, Illicit, Hate, Alcohol/Tobacco, Adult */
	if (id == 1408) return 1;               /* Swimsuit & Gravure */
	if (id == 2000 || id == 2001) return 1; /* Spam */
	return 0;
}

static const char *ic_skip_ws(const char *p) {
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

/* Skip a JSON value starting at `p` (object, array, string, or primitive). */
static const char *ic_skip_json_value(const char *p) {
	if (!p) return NULL;
	p = ic_skip_ws(p);
	if (*p == '"') {
		p++;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		return (*p == '"') ? (p + 1) : NULL;
	}
	if (*p == '{' || *p == '[') {
		char open_ch = *p;
		char close_ch = (open_ch == '{') ? '}' : ']';
		int depth = 1;
		p++;
		while (*p && depth > 0) {
			if (*p == '"') {
				p = ic_skip_json_value(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == open_ch) depth++;
			else if (*p == close_ch) depth--;
			p++;
		}
		return (depth == 0) ? p : NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
	return p;
}

/* Locate the value token after a top-level "<key>": in a JSON object. */
static const char *ic_find_json_key(const char *buf, const char *key) {
	if (!buf || !key || !*key) return NULL;
	const char *p = ic_skip_ws(buf);
	if (*p != '{') return NULL;
	p++;
	size_t klen = strlen(key);
	while (*p) {
		p = ic_skip_ws(p);
		if (*p == ',') {
			p = ic_skip_ws(p + 1);
		}
		if (*p == '}' || *p == '\0') return NULL;
		if (*p != '"') return NULL;
		const char *kstart = p + 1;
		p++;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		if (*p != '"') return NULL;
		size_t cur_len = (size_t)(p - kstart);
		p = ic_skip_ws(p + 1);
		if (*p != ':') return NULL;
		p = ic_skip_ws(p + 1);
		if (cur_len == klen && memcmp(kstart, key, klen) == 0) {
			return p;
		}
		p = ic_skip_json_value(p);
		if (!p) return NULL;
	}
	return NULL;
}

/* Parse a JSON string token starting at p (must point to '"'). */
static int ic_parse_json_string(const char *p, char *out, size_t cap, const char **next_out) {
	if (!p || *p != '"' || !out || cap == 0) return -1;
	p++;
	size_t n = 0;
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (!*p) return -1;
			ch = *p++;
		}
		if (n + 1u < cap) {
			out[n++] = ch;
		}
	}
	if (*p != '"') return -1;
	out[n] = '\0';
	if (next_out) *next_out = p + 1;
	return 0;
}

static int ic_parse_strict_int(const char *s, int *out_val) {
	if (!s || !*s) return -1;
	char *end = NULL;
	long v = strtol(s, &end, 10);
	if (end == s || *end != '\0') return -1;
	if (v < 0 || v > 10000000L) return -1;
	*out_val = (int)v;
	return 0;
}

int holt_fp_interclass_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) return -1;

	char buf[HOLT_INTERCLASS_RESP_CAP];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *start = ic_skip_ws(buf);
	if (*start != '{') return -1;
	const char *obj_end = ic_skip_json_value(start);
	if (!obj_end || *ic_skip_ws(obj_end) != '\0') return -1;

	const char *cr_val = ic_find_json_key(buf, "check_result");
	if (!cr_val) return -1;

	char check_result[64];
	if (ic_parse_json_string(cr_val, check_result, sizeof(check_result), NULL) != 0) {
		return -1;
	}

	int is_pass = (strcmp(check_result, "PASS") == 0);
	int is_block = (strcmp(check_result, "BLOCK") == 0);
	if (!is_pass && !is_block) {
		/* INVALID_PARAM, NO_USER, DB_DEAD, CLIENT_ERROR, SERVER_ERROR, RETRY */
		return -1;
	}

	const char *cat_val = ic_find_json_key(buf, "Category");
	if (!cat_val) return -1;

	/* Category must be a JSON array (possibly empty) or null on PASS. */
	char cats_joined[sizeof(out->category)];
	cats_joined[0] = '\0';
	size_t joined_len = 0;
	int cat_count = 0;
	int any_blocked = 0;
	int only_uncat = 1;

	if (*cat_val == '[') {
		const char *p = ic_skip_ws(cat_val + 1);
		while (*p && *p != ']') {
			char token[32];
			if (*p == '"') {
				if (ic_parse_json_string(p, token, sizeof(token), &p) != 0) {
					return -1;
				}
			} else if (isdigit((unsigned char)*p)) {
				size_t tn = 0;
				while (isdigit((unsigned char)*p)) {
					if (tn + 1u < sizeof(token)) token[tn++] = *p;
					p++;
				}
				token[tn] = '\0';
			} else {
				return -1;
			}

			if (token[0] != '\0') {
				const char *label = NULL;
				char fallback[32];
				int id = 0;

				if (strcmp(token, "LIST") == 0) {
					label = "Admin Blocked";
					any_blocked = 1;
					only_uncat = 0;
				} else if (ic_parse_strict_int(token, &id) == 0) {
					if (id != 999999 && id != 999990) {
						only_uncat = 0;
					}
					if (holt_fp_interclass_cat_is_blocked(id)) {
						any_blocked = 1;
					}
					label = holt_fp_interclass_cat_name(id);
					if (!label || strcmp(label, "Unknown") == 0) {
						snprintf(fallback, sizeof(fallback), "Category %d", id);
						label = fallback;
					}
				} else {
					only_uncat = 0;
					label = token;
				}

				if (cat_count > 0 && joined_len + 2u < sizeof(cats_joined)) {
					cats_joined[joined_len++] = ',';
					cats_joined[joined_len++] = ' ';
					cats_joined[joined_len] = '\0';
				}
				if (joined_len + 1u < sizeof(cats_joined)) {
					int w = snprintf(cats_joined + joined_len,
					                 sizeof(cats_joined) - joined_len, "%s", label);
					if (w > 0) {
						size_t rem = sizeof(cats_joined) - 1u - joined_len;
						joined_len += ((size_t)w < rem) ? (size_t)w : rem;
					}
				}
				cat_count++;
			}

			p = ic_skip_ws(p);
			if (*p == ',') {
				p = ic_skip_ws(p + 1);
			} else if (*p != ']') {
				return -1;
			}
		}
		if (*p != ']') return -1;
	} else if (strncmp(cat_val, "null", 4) != 0) {
		return -1;
	}

	if (cat_count == 0) {
		if (is_block) {
			return -1;
		}
		snprintf(out->category, sizeof(out->category), "Allowed");
		out->verdict = HOLT_VERDICT_ALLOW;
		return 0;
	}

	if (only_uncat) {
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		out->verdict = is_block ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		return 0;
	}

	snprintf(out->category, sizeof(out->category), "%s", cats_joined);
	out->verdict = any_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct ic_resp_buf {
	char data[HOLT_INTERCLASS_RESP_CAP];
	size_t len;
} ic_resp_buf;

static size_t ic_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	ic_resp_buf *rb = (ic_resp_buf *)userdata;
	if (!rb || size == 0 || nmemb > SIZE_MAX / size) return 0;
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

static int ic_host_is_safe_json(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '/') {
			return 0;
		}
	}
	return 1;
}

int holt_fp_interclass_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	if (!ic_host_is_safe_json(host) || !out) return -1;

	char post_body[1536];
	int pn = snprintf(post_body, sizeof(post_body),
	                  "{\"user_mailaddress\":\"probe@example.invalid\","
	                  "\"target_url\":\"https://%s/\","
	                  "\"category_list\":\"%s\","
	                  "\"alert_category_list\":[],"
	                  "\"org_id\":-1,"
	                  "\"group_id\":-1,"
	                  "\"parent_org_id\":-1}",
	                  host, k_all_leaf_categories);
	if (pn <= 0 || (size_t)pn >= sizeof(post_body)) {
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	ic_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: application/json");
	headers = curl_slist_append(headers, "Cache-Control: no-cache");
	headers = curl_slist_append(headers, "Content-Type: application/json;charset=UTF-8");

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_INTERCLASS_ENDPOINT);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, IC_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ic_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, IC_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, IC_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		return -1;
	}

	if (holt_fp_interclass_parse_response(rb.data, rb.len, out) != 0) {
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "interclass-api");
	return 0;
}

int holt_fp_interclass_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = "interclass-api",
		.auth = "none",
		.check = holt_fp_interclass_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_INTERCLASS_SLUG, &ops, NULL);
}

#else

int holt_fp_interclass_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	(void)out;
	return -1;
}

int holt_fp_interclass_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
