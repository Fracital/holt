/*
 * src/c/filter_probe_zeroroute.c - Zero-auth filter routes, compiled-in
 * taxonomies, and second-tenant probes for Blocksi, iBoss, Securly, and
 * Linewize.
 */
#include "filter_probe_zeroroute.h"
#include "holt/filter_creds.h"
#include "holt/shm_region.h"
#include "holt/filter_probe_parsers.h"

#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define ZR_CONNECT_TIMEOUT_MS 2000L
#define ZR_HTTP_TIMEOUT_MS    4500L
#define ZR_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

/* ---- Shared helpers -------------------------------------------------------------------------- */

static int zr_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
			return 0;
		}
	}
	return 1;
}

static int zr_url_encode(const char *src, char *out, size_t cap) {
	if (!src || !out || cap == 0) return -1;
	static const char k_hex[] = "0123456789ABCDEF";
	size_t oi = 0;
	for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (oi + 1u >= cap) return -1;
			out[oi++] = (char)c;
		} else {
			if (oi + 3u >= cap) return -1;
			out[oi++] = '%';
			out[oi++] = k_hex[(c >> 4) & 0x0Fu];
			out[oi++] = k_hex[c & 0x0Fu];
		}
	}
	out[oi] = '\0';
	return 0;
}

static int zr_json_find_str(const char *json, const char *key, char *out, size_t cap) {
	if (!json || !key || !out || cap == 0) return -1;
	char needle[128];
	int nn = snprintf(needle, sizeof(needle), "\"%s\"", key);
	if (nn <= 0 || (size_t)nn >= sizeof(needle)) return -1;

	const char *p = strstr(json, needle);
	if (!p) return -1;
	p += (size_t)nn;
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	if (*p != ':') return -1;
	p++;
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	if (*p != '"') return -1;
	p++;

	size_t oi = 0;
	while (*p && *p != '"') {
		if (*p == '\\' && p[1]) {
			p++;
		}
		if (oi + 1u < cap) {
			out[oi++] = *p;
		}
		p++;
	}
	if (*p != '"') return -1;
	out[oi] = '\0';
	return 0;
}

static int zr_strcasecmp(const char *a, const char *b) {
	if (!a || !b) return (a == b) ? 0 : (a ? 1 : -1);
	while (*a && *b) {
		int ca = tolower((unsigned char)*a);
		int cb = tolower((unsigned char)*b);
		if (ca != cb) return ca - cb;
		a++;
		b++;
	}
	return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static const char *zr_strcasestr(const char *hay, const char *needle) {
	if (!hay || !needle || !needle[0]) return NULL;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return p;
	}
	return NULL;
}

/* ---- Task 1: Blocksi Web v1 (92-entry) and AI v2 (89-entry) tables --------------------------- */

typedef struct holt_blocksi_cat_entry {
	int id;
	const char *name;
	const char *group;
	int verdict_kind; /* 0 = allow, 1 = block, 2 = warn, 3 = unknown */
} holt_blocksi_cat_entry;

/*
 * Blocksi Web v1 taxonomy (zc in Blocksi Chrome extension
 * celjchjgliegnlalhjegfcaacphgdkij v3.1.2 optionstab.bundle.js), sorted by
 * ascending ID for binary search. Verified live against service1.blocksi.net.
 */
static const holt_blocksi_cat_entry k_blocksi_web_cats[] = {
	{ 1, "All", "Security Risk", 1 },
	{ 2, "All", "Unethical", 1 },
	{ 3, "All", "Adult/Mature Content", 1 },
	{ 4, "All", "Bandwidth Consuming", 0 },
	{ 5, "All", "Business", 0 },
	{ 6, "All", "Personal", 0 },
	{ 100, "Malicious Websites", "Security Risk", 1 },
	{ 101, "Phishing", "Security Risk", 1 },
	{ 102, "Spam URLs", "Security Risk", 1 },
	{ 103, "Newly Registered Domain", "Security Risk", 2 },
	{ 104, "Newly Observed Domain", "Security Risk", 2 },
	{ 105, "Dynamic DNS", "Security Risk", 2 },
	{ 200, "Drug Abuse", "Unethical", 1 },
	{ 201, "Hacking", "Unethical", 1 },
	{ 202, "Illegal or Unethical", "Unethical", 1 },
	{ 203, "Discrimination", "Unethical", 1 },
	{ 204, "Explicit Violence", "Unethical", 1 },
	{ 205, "Extremist Groups", "Unethical", 1 },
	{ 206, "Proxy Avoidance", "Unethical", 1 },
	{ 207, "Plagiarism", "Unethical", 0 },
	{ 208, "Child Abuse", "Unethical", 1 },
	{ 300, "Alternative Beliefs", "Adult/Mature Content", 0 },
	{ 301, "Abortion", "Adult/Mature Content", 0 },
	{ 302, "Adult", "Adult/Mature Content", 1 },
	{ 303, "Advocacy Organizations", "Adult/Mature Content", 0 },
	{ 304, "Gambling", "Adult/Mature Content", 1 },
	{ 305, "Nudity and Risque", "Adult/Mature Content", 1 },
	{ 306, "Pornography", "Adult/Mature Content", 1 },
	{ 307, "Dating", "Adult/Mature Content", 1 },
	{ 308, "Weapons (sales)", "Adult/Mature Content", 1 },
	{ 309, "Marijuana", "Adult/Mature Content", 1 },
	{ 310, "Sex Education", "Adult/Mature Content", 0 },
	{ 311, "Alcohol", "Adult/Mature Content", 1 },
	{ 312, "Tobacco", "Adult/Mature Content", 1 },
	{ 313, "Lingerie and Swimsuit", "Adult/Mature Content", 1 },
	{ 314, "Sports Hunting and War Games", "Adult/Mature Content", 1 },
	{ 400, "Freeware and Software Downloads", "Bandwidth Consuming", 0 },
	{ 401, "File Sharing and Storage", "Bandwidth Consuming", 0 },
	{ 402, "Streaming Media and Download", "Bandwidth Consuming", 0 },
	{ 403, "Peer-to-peer File Sharing", "Bandwidth Consuming", 0 },
	{ 404, "Internet Radio and TV", "Bandwidth Consuming", 0 },
	{ 405, "Internet Telephony", "Bandwidth Consuming", 0 },
	{ 500, "Finance and Banking", "Business", 0 },
	{ 501, "Search Engines and Portals", "Business", 0 },
	{ 502, "General Organizations", "Business", 0 },
	{ 503, "business", "Business", 0 },
	{ 504, "Information and Computer Security", "Business", 0 },
	{ 505, "Government and Legal Organizations", "Business", 0 },
	{ 506, "Information Technology", "Business", 0 },
	{ 507, "Armed Forces", "Business", 0 },
	{ 508, "Web Hosting", "Business", 0 },
	{ 509, "Secure Websites", "Business", 0 },
	{ 510, "Web-based Applications", "Business", 0 },
	{ 511, "Online meeting", "Business", 0 },
	{ 512, "Remote Access", "Business", 0 },
	{ 513, "Web Analytics", "Business", 0 },
	{ 514, "Charitable Organizations", "Business", 0 },
	{ 600, "Advertising", "Personal", 0 },
	{ 601, "Brokerage and Trading", "Personal", 0 },
	{ 602, "Games", "Personal", 0 },
	{ 603, "Web-based Email", "Personal", 0 },
	{ 604, "Entertainment", "Personal", 0 },
	{ 605, "Arts and Culture", "Personal", 0 },
	{ 606, "Education", "Personal", 0 },
	{ 607, "Health and Wellness", "Personal", 0 },
	{ 608, "Job Search", "Personal", 0 },
	{ 609, "Medicine", "Personal", 0 },
	{ 610, "News and Media", "Personal", 0 },
	{ 611, "Social Networking", "Personal", 0 },
	{ 612, "Political Organizations", "Personal", 0 },
	{ 613, "Reference", "Personal", 0 },
	{ 614, "Global Religion", "Personal", 0 },
	{ 615, "Shopping and Auction", "Personal", 0 },
	{ 616, "Society and Lifestyles", "Personal", 0 },
	{ 617, "Sports", "Personal", 0 },
	{ 618, "Travel", "Personal", 0 },
	{ 619, "Personal Vehicles", "Personal", 0 },
	{ 620, "Dynamic Content", "Personal", 0 },
	{ 621, "Meaningless Content", "Personal", 0 },
	{ 622, "Folklore", "Personal", 0 },
	{ 623, "Web Chat", "Personal", 0 },
	{ 624, "Instant Messaging", "Personal", 0 },
	{ 625, "Newsgroups and Message Boards", "Personal", 0 },
	{ 626, "Digital Postcards", "Personal", 0 },
	{ 627, "Child Education", "Personal", 0 },
	{ 628, "Real Estate", "Personal", 0 },
	{ 629, "Restaurant and Dining", "Personal", 0 },
	{ 630, "Personal Websites and Blogs", "Personal", 0 },
	{ 631, "Content Servers", "Personal", 0 },
	{ 632, "Domain Parking", "Personal", 0 },
	{ 633, "Personal Privacy", "Personal", 0 },
	{ 700, "Unrated", "Unrated", 3 },
};

/*
 * Blocksi AI v2 taxonomy (Pc in optionstab.bundle.js), sorted by ascending ID.
 * Kept separate from Web v1 because IDs overlap with different meanings.
 */
static const holt_blocksi_cat_entry k_blocksi_ai_cats[] = {
	{ 1, "All", "Government and Legal", 0 },
	{ 2, "All", "Beliefs", 0 },
	{ 3, "All", "Business and Finance", 0 },
	{ 4, "All", "Media and Entertainment", 0 },
	{ 5, "All", "Retail and Services", 0 },
	{ 6, "All", "Education and Research", 0 },
	{ 7, "All", "Lifestyle and Personal", 0 },
	{ 8, "All", "High-Risk Content", 1 },
	{ 9, "All", "Web Infrastructure", 0 },
	{ 10, "All", "Games and Sports", 0 },
	{ 101, "Government and Legal Organizations", "Government and Legal", 0 },
	{ 102, "Political Organizations", "Government and Legal", 0 },
	{ 103, "Advocacy Organizations", "Government and Legal", 0 },
	{ 104, "Charitable Organizations", "Government and Legal", 0 },
	{ 105, "Armed Forces", "Government and Legal", 0 },
	{ 106, "General Organizations", "Government and Legal", 0 },
	{ 201, "Global Religion", "Beliefs", 0 },
	{ 202, "Alternative Beliefs", "Beliefs", 0 },
	{ 301, "Business", "Business and Finance", 0 },
	{ 302, "Finance and Banking", "Business and Finance", 0 },
	{ 303, "Brokerage and Trading", "Business and Finance", 0 },
	{ 304, "Advertising", "Business and Finance", 0 },
	{ 305, "Real Estate", "Business and Finance", 0 },
	{ 306, "Web Hosting", "Business and Finance", 0 },
	{ 307, "Web Analytics", "Business and Finance", 0 },
	{ 308, "Information Technology", "Business and Finance", 0 },
	{ 309, "Artificial Intelligence Technology", "Business and Finance", 0 },
	{ 401, "Streaming Media and Download", "Media and Entertainment", 0 },
	{ 402, "Entertainment", "Media and Entertainment", 0 },
	{ 403, "News and Media", "Media and Entertainment", 0 },
	{ 404, "Internet Radio and TV", "Media and Entertainment", 0 },
	{ 405, "Newsgroups and Message Boards", "Media and Entertainment", 0 },
	{ 406, "Digital Postcards", "Media and Entertainment", 0 },
	{ 407, "Web Chat", "Media and Entertainment", 0 },
	{ 408, "Social Networking", "Media and Entertainment", 0 },
	{ 409, "Instant Messaging", "Media and Entertainment", 0 },
	{ 410, "Internet Telephony", "Media and Entertainment", 0 },
	{ 411, "Web-based Email", "Media and Entertainment", 0 },
	{ 501, "Auction", "Retail and Services", 0 },
	{ 502, "Personal Vehicles", "Retail and Services", 0 },
	{ 503, "Restaurant and Dining", "Retail and Services", 0 },
	{ 504, "Job Search", "Retail and Services", 0 },
	{ 505, "Travel", "Retail and Services", 0 },
	{ 506, "Online Meeting", "Retail and Services", 0 },
	{ 601, "Education", "Education and Research", 0 },
	{ 602, "Sex Education", "Education and Research", 0 },
	{ 603, "Child Education", "Education and Research", 0 },
	{ 604, "Reference", "Education and Research", 0 },
	{ 605, "Medicine", "Education and Research", 0 },
	{ 606, "Information and Computer Security", "Education and Research", 0 },
	{ 701, "Personal Websites and Blogs", "Lifestyle and Personal", 0 },
	{ 702, "Health and Wellness", "Lifestyle and Personal", 0 },
	{ 704, "Arts and Culture", "Lifestyle and Personal", 0 },
	{ 705, "Folklore", "Lifestyle and Personal", 0 },
	{ 706, "Society and Lifestyles", "Lifestyle and Personal", 0 },
	{ 707, "Dating", "Lifestyle and Personal", 1 },
	{ 801, "Discrimination", "High-Risk Content", 1 },
	{ 802, "Gambling", "High-Risk Content", 1 },
	{ 803, "Alcohol", "High-Risk Content", 1 },
	{ 804, "Tobacco", "High-Risk Content", 1 },
	{ 805, "Drug Abuse", "High-Risk Content", 1 },
	{ 806, "Marijuana", "High-Risk Content", 1 },
	{ 807, "Pornography", "High-Risk Content", 1 },
	{ 808, "Nudity and Risque", "High-Risk Content", 1 },
	{ 809, "Lingerie and Swimsuit", "High-Risk Content", 1 },
	{ 810, "Explicit Violence", "High-Risk Content", 1 },
	{ 811, "Extremist Groups", "High-Risk Content", 1 },
	{ 812, "Malicious Websites", "High-Risk Content", 1 },
	{ 813, "Child Abuse", "High-Risk Content", 1 },
	{ 814, "Abortion", "High-Risk Content", 1 },
	{ 815, "Weapons (Sales)", "High-Risk Content", 1 },
	{ 816, "Hacking", "High-Risk Content", 1 },
	{ 817, "Peer-to-peer File Sharing", "High-Risk Content", 0 },
	{ 818, "Proxy Avoidance", "High-Risk Content", 1 },
	{ 819, "Remote Access", "High-Risk Content", 1 },
	{ 820, "Plagiarism", "High-Risk Content", 1 },
	{ 821, "Phishing", "High-Risk Content", 1 },
	{ 901, "Search Engines and Portals", "Web Infrastructure", 0 },
	{ 902, "Content Servers", "Web Infrastructure", 0 },
	{ 903, "Freeware and Software Downloads", "Web Infrastructure", 0 },
	{ 904, "File Sharing and Storage", "Web Infrastructure", 0 },
	{ 905, "Dynamic DNS", "Web Infrastructure", 2 },
	{ 906, "Web-based Applications", "Web Infrastructure", 0 },
	{ 908, "Meaningless Content", "Web Infrastructure", 0 },
	{ 909, "Domain Parking", "Web Infrastructure", 0 },
	{ 910, "Spam URLs", "Web Infrastructure", 1 },
	{ 1001, "Games", "Games and Sports", 0 },
	{ 1002, "Sports", "Games and Sports", 0 },
	{ 1003, "Sports Hunting and War Games", "Games and Sports", 1 },
};

static const holt_blocksi_cat_entry *blocksi_bsearch(const holt_blocksi_cat_entry *tbl,
                                                     size_t count, int id) {
	size_t lo = 0;
	size_t hi = count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (tbl[mid].id == id) return &tbl[mid];
		if (tbl[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

const char *holt_fp_blocksi_cat_name(int id) {
	const holt_blocksi_cat_entry *e = blocksi_bsearch(
	    k_blocksi_web_cats, sizeof(k_blocksi_web_cats) / sizeof(k_blocksi_web_cats[0]), id);
	return e ? e->name : "Unknown";
}

const char *holt_fp_blocksi_cat_group(int id) {
	const holt_blocksi_cat_entry *e = blocksi_bsearch(
	    k_blocksi_web_cats, sizeof(k_blocksi_web_cats) / sizeof(k_blocksi_web_cats[0]), id);
	return e ? e->group : "Unknown";
}

int holt_fp_blocksi_cat_verdict_kind(int id) {
	if (id < 0) return 3;
	const holt_blocksi_cat_entry *e = blocksi_bsearch(
	    k_blocksi_web_cats, sizeof(k_blocksi_web_cats) / sizeof(k_blocksi_web_cats[0]), id);
	return e ? e->verdict_kind : 0;
}

size_t holt_fp_blocksi_web_cat_count(void) {
	return sizeof(k_blocksi_web_cats) / sizeof(k_blocksi_web_cats[0]);
}

const char *holt_fp_blocksi_ai_cat_name(int id) {
	const holt_blocksi_cat_entry *e = blocksi_bsearch(
	    k_blocksi_ai_cats, sizeof(k_blocksi_ai_cats) / sizeof(k_blocksi_ai_cats[0]), id);
	return e ? e->name : "Unknown";
}

size_t holt_fp_blocksi_ai_cat_count(void) {
	return sizeof(k_blocksi_ai_cats) / sizeof(k_blocksi_ai_cats[0]);
}

/* ---- Task 2: Blocksi AI LLM classifier (blocksi_b) ------------------------------------------- */

int holt_fp_blocksi_ai_build_request(const char *host, const char *canonical_url,
                                     char *body_out, size_t body_cap,
                                     char *auth_hdr_out, size_t auth_cap) {
	if (!host || !host[0] || !zr_is_safe_host(host) || !body_out || body_cap == 0) {
		return -1;
	}
	char target[512];
	int tn = 0;
	if (canonical_url && canonical_url[0]) {
		/* Reject quotes/backslashes so JSON payload cannot be broken. */
		for (const char *p = canonical_url; *p; p++) {
			if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20u) return -1;
		}
		tn = snprintf(target, sizeof(target), "%s", canonical_url);
	} else {
		tn = snprintf(target, sizeof(target), "https://%s", host);
	}
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	int bn = snprintf(body_out, body_cap, "{\"url\":\"%s\"}", target);
	if (bn <= 0 || (size_t)bn >= body_cap) return -1;

	if (auth_hdr_out && auth_cap > 0) {
		int an = snprintf(auth_hdr_out, auth_cap, "%s", HOLT_BLOCKSI_AI_AUTH_HEADER);
		if (an <= 0 || (size_t)an >= auth_cap) return -1;
	}
	return 0;
}

static int blocksi_ai_is_blocked_label(const char *major, const char *specific) {
	if (major && zr_strcasecmp(major, "High-Risk Content") == 0) {
		if (specific && zr_strcasecmp(specific, "Peer-to-peer File Sharing") == 0) {
			return 0;
		}
		return 1;
	}
	if (!specific || !specific[0]) return 0;
	for (size_t i = 0; i < sizeof(k_blocksi_ai_cats) / sizeof(k_blocksi_ai_cats[0]); i++) {
		if (k_blocksi_ai_cats[i].verdict_kind == 1 &&
		    zr_strcasecmp(specific, k_blocksi_ai_cats[i].name) == 0) {
			return 1;
		}
	}
	return 0;
}

int holt_fp_blocksi_ai_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi AI empty response");
		return -1;
	}
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char major[128] = { 0 };
	char specific[128] = { 0 };
	int has_major = (zr_json_find_str(buf, "predicted_major_category", major, sizeof(major)) == 0 &&
	                 major[0] != '\0');
	int has_spec = (zr_json_find_str(buf, "predicted_specific_category", specific,
	                                 sizeof(specific)) == 0 &&
	                specific[0] != '\0');
	if (!has_major && !has_spec) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi AI verdict marker missing");
		return -1;
	}

	if (blocksi_ai_is_blocked_label(has_major ? major : NULL, has_spec ? specific : NULL)) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	snprintf(out->category, sizeof(out->category), "%s", has_spec ? specific : major);
	return 0;
}

static int blocksi_v2_is_blocked_category(const char *cat) {
	if (!cat || !cat[0]) return 0;
	if (blocksi_ai_is_blocked_label(NULL, cat)) return 1;
	for (size_t i = 0; i < sizeof(k_blocksi_web_cats) / sizeof(k_blocksi_web_cats[0]); i++) {
		if (k_blocksi_web_cats[i].verdict_kind == 1 &&
		    zr_strcasecmp(cat, k_blocksi_web_cats[i].name) == 0) {
			return 1;
		}
	}
	return 0;
}

int holt_fp_blocksi_v2_build_request(const char *host, const char *canonical_url,
                                     const char *auth_override,
                                     char *body_out, size_t body_cap,
                                     char *auth_hdr_out, size_t auth_cap) {
	if (!host || !host[0] || !zr_is_safe_host(host) || !body_out || body_cap == 0) {
		return -1;
	}
	char target[512];
	int tn = 0;
	if (canonical_url && canonical_url[0]) {
		for (const char *p = canonical_url; *p; p++) {
			if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20u) return -1;
		}
		tn = snprintf(target, sizeof(target), "%s", canonical_url);
	} else {
		tn = snprintf(target, sizeof(target), "https://%s", host);
	}
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	int bn = snprintf(body_out, body_cap,
	                  "{\"url\":\"%s\",\"full_path\":true,\"region\":\"us\"}", target);
	if (bn <= 0 || (size_t)bn >= body_cap) return -1;

	if (auth_hdr_out && auth_cap > 0) {
		const char *auth = (auth_override && auth_override[0]) ? auth_override : holt_cred_get("HOLT_BLOCKSI_V2_AUTH");
		int an = 0;
		if (auth && auth[0]) {
			if (strncasecmp(auth, "Authorization:", 14u) == 0) {
				an = snprintf(auth_hdr_out, auth_cap, "%s", auth);
			} else {
				an = snprintf(auth_hdr_out, auth_cap, "Authorization: %s", auth);
			}
		} else {
			an = snprintf(auth_hdr_out, auth_cap, "%s", HOLT_BLOCKSI_V2_DEFAULT_AUTH_HEADER);
		}
		if (an <= 0 || (size_t)an >= auth_cap) return -1;
	}
	return 0;
}

int holt_fp_blocksi_v2_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi v2 empty response");
		return -1;
	}
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char cat[128] = { 0 };
	if (zr_json_find_str(buf, "category", cat, sizeof(cat)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi v2 category missing");
		return -1;
	}
	/* "undefined" means uncached in full-url-existence, not a category name. */
	if (cat[0] == '\0' || zr_strcasecmp(cat, "undefined") == 0 ||
	    zr_strcasecmp(cat, "null") == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	out->verdict = blocksi_v2_is_blocked_category(cat) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "%s", cat);
	return 0;
}

/* ---- Task 3: iBoss Multi-Cluster (iboss_b, iboss_c) ------------------------------------------ */

static const char *const k_iboss_clusters[] = {
	"cn1759617341-vnsg10840.ibosscloud.com",
	HOLT_IBOSS2_DEFAULT_CLUSTER,
	HOLT_IBOSS3_DEFAULT_CLUSTER,
};

size_t holt_fp_iboss_cluster_count(void) {
	return sizeof(k_iboss_clusters) / sizeof(k_iboss_clusters[0]);
}

const char *holt_fp_iboss_cluster(size_t index) {
	if (index >= holt_fp_iboss_cluster_count()) return NULL;
	return k_iboss_clusters[index];
}

int holt_fp_iboss2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	const char *cluster = holt_cred_get("HOLT_IBOSS_CLUSTER2");
	if (!cluster || !cluster[0]) cluster = HOLT_IBOSS2_DEFAULT_CLUSTER;
	const char *key = holt_cred_get("HOLT_IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = HOLT_IBOSS_DEFAULT_KEY;
	const char *email = holt_cred_get("HOLT_IBOSS_EMAIL");
	if (!email || !email[0]) email = "test@example.com";

	int rc = holt_fp_iboss_check_cluster(cluster, key, email, canonical_url, host, out);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "iboss-api-b");
	}
	return rc;
}

int holt_fp_iboss3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	const char *cluster = holt_cred_get("HOLT_IBOSS_CLUSTER3");
	if (!cluster || !cluster[0]) cluster = HOLT_IBOSS3_DEFAULT_CLUSTER;
	const char *key = holt_cred_get("HOLT_IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = HOLT_IBOSS_DEFAULT_KEY;
	const char *email = holt_cred_get("HOLT_IBOSS_EMAIL");
	if (!email || !email[0]) email = "test@example.com";

	int rc = holt_fp_iboss_check_cluster(cluster, key, email, canonical_url, host, out);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "iboss-api-c");
	}
	return rc;
}

/* ---- Task 4 & 5: Securly bitmask decoder, Squid DNS filter, and Cluster B -------------------- */

const char *holt_fp_securly_bit_name(int bit, int *is_school_blocked, int *is_shared_flag) {
	if (is_school_blocked) *is_school_blocked = 0;
	if (is_shared_flag) *is_shared_flag = 0;
	switch (bit) {
	/* 35 category bits from Civil/misc/filters/securly/categories.ts */
	case 1:  return "Streaming Media";
	case 2:  return "Educational / Reference";
	case 3:  if (is_school_blocked) *is_school_blocked = 1; return "Pornography";
	case 4:  if (is_school_blocked) *is_school_blocked = 1; return "Drugs";
	case 5:  if (is_school_blocked) *is_school_blocked = 1; return "Gambling";
	case 6:  if (is_school_blocked) *is_school_blocked = 1; return "Violence / Weapons";
	case 7:  if (is_school_blocked) *is_school_blocked = 1; return "Hate Speech / Discrimination";
	case 8:  if (is_school_blocked) *is_school_blocked = 1; return "Anonymizers / Proxy / VPN";
	case 9:  return "Chat / Messaging";
	case 10: return "Web Mail";
	case 11: return "Gaming / Entertainment";
	case 12: return "Shopping / eCommerce";
	case 13: return "Social Networking";
	case 14: return "News / Media";
	case 15: return "Sports";
	case 17: return "Health";
	case 18: return "Finance / Banking";
	case 19: return "Travel";
	case 20: return "Technology / Software";
	case 21: return "Arts & Entertainment";
	case 22: if (is_school_blocked) *is_school_blocked = 1; return "Self-harm / Crisis";
	case 24: return "Web Mail / Portal";
	case 27: if (is_school_blocked) *is_school_blocked = 1; return "Terrorism / Extremism";
	case 28: if (is_school_blocked) *is_school_blocked = 1; return "Child Safety / IWF";
	case 29: return "Profanity / Vulgarity";
	case 30: if (is_school_blocked) *is_school_blocked = 1; return "Illegal Activity";
	case 31: return "Educational";
	case 32: if (is_school_blocked) *is_school_blocked = 1; return "Malware / Phishing";
	case 33: if (is_school_blocked) *is_school_blocked = 1; return "Peer-to-peer";
	case 34: if (is_school_blocked) *is_school_blocked = 1; return "Nudity";
	case 35: return "Lifestyle / Blogs";
	case 37: return "Health / Drugs";
	case 38: if (is_school_blocked) *is_school_blocked = 1; return "Bullying";
	case 39: if (is_school_blocked) *is_school_blocked = 1; return "Alcohol / Tobacco";
	case 40: return "Safe-for-work Adult";
	/* 7 shared classifier/metadata flags from Civil/misc/filters/securly/categories.ts */
	case 16: if (is_shared_flag) *is_shared_flag = 1; return "Shared classifier flag";
	case 23: if (is_shared_flag) *is_shared_flag = 1; return "Shared app/content flag";
	case 25: if (is_shared_flag) *is_shared_flag = 1; return "Shared web/content flag";
	case 26: if (is_shared_flag) *is_shared_flag = 1; return "Shared known-site flag";
	case 36: if (is_shared_flag) *is_shared_flag = 1; return "Non-cacheable / always re-broker";
	case 41: if (is_shared_flag) *is_shared_flag = 1; return "Unknown high-order category";
	case 42: if (is_shared_flag) *is_shared_flag = 1; return "Shared high-order classifier flag";
	default: return NULL;
	}
}

int holt_fp_securly_decode_bitmask(uint64_t mask, char *out, size_t out_cap,
                                   int *has_blocked_out) {
	if (!out || out_cap == 0) return -1;
	if (has_blocked_out) *has_blocked_out = 0;

	if (mask == 0) {
		snprintf(out, out_cap, "Uncategorized");
		return 0;
	}

	size_t used = 0;
	int count = 0;
	int any_blocked = 0;
	out[0] = '\0';

	for (int bit = 0; bit < 64; bit++) {
		if ((mask & (UINT64_C(1) << (unsigned)bit)) == 0) continue;
		int sb = 0;
		int sf = 0;
		const char *nm = holt_fp_securly_bit_name(bit, &sb, &sf);
		char fallback[48];
		if (!nm) {
			snprintf(fallback, sizeof(fallback), "Unknown category bit %d", bit);
			nm = fallback;
		}
		if (sb) any_blocked = 1;
		int wn = snprintf(out + used, out_cap - used, "%s%s", count > 0 ? ", " : "", nm);
		if (wn > 0) {
			size_t add = (size_t)wn;
			if (used + add >= out_cap) {
				used = out_cap - 1u;
			} else {
				used += add;
			}
		}
		count++;
	}

	if (has_blocked_out) *has_blocked_out = any_blocked;
	return count;
}

int holt_fp_securly_squid_parse_location(const char *location, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!location || !location[0]) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid empty Location");
		return -1;
	}

	if (zr_strcasestr(location, "securly.com/broker/dns") == NULL) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid Location is not broker/dns");
		return -1;
	}

	const char *cid = zr_strcasestr(location, "categoryid=");
	if (!cid) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid categoryid missing");
		return -1;
	}
	cid += 11u;
	if (!isdigit((unsigned char)*cid)) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid categoryid non-numeric");
		return -1;
	}

	char *endp = NULL;
	unsigned long long raw_mask = strtoull(cid, &endp, 10);
	if (endp == cid) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid categoryid parse failure");
		return -1;
	}

	int has_blocked = 0;
	if (holt_fp_securly_decode_bitmask((uint64_t)raw_mask, out->category, sizeof(out->category),
	                                   &has_blocked) < 0) {
		return -1;
	}

	/*
	 * Squid DNS filter redirects both blocked and allowed categorized domains to
	 * www-filter.c2.securly.com/broker/dns with the categoryid bitmask; classify
	 * BLOCK only when a school-blocked category bit is set.
	 */
	out->verdict = has_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	return 0;
}

int holt_fp_securly_squid_parse_response(long http_status, const char *location,
                                         holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (http_status != 307) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid non-307 response");
		return -1;
	}
	return holt_fp_securly_squid_parse_location(location, out);
}

/*
 * Verified filtering squid IPs only. Dead IPs (67.226.223.11, 67.226.223.12) and
 * non-filtering siblings (.222.11, .223.104, .223.100, .221.99, .221.106) are excluded.
 */
static const char *const k_securly_squid_ips[] = {
	"204.110.222.113", /* www-filter.c2.securly.com */
	"204.110.223.111", /* www-filter.c3.securly.com */
	"204.110.221.100", /* www-filter.c5.securly.com */
	"204.110.221.103", /* www-filter.c5.securly.com */
	"67.226.223.10",   /* www-filter.c6.securly.com */
};

size_t holt_fp_securly_squid_ip_count(void) {
	return sizeof(k_securly_squid_ips) / sizeof(k_securly_squid_ips[0]);
}

const char *holt_fp_securly_squid_ip(size_t index) {
	if (index >= holt_fp_securly_squid_ip_count()) return NULL;
	return k_securly_squid_ips[index];
}

int holt_fp_securly2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *cluster = holt_cred_get("HOLT_SECURLY_CLUSTER2");
	if (!cluster || !cluster[0]) cluster = HOLT_SECURLY2_DEFAULT_CLUSTER;
	const char *email = holt_cred_get("HOLT_SECURLY_EMAIL2");
	if (!email || !email[0]) email = HOLT_SECURLY2_DEFAULT_EMAIL;

	int rc = holt_fp_securly_check_cluster(cluster, email, host, out);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "securly-broker-b");
	}
	return rc;
}

/* ---- Task 6: Linewize deviceid routes & sphirewall vocabulary -------------------------------- */

/*
 * Verified live NZ .school.nz tenants answering with rule_match on
 * mvgateway.syd-1.linewize.net. Dead wainuibeach.school.nz is excluded.
 */
static const char *const k_linewize_nz_tenants[] = {
	"stjohns.school.nz",
	"huttvalley.school.nz",
	"kings.school.nz",
	"camhigh.school.nz",
	"campbellsbay.school.nz",
	"dawson.school.nz",
	"howick.school.nz",
	"kaurilands.school.nz",
	"marinav.school.nz",
	"martinborough.school.nz",
	"newlandsint.school.nz",
	"ngatawa.school.nz",
	"qmc.school.nz",
	"reremoana.school.nz",
	"sacredheart.school.nz",
	"tamatea.school.nz",
	"waikatodiocesan.school.nz",
	"waitakereprimary.school.nz",
};

size_t holt_fp_linewize_nz_tenant_count(void) {
	return sizeof(k_linewize_nz_tenants) / sizeof(k_linewize_nz_tenants[0]);
}

const char *holt_fp_linewize_nz_tenant(size_t index) {
	if (index >= holt_fp_linewize_nz_tenant_count()) return NULL;
	return k_linewize_nz_tenants[index];
}

static int zr_json_find_int(const char *json, const char *key, int *out) {
	if (!json || !key || !out) return -1;
	char needle[64];
	int nn = snprintf(needle, sizeof(needle), "\"%s\"", key);
	if (nn <= 0 || (size_t)nn >= sizeof(needle)) return -1;

	const char *p = strstr(json, needle);
	if (!p) return -1;
	p += (size_t)nn;
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	if (*p != ':') return -1;
	p++;
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	if (*p != '-' && !isdigit((unsigned char)*p)) return -1;

	char *endp = NULL;
	long val = strtol(p, &endp, 10);
	if (endp == p) return -1;
	*out = (int)val;
	return 0;
}

int holt_fp_linewize_parse_deviceid_verdict(const char *body, size_t len,
                                            holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Linewize empty response");
		return -1;
	}
	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char method[64] = { 0 };
	if (zr_json_find_str(buf, "method", method, sizeof(method)) != 0) {
		(void)zr_json_find_str(buf, "m", method, sizeof(method));
	}
	if (zr_strcasecmp(method, "invalid_deviceid") == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Linewize invalid_deviceid");
		return -1;
	}

	int verdict = -1;
	if (zr_json_find_int(buf, "verdict", &verdict) != 0 &&
	    zr_json_find_int(buf, "v", &verdict) != 0) {
		if (zr_strcasecmp(method, "rule_match") == 0) {
			verdict = 0;
		} else if (zr_strcasecmp(method, "fallback") == 0) {
			verdict = 1;
		} else {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category),
			         "Probe error: Linewize verdict missing");
			return -1;
		}
	}

	char raw_sig[128] = { 0 };
	if (zr_json_find_str(buf, "subCategory", raw_sig, sizeof(raw_sig)) != 0 &&
	    zr_json_find_str(buf, "sig", raw_sig, sizeof(raw_sig)) != 0 &&
	    zr_json_find_str(buf, "signature", raw_sig, sizeof(raw_sig)) != 0) {
		(void)zr_json_find_str(buf, "category", raw_sig, sizeof(raw_sig));
	}

	char label[128] = { 0 };
	if (raw_sig[0]) {
		char theme[64], cat[64], sub[64];
		int parts = holt_fp_linewize_split_sig(raw_sig, theme, sizeof(theme),
		                                       cat, sizeof(cat), sub, sizeof(sub));
		const char *chosen = (parts >= 3 && sub[0]) ? sub :
		                     (parts == 2 && cat[0]) ? cat : raw_sig;
		snprintf(label, sizeof(label), "%s", chosen);
	}
	if (!label[0]) {
		char rule_name[128] = { 0 };
		if (zr_json_find_str(buf, "rule", rule_name, sizeof(rule_name)) == 0 && rule_name[0]) {
			snprintf(label, sizeof(label), "%s", rule_name);
		}
	}

	if (verdict == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         label[0] ? label : "Blocked");
		return 0;
	}
	if (verdict == 1) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         label[0] ? label : "Allowed");
		return 0;
	}
	if (verdict == 2) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "%s",
		         label[0] ? label : "Warning");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category),
	         "Probe error: Linewize unknown verdict");
	return -1;
}

int holt_fp_linewize_build_verdict_url(const char *base_url, const char *device_id,
                                       const char *identity, const char *host,
                                       char *out, size_t out_cap) {
	if (!base_url || !base_url[0] || !device_id || !device_id[0] ||
	    !host || !zr_is_safe_host(host) || !out || out_cap == 0) {
		return -1;
	}
	const char *ident = (identity && identity[0]) ? identity : "null";

	char enc_did[256];
	char enc_ident[256];
	char enc_host[512];
	if (zr_url_encode(device_id, enc_did, sizeof(enc_did)) != 0 ||
	    zr_url_encode(ident, enc_ident, sizeof(enc_ident)) != 0 ||
	    zr_url_encode(host, enc_host, sizeof(enc_host)) != 0) {
		return -1;
	}

	int n = snprintf(out, out_cap,
	                 "%s/get/verdict"
	                 "?deviceid=%s&cev=3.3.0&identity=%s"
	                 "&chrome_id=ddfbkhpmcdbciejenfcolaaiebnjcbfc"
	                 "&requested_website=%s&requested_path=%%2F"
	                 "&is_delegation_active=false&is_on_network=false",
	                 base_url, enc_did, enc_ident, enc_host);
	if (n <= 0 || (size_t)n >= out_cap) return -1;
	return 0;
}

int holt_fp_linewize_split_sig(const char *raw, char *theme_out, size_t tcap,
                               char *cat_out, size_t ccap,
                               char *sub_out, size_t scap) {
	if (theme_out && tcap > 0) theme_out[0] = '\0';
	if (cat_out && ccap > 0) cat_out[0] = '\0';
	if (sub_out && scap > 0) sub_out[0] = '\0';
	if (!raw || !raw[0]) return -1;

	const char *d1 = strchr(raw, '.');
	if (!d1) {
		if (sub_out && scap > 0) snprintf(sub_out, scap, "%s", raw);
		return 1;
	}
	size_t l1 = (size_t)(d1 - raw);
	if (theme_out && tcap > 0) {
		size_t c1 = l1 < tcap - 1u ? l1 : tcap - 1u;
		memcpy(theme_out, raw, c1);
		theme_out[c1] = '\0';
	}

	const char *p2 = d1 + 1;
	const char *d2 = strchr(p2, '.');
	if (!d2) {
		if (cat_out && ccap > 0) snprintf(cat_out, ccap, "%s", p2);
		return 2;
	}
	size_t l2 = (size_t)(d2 - p2);
	if (cat_out && ccap > 0) {
		size_t c2 = l2 < ccap - 1u ? l2 : ccap - 1u;
		memcpy(cat_out, p2, c2);
		cat_out[c2] = '\0';
	}
	if (sub_out && scap > 0) {
		snprintf(sub_out, scap, "%s", d2 + 1);
	}
	return 3;
}

/*
 * Compiled-in Linewize blocked signature vocabulary aligned with
 * Sablinova-Cogs LINEWIZE_BLOCKED_CATEGORIES (26 entries + gambling = 27).
 */
static const char *const k_linewize_blocked_sigs[] = {
	"aitools",
	"animeandmanga",
	"blocklist.dating",
	"blocklist.piracy",
	"blocklist.proxies",
	"celebrities",
	"crypto",
	"dynamicdns",
	"entertainment",
	"extreme",
	"gambling",
	"gamestorespublishers",
	"gamingresources",
	"humouranddistractions",
	"livestreaming",
	"malware",
	"marijuana",
	"matureandexplicit",
	"media",
	"offensive",
	"p2p",
	"porn",
	"socialmediaandcommunication",
	"trackers",
	"unsafesearchengines",
	"videogames",
	"whatsmyipservices",
};

size_t holt_fp_linewize_blocked_sig_count(void) {
	return sizeof(k_linewize_blocked_sigs) / sizeof(k_linewize_blocked_sigs[0]);
}

int holt_fp_linewize_is_blocked_sig(const char *sig) {
	if (!sig || !sig[0]) return 0;

	/* Strip leading "sphirewall." theme prefix if present, then check both
	 * full remainder (e.g. "blocklist.proxies") and leaf segment (e.g. "porn"). */
	const char *after_theme = sig;
	if (strncasecmp(sig, "sphirewall.", 11u) == 0) {
		after_theme = sig + 11u;
	}
	const char *dot = strrchr(after_theme, '.');
	const char *leaf = (dot && dot[1]) ? dot + 1 : after_theme;

	for (size_t i = 0; i < holt_fp_linewize_blocked_sig_count(); i++) {
		if (zr_strcasecmp(after_theme, k_linewize_blocked_sigs[i]) == 0 ||
		    zr_strcasecmp(leaf, k_linewize_blocked_sigs[i]) == 0) {
			return 1;
		}
	}
	return 0;
}

/* ---- Network probe implementations (libcurl) ------------------------------------------------- */

#ifdef HOLT_HAVE_CURL

typedef struct zr_buf {
	char *data;
	size_t len;
	size_t cap;
} zr_buf;

static size_t zr_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	zr_buf *b = (zr_buf *)userdata;
	size_t total = size * nmemb;
	if (!b || !b->data || b->cap == 0) return total;
	size_t avail = (b->len < b->cap - 1u) ? (b->cap - 1u - b->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(b->data + b->len, ptr, copy);
		b->len += copy;
		b->data[b->len] = '\0';
	}
	return total;
}

static size_t zr_discard_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	(void)ptr;
	(void)userdata;
	return size * nmemb;
}

static size_t zr_location_hdr_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	zr_buf *loc = (zr_buf *)userdata;
	size_t total = size * nmemb;
	if (total >= 9u && strncasecmp(ptr, "location:", 9u) == 0) {
		const char *v = ptr + 9u;
		size_t rem = total - 9u;
		while (rem > 0 && (*v == ' ' || *v == '\t')) {
			v++;
			rem--;
		}
		while (rem > 0 && (v[rem - 1u] == '\r' || v[rem - 1u] == '\n' ||
		                   v[rem - 1u] == ' ' || v[rem - 1u] == '\t')) {
			rem--;
		}
		size_t copy = rem < loc->cap - 1u ? rem : loc->cap - 1u;
		memcpy(loc->data, v, copy);
		loc->data[copy] = '\0';
		loc->len = copy;
	}
	return total;
}

int holt_fp_blocksi_ai_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !zr_is_safe_host(host)) return -1;

	char req_body[640];
	char auth_hdr[128];
	if (holt_fp_blocksi_ai_build_request(host, canonical_url, req_body, sizeof(req_body),
	                                     auth_hdr, sizeof(auth_hdr)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi AI request build failure");
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char resp[4096];
	resp[0] = '\0';
	zr_buf rb = { .data = resp, .len = 0, .cap = sizeof(resp) };

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");
	headers = curl_slist_append(headers, auth_hdr);

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_BLOCKSI_AI_URL);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, ZR_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(req_body));
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, zr_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, ZR_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, ZR_HTTP_TIMEOUT_MS);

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
		         "Probe error: Blocksi AI HTTP failure");
		return -1;
	}
	if (holt_fp_blocksi_ai_parse_reply(rb.data, rb.len, out) != 0) {
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "blocksi-ai");
	return 0;
}

int holt_fp_blocksi_v2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !zr_is_safe_host(host)) return -1;

	char req_body[640];
	char auth_hdr[192];
	if (holt_fp_blocksi_v2_build_request(host, canonical_url, NULL, req_body, sizeof(req_body),
	                                     auth_hdr, sizeof(auth_hdr)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi v2 request build failure");
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char resp[4096];
	resp[0] = '\0';
	zr_buf rb = { .data = resp, .len = 0, .cap = sizeof(resp) };

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");
	headers = curl_slist_append(headers, auth_hdr);

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_BLOCKSI_V2_URL);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, ZR_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(req_body));
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, zr_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, ZR_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, ZR_HTTP_TIMEOUT_MS);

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
		         "Probe error: Blocksi v2 HTTP failure");
		return -1;
	}
	if (holt_fp_blocksi_v2_parse_reply(rb.data, rb.len, out) != 0) {
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "blocksi-v2");
	return 0;
}

static int securly_squid_try_ip(const char *host, const char *squid_ip, holt_filter_result *out) {
	char resolve_entry[320];
	int rn = snprintf(resolve_entry, sizeof(resolve_entry), "%s:443:%s", host, squid_ip);
	if (rn <= 0 || (size_t)rn >= sizeof(resolve_entry)) return -1;

	char url[320];
	int un = snprintf(url, sizeof(url), "https://%s/", host);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *resolve_list = curl_slist_append(NULL, resolve_entry);
	char loc_str[1024];
	loc_str[0] = '\0';
	zr_buf loc = { .data = loc_str, .len = 0, .cap = sizeof(loc_str) };

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve_list);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, ZR_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, zr_location_hdr_cb);
	curl_easy_setopt(curl, CURLOPT_HEADERDATA, &loc);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, zr_discard_cb);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, ZR_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, ZR_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(resolve_list);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status <= 0) {
		return -1;
	}

	/* Require HTTP 307 redirecting to securly.com/broker/dns with categoryid. */
	if (holt_fp_securly_squid_parse_response(status, loc.data, out) != 0) {
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "securly-squid");
	return 0;
}

int holt_fp_securly_squid_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                      const char *canonical_url, const char *host,
                                      holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zr_is_safe_host(host)) return -1;

	const char *override_ip = holt_cred_get("HOLT_SECURLY_SQUID_IP");
	if (override_ip && override_ip[0]) {
		if (securly_squid_try_ip(host, override_ip, out) == 0) {
			return 0;
		}
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid HTTP failure");
		return -1;
	}

	for (size_t i = 0; i < holt_fp_securly_squid_ip_count(); i++) {
		if (securly_squid_try_ip(host, k_securly_squid_ips[i], out) == 0) {
			return 0;
		}
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category),
	         "Probe error: Securly squid all IPs failed");
	return -1;
}

static int linewize_deviceid_check(const char *base_url, const char *device_id,
                                   const char *source_tag, const char *host,
                                   holt_filter_result *out) {
	char req_url[1536];
	if (holt_fp_linewize_build_verdict_url(base_url, device_id,
	                                       "null", host, req_url, sizeof(req_url)) != 0) {
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char body[8192];
	body[0] = '\0';
	zr_buf rb = { .data = body, .len = 0, .cap = sizeof(body) };

	curl_easy_setopt(curl, CURLOPT_URL, req_url);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, ZR_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, zr_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, ZR_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, ZR_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Linewize HTTP failure");
		return -1;
	}
	if (holt_fp_linewize_parse_deviceid_verdict(rb.data, rb.len, out) != 0) {
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "%s", source_tag);
	return 0;
}

int holt_fp_linewize2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zr_is_safe_host(host)) return -1;

	const char *base_url = holt_cred_get("HOLT_LINEWIZE_BASE_URL2");
	if (!base_url || !base_url[0]) base_url = HOLT_LINEWIZE_DEFAULT_BASE_URL;
	const char *device_id = holt_cred_get("HOLT_LINEWIZE_DEVICE_ID2");
	if (!device_id || !device_id[0]) device_id = HOLT_LINEWIZE2_DEFAULT_DEVICE_ID;

	return linewize_deviceid_check(base_url, device_id, "linewize-api-b", host, out);
}

int holt_fp_linewize_nz_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zr_is_safe_host(host)) return -1;

	const char *base_url = holt_cred_get("HOLT_LINEWIZE_BASE_URL_NZ");
	if (!base_url || !base_url[0]) base_url = HOLT_LINEWIZE_DEFAULT_BASE_URL;
	const char *device_id = holt_cred_get("HOLT_LINEWIZE_DEVICE_ID_NZ");
	if (!device_id || !device_id[0]) device_id = HOLT_LINEWIZE_NZ_DEFAULT_DEVICE_ID;

	return linewize_deviceid_check(base_url, device_id, "linewize-api-nz", host, out);
}

#else

int holt_fp_blocksi_ai_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi AI needs libcurl");
	}
	return -1;
}

int holt_fp_blocksi_v2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Blocksi v2 needs libcurl");
	}
	return -1;
}

int holt_fp_securly_squid_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                      const char *canonical_url, const char *host,
                                      holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Securly squid needs libcurl");
	}
	return -1;
}

int holt_fp_linewize2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Linewize tenant B needs libcurl");
	}
	return -1;
}

int holt_fp_linewize_nz_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Linewize NZ needs libcurl");
	}
	return -1;
}

#endif /* HOLT_HAVE_CURL */

/* ---- Pure C11 RFC 3174 SHA-1 ----------------------------------------------------------------- */

static uint32_t zr_rol32(uint32_t x, unsigned n) {
	return (x << n) | (x >> (32u - n));
}

static void zr_sha1_block(uint32_t state[5], const uint8_t block[64]) {
	uint32_t w[80];
	for (size_t i = 0; i < 16u; i++) {
		w[i] = ((uint32_t)block[i * 4u] << 24) |
		       ((uint32_t)block[i * 4u + 1u] << 16) |
		       ((uint32_t)block[i * 4u + 2u] << 8) |
		       (uint32_t)block[i * 4u + 3u];
	}
	for (size_t i = 16u; i < 80u; i++) {
		w[i] = zr_rol32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}

	uint32_t a = state[0];
	uint32_t b = state[1];
	uint32_t c = state[2];
	uint32_t d = state[3];
	uint32_t e = state[4];

	for (size_t i = 0; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5A827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		uint32_t tmp = zr_rol32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = zr_rol32(b, 30u);
		b = a;
		a = tmp;
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

void holt_fp_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
	uint32_t state[5] = {
		0x67452301u,
		0xEFCDAB89u,
		0x98BADCFEu,
		0x10325476u,
		0xC3D2E1F0u,
	};
	size_t off = 0;
	while (len - off >= 64u) {
		zr_sha1_block(state, data + off);
		off += 64u;
	}

	uint8_t tail[128];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	if (rem > 0 && data) {
		memcpy(tail, data + off, rem);
	}
	tail[rem] = 0x80u;
	size_t padded = (rem + 1u + 8u <= 64u) ? 64u : 128u;
	uint64_t bit_len = (uint64_t)len * 8u;
	for (size_t i = 0; i < 8u; i++) {
		tail[padded - 8u + i] = (uint8_t)(bit_len >> (56u - i * 8u));
	}
	zr_sha1_block(state, tail);
	if (padded == 128u) {
		zr_sha1_block(state, tail + 64u);
	}

	for (size_t i = 0; i < 5u; i++) {
		out[i * 4u] = (uint8_t)(state[i] >> 24);
		out[i * 4u + 1u] = (uint8_t)(state[i] >> 16);
		out[i * 4u + 2u] = (uint8_t)(state[i] >> 8);
		out[i * 4u + 3u] = (uint8_t)(state[i]);
	}
}

/* ---- Offline list shared helpers ------------------------------------------------------------- */

static int zr_offline_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (host[0] == '.' || host[0] == '-' || host[n - 1u] == '.' || host[n - 1u] == '-') return 0;
	return 1;
}

static size_t zr_offline_norm_host(const char *host, char *norm, size_t norm_cap) {
	if (!host || !norm || norm_cap == 0) return 0;
	size_t hlen = strlen(host);
	if (hlen >= norm_cap) hlen = norm_cap - 1u;
	size_t o = 0;
	for (size_t i = 0; i < hlen; i++) {
		char c = (char)tolower((unsigned char)host[i]);
		if (c == ':' || c == '/' || c == '?' || c == '#') break;
		norm[o++] = c;
	}
	while (o > 0 && norm[o - 1u] == '.') o--;
	norm[o] = '\0';
	return o;
}

static int zr_offline_read_file(const char *path, char **buf_out, size_t *len_out, int *not_found) {
	*buf_out = NULL;
	*len_out = 0;
	if (not_found) *not_found = 0;
	FILE *fp = fopen(path, "rb");
	if (!fp) {
		if (not_found) *not_found = 1;
		return -1;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 64L * 1024L * 1024L) {
		fclose(fp);
		return -1;
	}
	rewind(fp);
	char *buf = (char *)malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(buf, 1u, (size_t)sz, fp);
	fclose(fp);
	if (got != (size_t)sz) {
		free(buf);
		return -1;
	}
	buf[got] = '\0';
	*buf_out = buf;
	*len_out = got;
	return 0;
}

/* ---- Securly CIPA Offline SHA-1 Host Hash Set ------------------------------------------------ */

typedef struct {
	uint8_t digest[20];
	uint8_t occupied;
} zr_sha1_slot;

typedef struct {
	zr_sha1_slot *slots;
	size_t cap;
	size_t count;
} zr_sha1_set;

/* State: 0 = uninitialized, 1 = loaded, -1 = missing/unreadable, -2 = malformed. */
static pthread_mutex_t g_cipa_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_cipa_state = 0;
static zr_sha1_set g_cipa_set = { NULL, 0, 0 };
static char g_cipa_missing_path[512];

static uint64_t zr_sha1_hash64(const uint8_t d[20]) {
	uint64_t h = 0;
	for (size_t i = 0; i < 8u; i++) {
		h = (h << 8) | (uint64_t)d[i];
	}
	return h;
}

static int zr_sha1_set_init(zr_sha1_set *set, size_t cap) {
	set->slots = (zr_sha1_slot *)calloc(cap, sizeof(zr_sha1_slot));
	if (!set->slots) return -1;
	set->cap = cap;
	set->count = 0;
	return 0;
}

static void zr_sha1_set_free(zr_sha1_set *set) {
	if (!set) return;
	free(set->slots);
	set->slots = NULL;
	set->cap = 0;
	set->count = 0;
}

static int zr_sha1_set_grow(zr_sha1_set *set) {
	size_t new_cap = set->cap * 2u;
	zr_sha1_slot *ns = (zr_sha1_slot *)calloc(new_cap, sizeof(zr_sha1_slot));
	if (!ns) return -1;
	for (size_t i = 0; i < set->cap; i++) {
		if (!set->slots[i].occupied) continue;
		size_t j = (size_t)(zr_sha1_hash64(set->slots[i].digest) & (new_cap - 1u));
		while (ns[j].occupied) j = (j + 1u) & (new_cap - 1u);
		ns[j] = set->slots[i];
	}
	free(set->slots);
	set->slots = ns;
	set->cap = new_cap;
	return 0;
}

static int zr_sha1_set_add(zr_sha1_set *set, const uint8_t d[20]) {
	if ((set->count + 1u) * 10u >= set->cap * 7u) {
		if (zr_sha1_set_grow(set) != 0) return -1;
	}
	size_t i = (size_t)(zr_sha1_hash64(d) & (set->cap - 1u));
	while (set->slots[i].occupied) {
		if (memcmp(set->slots[i].digest, d, 20u) == 0) return 0;
		i = (i + 1u) & (set->cap - 1u);
	}
	memcpy(set->slots[i].digest, d, 20u);
	set->slots[i].occupied = 1u;
	set->count++;
	return 1;
}

static int zr_sha1_set_has(const zr_sha1_set *set, const uint8_t d[20]) {
	if (!set->slots || set->count == 0) return 0;
	size_t i = (size_t)(zr_sha1_hash64(d) & (set->cap - 1u));
	size_t probes = 0;
	while (set->slots[i].occupied) {
		if (memcmp(set->slots[i].digest, d, 20u) == 0) return 1;
		i = (i + 1u) & (set->cap - 1u);
		if (++probes > set->cap) return 0;
	}
	return 0;
}

static int zr_hex_nibble(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* Returns 0 on success, -1 if file missing/unreadable, -2 if malformed. */
static int zr_cipa_load_file(const char *path) {
	char *buf = NULL;
	size_t len = 0;
	int not_found = 0;
	if (zr_offline_read_file(path, &buf, &len, &not_found) != 0) {
		return not_found ? -1 : -2;
	}

	zr_sha1_set tmp = { NULL, 0, 0 };
	if (zr_sha1_set_init(&tmp, 1024u) != 0) {
		free(buf);
		return -1;
	}

	const char *p = buf;
	const char *end = buf + len;
	while (p < end) {
		const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
		const char *line_end = eol ? eol : end;
		const char *trim_end = line_end;
		while (trim_end > p && (trim_end[-1] == '\r' || trim_end[-1] == ' ' || trim_end[-1] == '\t')) {
			trim_end--;
		}
		while (p < trim_end && (*p == ' ' || *p == '\t')) p++;

		size_t llen = (size_t)(trim_end - p);
		if (llen > 0) {
			/* Every non-empty line must be an exact 40-char hex SHA-1 digest. */
			if (llen != 40u) {
				zr_sha1_set_free(&tmp);
				free(buf);
				return -2;
			}
			uint8_t digest[20];
			for (size_t i = 0; i < 20u; i++) {
				int hi = zr_hex_nibble(p[i * 2u]);
				int lo = zr_hex_nibble(p[i * 2u + 1u]);
				if (hi < 0 || lo < 0) {
					zr_sha1_set_free(&tmp);
					free(buf);
					return -2;
				}
				digest[i] = (uint8_t)((hi << 4) | lo);
			}
			if (zr_sha1_set_add(&tmp, digest) < 0) {
				zr_sha1_set_free(&tmp);
				free(buf);
				return -1;
			}
		}
		if (!eol) break;
		p = eol + 1;
	}

	free(buf);
	if (tmp.count == 0) {
		zr_sha1_set_free(&tmp);
		return -2;
	}
	zr_sha1_set_free(&g_cipa_set);
	g_cipa_set = tmp;
	return 0;
}

static void zr_publish_shm_meta(const char *slot_name, const char *path, size_t count) {
	holt_shm_region *arena = holt_shm_get_active_filter_arena();
	if (!arena || !slot_name || !path) return;
	char meta[256];
	int n = snprintf(meta, sizeof(meta), "HFLM1|%s|%zu|%s", slot_name, count, path);
	if (n > 0 && (size_t)n < sizeof(meta)) {
		(void)holt_shm_filter_list_put(arena, slot_name, (const uint8_t *)meta, (size_t)n);
	}
}

static int zr_cipa_ensure_loaded(void) {
	int st = atomic_load_explicit(&g_cipa_state, memory_order_acquire);
	if (st != 0) return st;

	pthread_mutex_lock(&g_cipa_mu);
	st = atomic_load_explicit(&g_cipa_state, memory_order_relaxed);
	if (st != 0) {
		pthread_mutex_unlock(&g_cipa_mu);
		return st;
	}

	g_cipa_missing_path[0] = '\0';
	const char *env = holt_cred_get(HOLT_SECURLY_CIPA_ENV_PATH);
	if (env && env[0]) {
		/* Do not silently fall back when the operator configured an explicit path. */
		int rc = zr_cipa_load_file(env);
		if (rc == 0) {
			atomic_store_explicit(&g_cipa_state, 1, memory_order_release);
			pthread_mutex_unlock(&g_cipa_mu);
			return 1;
		}
		snprintf(g_cipa_missing_path, sizeof(g_cipa_missing_path), "%s", env);
		atomic_store_explicit(&g_cipa_state, rc, memory_order_release);
		pthread_mutex_unlock(&g_cipa_mu);
		return rc;
	}

	int rc = zr_cipa_load_file(HOLT_SECURLY_CIPA_DEFAULT_PATH);
	if (rc == 0) {
		zr_publish_shm_meta("securly_cipa", HOLT_SECURLY_CIPA_DEFAULT_PATH, g_cipa_set.count);
		atomic_store_explicit(&g_cipa_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_cipa_mu);
		return 1;
	}
	if (rc == -2) {
		snprintf(g_cipa_missing_path, sizeof(g_cipa_missing_path), "%s",
		         HOLT_SECURLY_CIPA_DEFAULT_PATH);
		atomic_store_explicit(&g_cipa_state, -2, memory_order_release);
		pthread_mutex_unlock(&g_cipa_mu);
		return -2;
	}

	rc = zr_cipa_load_file(HOLT_SECURLY_CIPA_STAGING_PATH);
	if (rc == 0) {
		atomic_store_explicit(&g_cipa_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_cipa_mu);
		return 1;
	}

	snprintf(g_cipa_missing_path, sizeof(g_cipa_missing_path), "%s",
	         rc == -2 ? HOLT_SECURLY_CIPA_STAGING_PATH : HOLT_SECURLY_CIPA_DEFAULT_PATH);
	atomic_store_explicit(&g_cipa_state, rc, memory_order_release);
	pthread_mutex_unlock(&g_cipa_mu);
	return rc;
}

void holt_fp_securly_cipa_reset(void) {
	pthread_mutex_lock(&g_cipa_mu);
	zr_sha1_set_free(&g_cipa_set);
	g_cipa_missing_path[0] = '\0';
	atomic_store_explicit(&g_cipa_state, 0, memory_order_release);
	pthread_mutex_unlock(&g_cipa_mu);
}

int holt_fp_securly_cipa_missing_path(char *out, size_t cap) {
	if (!out || cap == 0) return -1;
	pthread_mutex_lock(&g_cipa_mu);
	snprintf(out, cap, "%s", g_cipa_missing_path);
	pthread_mutex_unlock(&g_cipa_mu);
	return 0;
}

int holt_fp_securly_cipa_lookup(const char *host) {
	if (!host || !host[0]) return -1;
	if (zr_cipa_ensure_loaded() != 1) return -1;

	char norm[256];
	size_t o = zr_offline_norm_host(host, norm, sizeof(norm));
	if (o == 0) return 0;

	/* Match exact host and parent-domain suffixes (require at least one dot). */
	for (size_t start = 0; start < o; start++) {
		if (start > 0 && norm[start - 1u] != '.') continue;
		const char *cand = norm + start;
		if (!strchr(cand, '.')) break;
		uint8_t digest[20];
		holt_fp_sha1((const uint8_t *)cand, o - start, digest);
		if (zr_sha1_set_has(&g_cipa_set, digest)) return 1;
	}
	return 0;
}

int holt_fp_securly_cipa_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zr_offline_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_CIPA_SOURCE);

	int st = zr_cipa_ensure_loaded();
	if (st != 1) {
		char missing[512] = { 0 };
		holt_fp_securly_cipa_missing_path(missing, sizeof(missing));
		const char *looked = missing[0] ? missing : HOLT_SECURLY_CIPA_DEFAULT_PATH;
		out->verdict = HOLT_VERDICT_ERROR;
		if (st == -2) {
			snprintf(out->category, sizeof(out->category),
			         "Securly CIPA Set list malformed (%.90s)", looked);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Securly CIPA Set list not found (looked in %.80s)", looked);
		}
		return 0;
	}

	int hit = holt_fp_securly_cipa_lookup(host);
	if (hit < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Securly CIPA Set lookup failed");
		return 0;
	}
	if (hit == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_SECURLY_CIPA_BLOCK_LABEL);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_SECURLY_CIPA_ALLOW_LABEL);
	}
	return 0;
}

int holt_fp_securly_cipa_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SECURLY_CIPA_SOURCE,
		.auth = "none",
		.check = holt_fp_securly_cipa_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SECURLY_CIPA_SLUG, &ops, NULL);
}

/* ---- Linewize Offline Fallback Domain List --------------------------------------------------- */

typedef struct {
	char **slots;
	size_t cap;
	size_t count;
} zr_dom_set;

/* State: 0 = uninitialized, 1 = loaded, -1 = missing/unreadable, -2 = malformed. */
static pthread_mutex_t g_lwfb_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_lwfb_state = 0;
static zr_dom_set g_lwfb_set = { NULL, 0, 0 };
static char g_lwfb_missing_path[512];

static uint64_t zr_fnv1a(const char *s) {
	uint64_t h = 1469598103934665603ULL;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint64_t)*p;
		h *= 1099511628211ULL;
	}
	return h;
}

static int zr_dom_set_init(zr_dom_set *set, size_t cap) {
	set->slots = (char **)calloc(cap, sizeof(char *));
	if (!set->slots) return -1;
	set->cap = cap;
	set->count = 0;
	return 0;
}

static void zr_dom_set_free(zr_dom_set *set) {
	if (!set) return;
	if (set->slots) {
		for (size_t i = 0; i < set->cap; i++) {
			free(set->slots[i]);
		}
		free(set->slots);
	}
	set->slots = NULL;
	set->cap = 0;
	set->count = 0;
}

static int zr_dom_set_grow(zr_dom_set *set) {
	size_t new_cap = set->cap * 2u;
	char **ns = (char **)calloc(new_cap, sizeof(char *));
	if (!ns) return -1;
	for (size_t i = 0; i < set->cap; i++) {
		if (!set->slots[i]) continue;
		size_t j = (size_t)(zr_fnv1a(set->slots[i]) & (new_cap - 1u));
		while (ns[j]) j = (j + 1u) & (new_cap - 1u);
		ns[j] = set->slots[i];
	}
	free(set->slots);
	set->slots = ns;
	set->cap = new_cap;
	return 0;
}

static int zr_valid_domain(const char *d, size_t len) {
	if (len == 0 || len > 253u) return 0;
	if (d[0] == '.' || d[len - 1u] == '.') return 0;
	size_t label_len = 0;
	for (size_t i = 0; i < len; i++) {
		char c = d[i];
		if (c == '.') {
			if (label_len == 0) return 0;
			label_len = 0;
			continue;
		}
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '-' || c == '_')) {
			return 0;
		}
		label_len++;
	}
	return label_len > 0;
}

static int zr_dom_set_add(zr_dom_set *set, const char *domain, size_t len) {
	if (!zr_valid_domain(domain, len)) return 0;
	if ((set->count + 1u) * 10u >= set->cap * 7u) {
		if (zr_dom_set_grow(set) != 0) return -1;
	}
	char *copy = (char *)malloc(len + 1u);
	if (!copy) return -1;
	for (size_t k = 0; k < len; k++) {
		copy[k] = (char)tolower((unsigned char)domain[k]);
	}
	copy[len] = '\0';
	size_t i = (size_t)(zr_fnv1a(copy) & (set->cap - 1u));
	while (set->slots[i]) {
		if (strcmp(set->slots[i], copy) == 0) {
			free(copy);
			return 0;
		}
		i = (i + 1u) & (set->cap - 1u);
	}
	set->slots[i] = copy;
	set->count++;
	return 1;
}

static int zr_dom_set_has(const zr_dom_set *set, const char *domain) {
	if (!set->slots || set->count == 0) return 0;
	size_t i = (size_t)(zr_fnv1a(domain) & (set->cap - 1u));
	size_t probes = 0;
	while (set->slots[i]) {
		if (strcmp(set->slots[i], domain) == 0) return 1;
		i = (i + 1u) & (set->cap - 1u);
		if (++probes > set->cap) return 0;
	}
	return 0;
}

/* Returns 0 on success, -1 if file missing/unreadable, -2 if malformed JSON. */
static int zr_lwfb_load_file(const char *path) {
	char *buf = NULL;
	size_t len = 0;
	int not_found = 0;
	if (zr_offline_read_file(path, &buf, &len, &not_found) != 0) {
		return not_found ? -1 : -2;
	}

	const char *p = buf;
	const char *end = buf + len;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end || *p != '{') {
		free(buf);
		return -2;
	}

	const char *key = strstr(p, "\"domains\"");
	if (!key) {
		free(buf);
		return -2;
	}
	p = key + 9;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end || *p != ':') {
		free(buf);
		return -2;
	}
	p++;
	while (p < end && isspace((unsigned char)*p)) p++;
	if (p >= end || *p != '[') {
		free(buf);
		return -2;
	}
	p++;

	zr_dom_set tmp = { NULL, 0, 0 };
	if (zr_dom_set_init(&tmp, 1024u) != 0) {
		free(buf);
		return -1;
	}

	int closed = 0;
	for (;;) {
		while (p < end && isspace((unsigned char)*p)) p++;
		if (p >= end) break;
		if (*p == ']') {
			closed = 1;
			p++;
			break;
		}
		if (*p != '"') {
			zr_dom_set_free(&tmp);
			free(buf);
			return -2;
		}
		p++;
		const char *s_start = p;
		while (p < end && *p != '"') {
			if (*p == '\\') {
				p++;
				if (p >= end) break;
			}
			p++;
		}
		if (p >= end || *p != '"') {
			zr_dom_set_free(&tmp);
			free(buf);
			return -2;
		}
		if (zr_dom_set_add(&tmp, s_start, (size_t)(p - s_start)) < 0) {
			zr_dom_set_free(&tmp);
			free(buf);
			return -1;
		}
		p++;
		while (p < end && isspace((unsigned char)*p)) p++;
		if (p >= end) break;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			closed = 1;
			p++;
			break;
		}
		zr_dom_set_free(&tmp);
		free(buf);
		return -2;
	}

	free(buf);
	if (!closed || tmp.count == 0) {
		zr_dom_set_free(&tmp);
		return -2;
	}
	zr_dom_set_free(&g_lwfb_set);
	g_lwfb_set = tmp;
	return 0;
}

static int zr_lwfb_ensure_loaded(void) {
	int st = atomic_load_explicit(&g_lwfb_state, memory_order_acquire);
	if (st != 0) return st;

	pthread_mutex_lock(&g_lwfb_mu);
	st = atomic_load_explicit(&g_lwfb_state, memory_order_relaxed);
	if (st != 0) {
		pthread_mutex_unlock(&g_lwfb_mu);
		return st;
	}

	g_lwfb_missing_path[0] = '\0';
	const char *env = holt_cred_get(HOLT_LINEWIZE_FALLBACK_ENV_PATH);
	if (env && env[0]) {
		int rc = zr_lwfb_load_file(env);
		if (rc == 0) {
			atomic_store_explicit(&g_lwfb_state, 1, memory_order_release);
			pthread_mutex_unlock(&g_lwfb_mu);
			return 1;
		}
		snprintf(g_lwfb_missing_path, sizeof(g_lwfb_missing_path), "%s", env);
		atomic_store_explicit(&g_lwfb_state, rc, memory_order_release);
		pthread_mutex_unlock(&g_lwfb_mu);
		return rc;
	}

	int rc = zr_lwfb_load_file(HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH);
	if (rc == 0) {
		zr_publish_shm_meta("linewize_fallback", HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH, g_lwfb_set.count);
		atomic_store_explicit(&g_lwfb_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_lwfb_mu);
		return 1;
	}
	if (rc == -2) {
		snprintf(g_lwfb_missing_path, sizeof(g_lwfb_missing_path), "%s",
		         HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH);
		atomic_store_explicit(&g_lwfb_state, -2, memory_order_release);
		pthread_mutex_unlock(&g_lwfb_mu);
		return -2;
	}

	rc = zr_lwfb_load_file(HOLT_LINEWIZE_FALLBACK_STAGING_PATH);
	if (rc == 0) {
		atomic_store_explicit(&g_lwfb_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_lwfb_mu);
		return 1;
	}

	snprintf(g_lwfb_missing_path, sizeof(g_lwfb_missing_path), "%s",
	         rc == -2 ? HOLT_LINEWIZE_FALLBACK_STAGING_PATH : HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH);
	atomic_store_explicit(&g_lwfb_state, rc, memory_order_release);
	pthread_mutex_unlock(&g_lwfb_mu);
	return rc;
}

void holt_fp_linewize_fallback_reset(void) {
	pthread_mutex_lock(&g_lwfb_mu);
	zr_dom_set_free(&g_lwfb_set);
	g_lwfb_missing_path[0] = '\0';
	atomic_store_explicit(&g_lwfb_state, 0, memory_order_release);
	pthread_mutex_unlock(&g_lwfb_mu);
}

int holt_fp_linewize_fallback_missing_path(char *out, size_t cap) {
	if (!out || cap == 0) return -1;
	pthread_mutex_lock(&g_lwfb_mu);
	snprintf(out, cap, "%s", g_lwfb_missing_path);
	pthread_mutex_unlock(&g_lwfb_mu);
	return 0;
}

int holt_fp_linewize_fallback_lookup(const char *host) {
	if (!host || !host[0]) return -1;
	if (zr_lwfb_ensure_loaded() != 1) return -1;

	char norm[256];
	size_t o = zr_offline_norm_host(host, norm, sizeof(norm));
	if (o == 0) return 0;

	/* Match exact host and parent-domain suffixes (require at least one dot). */
	for (size_t start = 0; start < o; start++) {
		if (start > 0 && norm[start - 1u] != '.') continue;
		const char *cand = norm + start;
		if (!strchr(cand, '.')) break;
		if (zr_dom_set_has(&g_lwfb_set, cand)) return 1;
	}
	return 0;
}

int holt_fp_linewize_fallback_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                          const char *canonical_url, const char *host,
                                          holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zr_offline_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_LINEWIZE_FALLBACK_SOURCE);

	int st = zr_lwfb_ensure_loaded();
	if (st != 1) {
		char missing[512] = { 0 };
		holt_fp_linewize_fallback_missing_path(missing, sizeof(missing));
		const char *looked = missing[0] ? missing : HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH;
		out->verdict = HOLT_VERDICT_ERROR;
		if (st == -2) {
			snprintf(out->category, sizeof(out->category),
			         "Linewize Fallback List malformed (%.85s)", looked);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Linewize Fallback List not found (looked in %.75s)", looked);
		}
		return 0;
	}

	int hit = holt_fp_linewize_fallback_lookup(host);
	if (hit < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Linewize Fallback List lookup failed");
		return 0;
	}
	if (hit == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_LINEWIZE_FALLBACK_BLOCK_LABEL);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", HOLT_LINEWIZE_FALLBACK_ALLOW_LABEL);
	}
	return 0;
}

int holt_fp_linewize_fallback_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_LINEWIZE_FALLBACK_SOURCE,
		.auth = "none",
		.check = holt_fp_linewize_fallback_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_LINEWIZE_FALLBACK_SLUG, &ops, NULL);
}
