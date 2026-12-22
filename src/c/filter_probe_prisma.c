/*
 * src/c/filter_probe_prisma.c - Prisma Access Browser (Talon / PANW AUF) URL lookup probe.
 *
 * Implements the PANW AUF URL lookup flow extracted from Prisma Browser Extension
 * v1.9387.0 (background.js):
 *   GET https://classifier-auf.talon-sec.com/url/lookup/talon?url=https%3A%2F%2F<host>
 *   Headers:
 *     Content-Type: application/json
 *     Accept: application/json
 *     X-Talon-Signature: <JWT>
 *     X-Talon-TraceId: <uuid>
 *     X-Talon-Integrity: false
 *
 * AUF JSON response shape:
 *   {
 *     "success": true,
 *     "response_ts": 1766260000000,
 *     "data": [
 *       {
 *         "url": "https://porn.com",
 *         "pan_db_categories": [11, 102],
 *         "risk_level": "low",
 *         "cloud_flag": 1
 *       }
 *     ]
 *   }
 *
 * When neither HOLT_PRISMA_AUF_JWT nor HOLT_PRISMA_AUF_KEY is set,
 * holt_fp_prisma_register() returns 1 without registering a provider so holt
 * reports Prisma Browser as unconfigured.
 */
#include "filter_probe_prisma.h"
#include "holt/filter_creds.h"
#include "filter_probe_urlguard.h"
#include "internal.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define PRISMA_CONNECT_TIMEOUT_MS 2000L
#define PRISMA_HTTP_TIMEOUT_MS    4500L
#define PRISMA_JWT_TTL_SEC        (4 * 86400)
#define PRISMA_USER_AGENT         "holt-prisma-auf/1.0"

int holt_fp_prisma_is_configured(void) {
	const char *jwt = holt_cred_get("HOLT_PRISMA_AUF_JWT");
	if (jwt && jwt[0]) return 1;
	const char *key = holt_cred_get("HOLT_PRISMA_AUF_KEY");
	if (key && key[0]) return 1;
	return 0;
}

/*
 * Canonical PAN-DB URL category table aligned with Palo Alto Networks'
 * Advanced URL Filtering documentation (PAN-OS 10.2 / 11.x, 90 categories:
 * 86 predefined + 3 dynamically-assigned risk categories + 1 deprecated parent).
 * Numeric IDs come from Prisma Browser Extension v1.9387.0 (_0x5d54c7).
 * Entries without a published numeric ID use HOLT_PANDB_ID_NONE and resolve
 * via holt_fp_prisma_pandb_lookup_by_name() so we never collide with future IDs.
 */
static const holt_pandb_cat_info k_pandb_cats[] = {
	{                  1, "Real Estate", "real-estate", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  2, "Dynamic DNS", "dynamic-dns", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                  3, "Financial Services", "financial-services", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  4, "Business and Economy", "business-and-economy", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  5, "Computer and Internet Info", "computer-and-internet-info", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  6, "Auctions", "auctions", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  7, "Shopping", "shopping", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                  8, "Artificial Intelligence", "artificial-intelligence", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_DEPRECATED_PARENT },
	{                  9, "Travel", "travel", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 10, "Abused Drugs", "abused-drugs", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 11, "Adult", "adult", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 12, "Home and Garden", "home-and-garden", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 13, "Military", "military", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 14, "Social Networking", "social-networking", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 15, "Marijuana", "marijuana", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 16, "Stock Advice and Tools", "stock-advice-and-tools", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 17, "Training and Tools", "training-and-tools", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 18, "Dating", "dating", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 19, "Sex Education", "sex-education", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 20, "Religion", "religion", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 21, "Entertainment and Arts", "entertainment-and-arts", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 22, "Personal Sites and Blogs", "personal-sites-and-blogs", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 23, "Legal", "legal", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 24, "Remote Access", "remote-access", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 25, "Streaming Media", "streaming-media", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 26, "Job Search", "job-search", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 27, "Gambling", "gambling", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 28, "Translation", "translation", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 29, "Reference and Research", "reference-and-research", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 30, "Shareware and Freeware", "shareware-and-freeware", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 31, "Peer-to-peer", "peer-to-peer", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 32, "Compromised Website", "compromised-website", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 33, "Hacking", "hacking", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 34, "Games", "games", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 35, "Philosophy and Political Advocacy", "philosophy-and-political-advocacy", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 36, "Weapons", "weapons", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 37, "File Converter", "file-converter", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 38, "Hunting and Fishing", "hunting-and-fishing", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 39, "Society", "society", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 40, "Educational Institutions", "educational-institutions", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 42, "Sports", "sports", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 43, "Swimsuits and Intimate Apparel", "swimsuits-and-intimate-apparel", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 44, "Questionable", "questionable", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 47, "Online Storage and Backup", "online-storage-and-backup", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 50, "Search Engines", "search-engines", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 51, "Internet Portals", "internet-portals", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 52, "Web Advertisements", "web-advertisements", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 53, "Grayware", "grayware", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 54, "Cryptocurrency", "cryptocurrency", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 55, "Web-based Email", "web-based-email", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 56, "Malware", "malware", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 57, "Phishing", "phishing", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 58, "Proxy Avoidance and Anonymizers", "proxy-avoidance-and-anonymizers", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 59, "Command and Control", "command-and-control", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 60, "Music", "music", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 61, "Government", "government", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 62, "Nudity", "nudity", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 63, "News", "news", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 65, "Content Delivery Networks", "content-delivery-networks", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 66, "Internet Communications and Telephony", "internet-communications-and-telephony", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 68, "Abortion", "abortion", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 69, "Health and Medicine", "health-and-medicine", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 70, "Real-time Detection (Advanced URL Filtering only)", "real-time-detection", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_META },
	{                 71, "Extremism", "extremism", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 72, "Insufficient Content", "insufficient-content", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_UNKNOWN },
	{                 73, "Copyright Infringement", "copyright-infringement", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 74, "Newly Registered Domains", "newly-registered-domains", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 75, "Parked", "parked", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 76, "Alcohol and Tobacco", "alcohol-and-tobacco", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 80, "Recreation and Hobbies", "recreation-and-hobbies", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 81, "Motor Vehicles", "motor-vehicles", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 82, "Web Hosting", "web-hosting", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 88, "Ransomware", "ransomware", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 89, "Encrypted DNS", "encrypted-dns", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 90, "Scanning Activity (Advanced URL Filtering only)", "scanning-activity", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 91, "AI Code Assistant", "ai-code-assistant", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 92, "AI Conversational Assistant", "ai-conversational-assistant", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 93, "AI Writing Assistant", "ai-writing-assistant", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 95, "AI Data and Workflow Optimizer", "ai-data-and-workflow-optimizer", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 96, "AI Platform Service", "ai-platform-service", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 97, "AI Meeting Assistant", "ai-meeting-assistant", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                 98, "AI Website Generator", "ai-website-generator", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                 99, "AI Media Service", "ai-media-service", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{                100, "High Risk", "high-risk", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_DYNAMIC_RISK | HOLT_PANDB_FLAG_META },
	{                101, "Medium Risk", "medium-risk", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_DYNAMIC_RISK | HOLT_PANDB_FLAG_META },
	{                102, "Low Risk", "low-risk", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_DYNAMIC_RISK | HOLT_PANDB_FLAG_META },
	{                251, "Private IP Addresses", "private-ip-addresses", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_NONE },
	{                255, "Unknown", "unknown", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_UNKNOWN },
	{                 45, "Browser Runtime Attack", "browser-runtime-attack", HOLT_PANDB_ACTION_ALERT, HOLT_PANDB_FLAG_NONE },
	{ HOLT_PANDB_ID_NONE, "Not-Resolved", "not-resolved", HOLT_PANDB_ACTION_BLOCK, HOLT_PANDB_FLAG_UNKNOWN },
};

static const size_t k_pandb_cat_count = sizeof(k_pandb_cats) / sizeof(k_pandb_cats[0]);

const holt_pandb_cat_info *holt_fp_prisma_pandb_table(size_t *out_count) {
	if (out_count) *out_count = k_pandb_cat_count;
	return k_pandb_cats;
}

const holt_pandb_cat_info *holt_fp_prisma_pandb_lookup(int cat_id) {
	if (cat_id < 0) return NULL;
	for (size_t i = 0; i < k_pandb_cat_count; i++) {
		if (k_pandb_cats[i].id == cat_id) return &k_pandb_cats[i];
	}
	return NULL;
}

/* Strip non-alphanumeric characters and lowercase so CSV slugs match canonical entries. */
static size_t prisma_norm_token(const char *in, char *out, size_t cap) {
	size_t n = 0;
	for (const unsigned char *p = (const unsigned char *)in; *p && n + 1u < cap; p++) {
		if (isalnum(*p)) {
			out[n++] = (char)tolower(*p);
		}
	}
	out[n] = '\0';
	return n;
}

const holt_pandb_cat_info *holt_fp_prisma_pandb_lookup_by_name(const char *name_or_slug) {
	if (!name_or_slug || !name_or_slug[0]) return NULL;

	/* Fast exact case-insensitive match against canonical display name or PAN-OS slug. */
	for (size_t i = 0; i < k_pandb_cat_count; i++) {
		if (strcasecmp(name_or_slug, k_pandb_cats[i].name) == 0 ||
		    strcasecmp(name_or_slug, k_pandb_cats[i].slug) == 0) {
			return &k_pandb_cats[i];
		}
	}

	/* Compact alphanumeric fallback handles ngfw-automation CSV ids (e.g. newlyregistereddomain). */
	char qnorm[96];
	size_t qlen = prisma_norm_token(name_or_slug, qnorm, sizeof(qnorm));
	if (qlen == 0) return NULL;

	if (strcmp(qnorm, "newlyregistereddomain") == 0) {
		return holt_fp_prisma_pandb_lookup(74);
	}

	for (size_t i = 0; i < k_pandb_cat_count; i++) {
		char snorm[96];
		char nnorm[96];
		prisma_norm_token(k_pandb_cats[i].slug, snorm, sizeof(snorm));
		prisma_norm_token(k_pandb_cats[i].name, nnorm, sizeof(nnorm));
		if (strcmp(qnorm, snorm) == 0 || strcmp(qnorm, nnorm) == 0) {
			return &k_pandb_cats[i];
		}
	}
	return NULL;
}

const char *holt_fp_prisma_pandb_cat_name(int cat_id) {
	const holt_pandb_cat_info *entry = holt_fp_prisma_pandb_lookup(cat_id);
	return entry ? entry->name : "Unknown";
}

int holt_fp_prisma_pandb_entry_is_blockable(const holt_pandb_cat_info *entry) {
	if (!entry) return 0;
	if (entry->flags & (HOLT_PANDB_FLAG_DEPRECATED_PARENT |
	                    HOLT_PANDB_FLAG_DYNAMIC_RISK |
	                    HOLT_PANDB_FLAG_META)) {
		return 0;
	}
	return entry->recommended_action == HOLT_PANDB_ACTION_BLOCK ? 1 : 0;
}

int holt_fp_prisma_pandb_is_blockable(int cat_id) {
	return holt_fp_prisma_pandb_entry_is_blockable(holt_fp_prisma_pandb_lookup(cat_id));
}

int holt_fp_prisma_mint_auf_jwt(const char *key, int64_t now_sec, char *out, size_t cap) {
	if (!key || !key[0] || !out || cap < 128u) return -1;
	if (now_sec <= 0) now_sec = (int64_t)time(NULL);

	static const char hdr_json[] = "{\"alg\":\"HS256\"}";
	char payload_json[256];
	int pn = snprintf(payload_json, sizeof(payload_json),
	                  "{\"iat\":%lld,\"iss\":\"pab-extension\",\"aud\":\"pab-cdn\",\"exp\":%lld}",
	                  (long long)now_sec, (long long)(now_sec + PRISMA_JWT_TTL_SEC));
	if (pn <= 0 || (size_t)pn >= sizeof(payload_json)) return -1;

	char hdr_b64[64];
	char pay_b64[384];
	int hlen = holt_b64url_encode((const uint8_t *)hdr_json, sizeof(hdr_json) - 1u,
	                              hdr_b64, sizeof(hdr_b64));
	int plen = holt_b64url_encode((const uint8_t *)payload_json, (size_t)pn,
	                              pay_b64, sizeof(pay_b64));
	if (hlen <= 0 || plen <= 0) return -1;

	char signing_input[512];
	int sn = snprintf(signing_input, sizeof(signing_input), "%s.%s", hdr_b64, pay_b64);
	if (sn <= 0 || (size_t)sn >= sizeof(signing_input)) return -1;

	uint8_t mac[HOLT_SHA256_LEN];
	holt_hmac_sha256((const uint8_t *)key, strlen(key),
	                 (const uint8_t *)signing_input, (size_t)sn, mac);

	char sig_b64[64];
	int slen = holt_b64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64));
	holt_secure_zero(mac, sizeof(mac));
	if (slen <= 0) return -1;

	int tn = snprintf(out, cap, "%s.%s", signing_input, sig_b64);
	if (tn <= 0 || (size_t)tn >= cap) return -1;
	return 0;
}

/* Locate the value after `"key":` in a NUL-terminated JSON string. */
static const char *prisma_json_find_key_value(const char *json, const char *key) {
	if (!json || !key || !*key) return NULL;
	size_t klen = strlen(key);
	const char *p = json;
	while (*p) {
		if (*p != '"') {
			p++;
			continue;
		}
		const char *kstart = p + 1;
		p++;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		if (*p != '"') return NULL;
		size_t cur_len = (size_t)(p - kstart);
		p++;
		while (*p && isspace((unsigned char)*p)) p++;
		if (cur_len == klen && memcmp(kstart, key, klen) == 0 && *p == ':') {
			p++;
			while (*p && isspace((unsigned char)*p)) p++;
			return p;
		}
	}
	return NULL;
}

/* Parse PANW AUF JSON response: {"success":true,"data":[{"pan_db_categories":[...]}]} */
static int prisma_parse_auf_json(const char *json, holt_filter_result *out) {
	const char *succ = prisma_json_find_key_value(json, "success");
	if (!succ || strncmp(succ, "true", 4) != 0) return -1;

	const char *cats = prisma_json_find_key_value(json, "pan_db_categories");
	if (!cats || *cats != '[') return -1;

	const char *p = cats + 1;
	int found_any = 0;
	int found_non_meta = 0;
	const holt_pandb_cat_info *first_entry = NULL;
	const holt_pandb_cat_info *blocked_entry = NULL;
	const holt_pandb_cat_info *parent_entry = NULL;
	int first_unknown_id = -1;
	int saw_unknown = 0;

	while (*p && *p != ']') {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (*p == ']') break;

		const holt_pandb_cat_info *entry = NULL;
		int numeric_cid = -1;

		if (*p == '-' || isdigit((unsigned char)*p)) {
			char *end = NULL;
			long v = strtol(p, &end, 10);
			if (end == p) return -1;
			p = end;
			found_any = 1;
			numeric_cid = (int)v;
			entry = holt_fp_prisma_pandb_lookup(numeric_cid);
		} else if (*p == '"') {
			/* Support name/slug fallback entries that have no published numeric ID. */
			const char *sstart = ++p;
			while (*p && *p != '"') {
				if (*p == '\\' && p[1]) p++;
				p++;
			}
			if (*p != '"') return -1;
			size_t slen = (size_t)(p - sstart);
			p++;
			found_any = 1;
			if (slen > 0 && slen < 96u) {
				char name_buf[96];
				memcpy(name_buf, sstart, slen);
				name_buf[slen] = '\0';
				entry = holt_fp_prisma_pandb_lookup_by_name(name_buf);
			}
		} else {
			return -1;
		}

		if (entry) {
			if (entry->flags & HOLT_PANDB_FLAG_META) continue;
			found_non_meta = 1;
			if (entry->flags & HOLT_PANDB_FLAG_UNKNOWN) {
				saw_unknown = 1;
				continue;
			}
			/* Deprecated parent yields to granular leaves so AI leaf actions apply. */
			if (entry->flags & HOLT_PANDB_FLAG_DEPRECATED_PARENT) {
				if (!parent_entry) parent_entry = entry;
				continue;
			}
			if (!first_entry) first_entry = entry;
			if (!blocked_entry && holt_fp_prisma_pandb_entry_is_blockable(entry)) {
				blocked_entry = entry;
			}
		} else {
			found_non_meta = 1;
			if (numeric_cid >= 0 && first_unknown_id < 0) {
				first_unknown_id = numeric_cid;
			}
		}
	}
	if (*p != ']') return -1;

	if (!found_any || !found_non_meta ||
	    (!first_entry && !parent_entry && first_unknown_id < 0 && saw_unknown)) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	const holt_pandb_cat_info *chosen = blocked_entry ? blocked_entry
	                                  : (first_entry ? first_entry : parent_entry);
	if (chosen) {
		snprintf(out->category, sizeof(out->category), "%s", chosen->name);
		out->verdict = (blocked_entry != NULL) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	} else {
		snprintf(out->category, sizeof(out->category), "PAN-DB %d", first_unknown_id);
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

/*
 * Legacy Webroot/BrightCloud fallback JSON:
 *   {"status":200,"results":[{"queries":{"getinfo":{"cats":[{"catid":11,"conf":95}]}}}]}
 * Explicitly rejects non-200 status (e.g. status 401 / InactiveUserCredentials).
 */
static int prisma_parse_webroot_json(const char *json, holt_filter_result *out) {
	const char *st = prisma_json_find_key_value(json, "status");
	if (!st || !isdigit((unsigned char)*st)) return -1;
	long status_val = strtol(st, NULL, 10);
	if (status_val != 200) return -1;

	const char *cats = prisma_json_find_key_value(json, "cats");
	if (!cats || *cats != '[') return -1;

	const char *p = cats + 1;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p == ']') {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	const char *cid_v = prisma_json_find_key_value(cats, "catid");
	if (!cid_v || !isdigit((unsigned char)*cid_v)) return -1;
	int cid = (int)strtol(cid_v, NULL, 10);
	/* Webroot BrightCloud category IDs: 11=Pornography/Adult, 49=Phishing, 56=Malware,
	 * 57=Bot Nets, 59=Spyware, 66=Proxy Avoidance, 47=Gambling, 70=Uncategorized. */
	if (cid == 0 || cid == 70) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	int blocked = (cid == 11 || cid == 47 || cid == 49 || cid == 56 ||
	               cid == 57 || cid == 59 || cid == 66);
	out->verdict = blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Webroot %d", cid);
	return 0;
}

int holt_fp_prisma_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	size_t cap = len < HOLT_PRISMA_RESP_CAP ? len : HOLT_PRISMA_RESP_CAP - 1u;
	char buf[HOLT_PRISMA_RESP_CAP];
	memcpy(buf, body, cap);
	buf[cap] = '\0';

	if (prisma_json_find_key_value(buf, "pan_db_categories") != NULL) {
		return prisma_parse_auf_json(buf, out);
	}
	if (prisma_json_find_key_value(buf, "status") != NULL) {
		return prisma_parse_webroot_json(buf, out);
	}
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct {
	char *data;
	size_t len;
	size_t cap;
} prisma_buf;

static size_t prisma_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	prisma_buf *b = (prisma_buf *)ud;
	if (!b || !b->data || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	size_t avail = (b->len < b->cap - 1u) ? ((b->cap - 1u) - b->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(b->data + b->len, ptr, copy);
		b->len += copy;
		b->data[b->len] = '\0';
	}
	return total;
}

static int prisma_url_encode(const char *in, char *out, size_t cap) {
	static const char hex[] = "0123456789ABCDEF";
	size_t pos = 0;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (pos + 2u > cap) return -1;
			out[pos++] = (char)c;
		} else {
			if (pos + 4u > cap) return -1;
			out[pos++] = '%';
			out[pos++] = hex[(c >> 4) & 0x0Fu];
			out[pos++] = hex[c & 0x0Fu];
		}
	}
	out[pos] = '\0';
	return 0;
}

static void prisma_make_trace_id(char out[37]) {
	uint8_t b[16];
	if (holt_rand_bytes(b, sizeof(b)) != 0) {
		uint64_t t = (uint64_t)time(NULL);
		for (size_t i = 0; i < sizeof(b); i++) {
			b[i] = (uint8_t)((t >> ((i % 8u) * 8u)) ^ (i * 37u));
		}
	}
	b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
	b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
	snprintf(out, 37,
	         "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
	         b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
	         b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

int holt_fp_prisma_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !host[0] || !out) return -1;

	char jwt_buf[4096];
	const char *env_jwt = holt_cred_get("HOLT_PRISMA_AUF_JWT");
	if (env_jwt && env_jwt[0]) {
		int n = snprintf(jwt_buf, sizeof(jwt_buf), "%s", env_jwt);
		if (n <= 0 || (size_t)n >= sizeof(jwt_buf)) return -1;
	} else {
		const char *env_key = holt_cred_get("HOLT_PRISMA_AUF_KEY");
		if (!env_key || !env_key[0]) return -1;
		if (holt_fp_prisma_mint_auf_jwt(env_key, (int64_t)time(NULL),
		                                jwt_buf, sizeof(jwt_buf)) != 0) {
			return -1;
		}
	}

	const char *base = holt_cred_get("HOLT_PRISMA_AUF_URL");
	if (!base || !base[0]) base = HOLT_PRISMA_DEFAULT_AUF_URL;
	if (!holt_fp_urlguard_check_https_url_impl(base)) {
		holt_secure_zero(jwt_buf, sizeof(jwt_buf));
		return -1;
	}

	char target_url[512];
	if (canonical_url && canonical_url[0]) {
		snprintf(target_url, sizeof(target_url), "%s", canonical_url);
	} else {
		snprintf(target_url, sizeof(target_url), "https://%s", host);
	}

	char enc_url[1024];
	if (prisma_url_encode(target_url, enc_url, sizeof(enc_url)) != 0) {
		holt_secure_zero(jwt_buf, sizeof(jwt_buf));
		return -1;
	}

	char req_url[1536];
	int un = snprintf(req_url, sizeof(req_url), "%s?url=%s", base, enc_url);
	if (un <= 0 || (size_t)un >= sizeof(req_url)) {
		holt_secure_zero(jwt_buf, sizeof(jwt_buf));
		return -1;
	}

	if (!holt_fp_urlguard_header_val_ok_impl(jwt_buf)) {
		holt_secure_zero(jwt_buf, sizeof(jwt_buf));
		return -1;
	}

	char trace_id[37];
	prisma_make_trace_id(trace_id);

	char sig_hdr[4160];
	char trace_hdr[64];
	int sn = snprintf(sig_hdr, sizeof(sig_hdr), "X-Talon-Signature: %s", jwt_buf);
	snprintf(trace_hdr, sizeof(trace_hdr), "X-Talon-TraceId: %s", trace_id);
	holt_secure_zero(jwt_buf, sizeof(jwt_buf));
	if (sn <= 0 || (size_t)sn >= sizeof(sig_hdr)) {
		holt_secure_zero(sig_hdr, sizeof(sig_hdr));
		return -1;
	}

	CURL *c = curl_easy_init();
	if (!c) {
		holt_secure_zero(sig_hdr, sizeof(sig_hdr));
		return -1;
	}

	char resp[HOLT_PRISMA_RESP_CAP];
	resp[0] = '\0';
	prisma_buf buf = { .data = resp, .len = 0, .cap = sizeof(resp) };

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	hdrs = curl_slist_append(hdrs, sig_hdr);
	hdrs = curl_slist_append(hdrs, trace_hdr);
	hdrs = curl_slist_append(hdrs, "X-Talon-Integrity: false");

	curl_easy_setopt(c, CURLOPT_URL, req_url);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_USERAGENT, PRISMA_USER_AGENT);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, PRISMA_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, PRISMA_HTTP_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, prisma_curl_write_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);

	CURLcode rc = curl_easy_perform(c);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);
	holt_secure_zero(sig_hdr, sizeof(sig_hdr));

	if (rc != CURLE_OK || code < 200 || code >= 300 || buf.len == 0) {
		return -1;
	}
	return holt_fp_prisma_parse_response(resp, buf.len, out);
}

int holt_fp_prisma_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!holt_fp_prisma_is_configured()) return 1;
	holt_filter_provider_ops ops = {
		.name = "prisma-auf",
		.auth = "env",
		.check = holt_fp_prisma_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_PRISMA_SLUG, &ops, NULL);
}

#else /* !HOLT_HAVE_CURL */

int holt_fp_prisma_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	(void)out;
	return -1;
}

int holt_fp_prisma_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
