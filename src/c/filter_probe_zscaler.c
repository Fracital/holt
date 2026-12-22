/*
 * src/c/filter_probe_zscaler.c - Zscaler Internet Access (ZIA) OneAPI URL lookup
 * probe, predefined 110-category vocabulary, and per-tenant live urlCategories cache.
 *
 * Implements the ZIdentity OAuth2 client-credentials flow and ZIA OneAPI urlLookup:
 *   1. POST https://<vanity_domain>.zslogin.net/oauth2/v1/token
 *      Content-Type: application/x-www-form-urlencoded
 *      grant_type=client_credentials&client_id=...&client_secret=...
 *      &audience=https%3A%2F%2Fapi.zscaler.com
 *      (Confirmed live tenant hosts: securitygeekio.zslogin.net -> zs-us1.zslogin.net,
 *       easm-bp-demo.zslogin.net -> zs-eu1.zslogin.net; both reject unauthenticated
 *       tokens with 401 invalid_client. Legacy POST https://api.zsapi.net/zia/api/v1/authenticate
 *       with {"username","password","apiKey"} returns 401 without valid legacy creds.)
 *   2. Optional live category sync (IP-allowlisted; returns 403 outside customer egress):
 *      GET https://api.zsapi.net/zia/api/v1/urlCategories
 *      Authorization: Bearer <access_token>
 *      Bounded to HOLT_ZSCALER_CATS_RESP_CAP (256 KiB), cached per tenant, and falls
 *      back to the compiled-in 110 predefined categories on any failure.
 *   3. POST https://api.zsapi.net/zia/api/v1/urlLookup
 *      Authorization: Bearer <access_token>
 *      Content-Type: application/json
 *      ["<host>"]
 *
 * Public sitereview WAF finding:
 *   POST https://sitereview.zscaler.com/api/lookup returns HTTP 403 (Server: Zscaler)
 *   even with a full Chrome 131 header set (sec-ch-ua, Sec-Fetch-*, Origin, Referer)
 *   and a session cookie from GET /. That proves IP/egress enforcement rather than a
 *   header or TLS fingerprint check, so header spoofing is not a viable path.
 *
 * Real recorded response shape (example.com from Rapid7 recorded output):
 *   [
 *     {
 *       "url": "example.com",
 *       "urlClassifications": ["REFERENCE_SITES", "INTERNET_SERVICES"],
 *       "urlClassificationsWithSecurityAlert": []
 *     }
 *   ]
 * Note: "EDUCATION" is a superCategory, not a valid leaf urlClassifications entry;
 * education sites return leaf ids such as REFERENCE_SITES (19), K_12 (18), or
 * SCIENCE_AND_TECHNOLOGY (20). urlLookup and urlCategories share the same leaf id
 * vocabulary.
 *
 * When HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, or HOLT_ZSCALER_CLIENT_SECRET
 * is absent or empty, holt_fp_zscaler_register() returns 1 without registering a
 * provider so holt reports Zscaler as unconfigured.
 */
#include "filter_probe_zscaler.h"
#include "holt/filter_creds.h"
#include "filter_probe_urlguard.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define ZS_CONNECT_TIMEOUT_MS 2000L
#define ZS_HTTP_TIMEOUT_MS    5000L
#define ZS_TOKEN_CAP          4096u
#define ZS_USER_AGENT         "holt-zscaler-zia/1.0"

/* ---- Compiled-in predefined Zscaler ZIA leaf category vocabulary ------------------------------- */

typedef struct holt_zs_cat_entry {
	int id;
	const char *name;
	const char *super_category;
} holt_zs_cat_entry;

/*
 * Predefined Zscaler ZIA leaf categories, sorted by ascending numeric val (id).
 * Source: zscaler/zscaler-sdk-python tests/integration/zia/cassettes/TestURLCategories.yaml
 * (110 predefined entries). IDs are not contiguous; lookup uses binary search on id.
 * Custom categories (31 entries in the recorded cassette) are per-tenant and are
 * intentionally excluded from this compile-time table.
 */
static const holt_zs_cat_entry k_zscaler_cats[HOLT_ZSCALER_CAT_COUNT] = {
	{ 1,    "OTHER_ADULT_MATERIAL",               "ADULT_MATERIAL" },
	{ 2,    "ADULT_THEMES",                       "ADULT_MATERIAL" },
	{ 3,    "LINGERIE_BIKINI",                    "ADULT_MATERIAL" },
	{ 4,    "NUDITY",                             "ADULT_MATERIAL" },
	{ 5,    "PORNOGRAPHY",                        "ADULT_MATERIAL" },
	{ 6,    "SEXUALITY",                          "ADULT_MATERIAL" },
	{ 7,    "ADULT_SEX_EDUCATION",                "ADULT_MATERIAL" },
	{ 8,    "K_12_SEX_EDUCATION",                 "ADULT_MATERIAL" },
	{ 9,    "OTHER_BUSINESS_AND_ECONOMY",         "BUSINESS_AND_ECONOMY" },
	{ 10,   "CORPORATE_MARKETING",                "BUSINESS_AND_ECONOMY" },
	{ 11,   "FINANCE",                            "BUSINESS_AND_ECONOMY" },
	{ 12,   "PROFESSIONAL_SERVICES",              "BUSINESS_AND_ECONOMY" },
	{ 13,   "CLASSIFIEDS",                        "BUSINESS_AND_ECONOMY" },
	{ 14,   "OTHER_DRUGS",                        "DRUGS" },
	{ 15,   "OTHER_EDUCATION",                    "EDUCATION" },
	{ 16,   "CONTINUING_EDUCATION_COLLEGES",      "EDUCATION" },
	{ 17,   "HISTORY",                            "EDUCATION" },
	{ 18,   "K_12",                               "EDUCATION" },
	{ 19,   "REFERENCE_SITES",                    "EDUCATION" },
	{ 20,   "SCIENCE_AND_TECHNOLOGY",             "EDUCATION" },
	{ 21,   "OTHER_ENTERTAINMENT_AND_RECREATION", "ENTERTAINMENT_AND_RECREATION" },
	{ 22,   "ENTERTAINMENT",                      "ENTERTAINMENT_AND_RECREATION" },
	{ 23,   "TELEVISION_AND_MOVIES",              "ENTERTAINMENT_AND_RECREATION" },
	{ 24,   "MUSIC",                              "ENTERTAINMENT_AND_RECREATION" },
	{ 25,   "STREAMING_MEDIA",                    "ENTERTAINMENT_AND_RECREATION" },
	{ 26,   "RADIO_STATIONS",                     "ENTERTAINMENT_AND_RECREATION" },
	{ 27,   "GAMBLING",                           "GAMBLING" },
	{ 28,   "OTHER_GAMES",                        "GAMES" },
	{ 29,   "OTHER_GOVERNMENT_AND_POLITICS",      "GOVERNMENT_AND_POLITICS" },
	{ 30,   "GOVERNMENT",                         "GOVERNMENT_AND_POLITICS" },
	{ 31,   "POLITICS",                           "GOVERNMENT_AND_POLITICS" },
	{ 32,   "HEALTH",                             "HEALTH" },
	{ 33,   "OTHER_ILLEGAL_OR_QUESTIONABLE",      "ILLEGAL_OR_QUESTIONABLE" },
	{ 34,   "COPYRIGHT_INFRINGEMENT",             "ILLEGAL_OR_QUESTIONABLE" },
	{ 35,   "COMPUTER_HACKING",                   "ILLEGAL_OR_QUESTIONABLE" },
	{ 36,   "QUESTIONABLE",                       "ILLEGAL_OR_QUESTIONABLE" },
	{ 37,   "PROFANITY",                          "ILLEGAL_OR_QUESTIONABLE" },
	{ 38,   "MATURE_HUMOR",                       "ILLEGAL_OR_QUESTIONABLE" },
	{ 39,   "ANONYMIZER",                         "ILLEGAL_OR_QUESTIONABLE" },
	{ 40,   "OTHER_INFORMATION_TECHNOLOGY",       "INFORMATION_TECHNOLOGY" },
	{ 41,   "TRANSLATORS",                        "INFORMATION_TECHNOLOGY" },
	{ 42,   "IMAGE_HOST",                         "INFORMATION_TECHNOLOGY" },
	{ 43,   "FILE_HOST",                          "INFORMATION_TECHNOLOGY" },
	{ 44,   "SHAREWARE_DOWNLOAD",                 "INFORMATION_TECHNOLOGY" },
	{ 45,   "WEB_BANNERS",                        "INFORMATION_TECHNOLOGY" },
	{ 46,   "WEB_HOST",                           "INFORMATION_TECHNOLOGY" },
	{ 47,   "WEB_SEARCH",                         "INFORMATION_TECHNOLOGY" },
	{ 48,   "PORTALS",                            "INFORMATION_TECHNOLOGY" },
	{ 49,   "SAFE_SEARCH_ENGINE",                 "INFORMATION_TECHNOLOGY" },
	{ 50,   "OTHER_INTERNET_COMMUNICATION",       "INTERNET_COMMUNICATION" },
	{ 51,   "INTERNET_SERVICES",                  "INTERNET_COMMUNICATION" },
	{ 52,   "DISCUSSION_FORUMS",                  "INTERNET_COMMUNICATION" },
	{ 53,   "ONLINE_CHAT",                        "INTERNET_COMMUNICATION" },
	{ 54,   "EMAIL_HOST",                         "INTERNET_COMMUNICATION" },
	{ 55,   "BLOG",                               "INTERNET_COMMUNICATION" },
	{ 56,   "JOB_SEARCH",                         "JOB_SEARCH" },
	{ 57,   "MILITANCY_HATE_AND_EXTREMISM",       "MILITANCY_HATE_AND_EXTREMISM" },
	{ 58,   "OTHER_MISCELLANEOUS",                "MISCELLANEOUS" },
	{ 59,   "NEWS_AND_MEDIA",                     "NEWS_AND_MEDIA" },
	{ 60,   "OTHER_RELIGION",                     "RELIGION" },
	{ 61,   "TRADITIONAL_RELIGION",               "RELIGION" },
	{ 62,   "CULT",                               "RELIGION" },
	{ 63,   "ALT_NEW_AGE",                        "RELIGION" },
	{ 69,   "OTHER_SOCIAL_AND_FAMILY_ISSUES",     "SOCIAL_AND_FAMILY_ISSUES" },
	{ 70,   "SOCIAL_ISSUES",                      "SOCIAL_AND_FAMILY_ISSUES" },
	{ 71,   "FAMILY_ISSUES",                      "SOCIAL_AND_FAMILY_ISSUES" },
	{ 72,   "OTHER_SOCIETY_AND_LIFESTYLE",        "SOCIETY_AND_LIFESTYLE" },
	{ 73,   "ART_CULTURE",                        "SOCIETY_AND_LIFESTYLE" },
	{ 74,   "ALTERNATE_LIFESTYLE",                "SOCIETY_AND_LIFESTYLE" },
	{ 75,   "HOBBIES_AND_LEISURE",                "SOCIETY_AND_LIFESTYLE" },
	{ 76,   "DINING_AND_RESTAURANT",              "SOCIETY_AND_LIFESTYLE" },
	{ 77,   "ALCOHOL_TOBACCO",                    "SOCIETY_AND_LIFESTYLE" },
	{ 78,   "SOCIAL_NETWORKING",                  "SOCIETY_AND_LIFESTYLE" },
	{ 79,   "OTHER_SHOPPING_AND_AUCTIONS",        "SHOPPING_AND_AUCTIONS" },
	{ 80,   "SPECIALIZED_SHOPPING",               "SHOPPING_AND_AUCTIONS" },
	{ 81,   "REAL_ESTATE",                        "SHOPPING_AND_AUCTIONS" },
	{ 82,   "ONLINE_AUCTIONS",                    "SHOPPING_AND_AUCTIONS" },
	{ 83,   "SPECIAL_INTERESTS",                  "SPECIAL_INTERESTS_SOCIAL_ORGANIZATIONS" },
	{ 84,   "SPORTS",                             "SPORTS" },
	{ 85,   "TASTELESS",                          "TASTELESS" },
	{ 86,   "TRAVEL",                             "TRAVEL" },
	{ 87,   "VEHICLES",                           "VEHICLES" },
	{ 88,   "VIOLENCE",                           "VIOLENCE" },
	{ 89,   "WEAPONS_AND_BOMBS",                  "WEAPONS_AND_BOMBS" },
	{ 90,   "USER_DEFINED",                       "USER_DEFINED" },
	{ 91,   "OTHER_SECURITY",                     "SECURITY" },
	{ 92,   "ADWARE_OR_SPYWARE",                  "SECURITY" },
	{ 97,   "P2P_COMMUNICATION",                  "INTERNET_COMMUNICATION" },
	{ 98,   "MISCELLANEOUS_OR_UNKNOWN",           "MISCELLANEOUS" },
	{ 100,  "SOCIAL_ADULT",                       "ADULT_MATERIAL" },
	{ 101,  "SOCIAL_NETWORKING_GAMES",            "GAMES" },
	{ 104,  "REMOTE_ACCESS",                      "INTERNET_COMMUNICATION" },
	{ 106,  "NEWLY_REG_DOMAINS",                  "MISCELLANEOUS" },
	{ 107,  "CDN",                                "INFORMATION_TECHNOLOGY" },
	{ 110,  "NON_CATEGORIZABLE",                  "MISCELLANEOUS" },
	{ 111,  "WEB_CONFERENCING",                   "INTERNET_COMMUNICATION" },
	{ 112,  "ZSPROXY_IPS",                        "INTERNET_COMMUNICATION" },
	{ 113,  "ENCR_WEB_CONTENT",                   "SECURITY" },
	{ 114,  "OSS_UPDATES",                        "INFORMATION_TECHNOLOGY" },
	{ 115,  "TRADING_BROKARAGE_INSURANCE",        "BUSINESS_AND_ECONOMY" },
	{ 117,  "DNS_OVER_HTTPS",                     "INFORMATION_TECHNOLOGY" },
	{ 118,  "MARIJUANA",                          "DRUGS" },
	{ 119,  "DYNAMIC_DNS",                        "SECURITY" },
	{ 120,  "MILITARY",                           "GOVERNMENT_AND_POLITICS" },
	{ 121,  "NEWLY_REVIVED_DOMAINS",              "SECURITY" },
	{ 122,  "AI_ML_APPS",                         "INFORMATION_TECHNOLOGY" },
	{ 124,  "FILE_CONVERTORS",                    "INFORMATION_TECHNOLOGY" },
	{ 125,  "GENERAL_AI_ML",                      "INFORMATION_TECHNOLOGY" },
	{ 126,  "INSURANCE",                          "BUSINESS_AND_ECONOMY" },
	{ 3075, "DEVELOPER_TOOLS",                    "INFORMATION_TECHNOLOGY" },
};

/*
 * Block-worthy Zscaler ZIA superCategories (sorted ASCII ascending for binary search).
 * Mirrors holt's cross-vendor blocklist policy: adult, drugs, gambling, illegal/proxy,
 * hate/extremism, security threats, tasteless, violence, and weapons.
 */
static const char *const k_blocked_supers[] = {
	"ADULT_MATERIAL",
	"DRUGS",
	"GAMBLING",
	"ILLEGAL_OR_QUESTIONABLE",
	"MILITANCY_HATE_AND_EXTREMISM",
	"SECURITY",
	"TASTELESS",
	"VIOLENCE",
	"WEAPONS_AND_BOMBS",
};

static const holt_zs_cat_entry *zscat_find_by_id(int id) {
	size_t lo = 0;
	size_t hi = HOLT_ZSCALER_CAT_COUNT;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (k_zscaler_cats[mid].id == id) {
			return &k_zscaler_cats[mid];
		}
		if (k_zscaler_cats[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

static const holt_zs_cat_entry *zscat_find_by_name(const char *name) {
	if (!name || !name[0]) return NULL;
	for (size_t i = 0; i < HOLT_ZSCALER_CAT_COUNT; i++) {
		if (strcasecmp(k_zscaler_cats[i].name, name) == 0) {
			return &k_zscaler_cats[i];
		}
	}
	return NULL;
}

size_t holt_fp_zscaler_cat_count(void) {
	return HOLT_ZSCALER_CAT_COUNT;
}

const char *holt_fp_zscaler_cat_name(int id) {
	const holt_zs_cat_entry *e = zscat_find_by_id(id);
	return e ? e->name : "Unknown";
}

const char *holt_fp_zscaler_cat_super(int id) {
	const holt_zs_cat_entry *e = zscat_find_by_id(id);
	return e ? e->super_category : "Unknown";
}

const char *holt_fp_zscaler_cat_super_by_name(const char *name) {
	const holt_zs_cat_entry *e = zscat_find_by_name(name);
	return e ? e->super_category : "Unknown";
}

int holt_fp_zscaler_cat_id_by_name(const char *name) {
	const holt_zs_cat_entry *e = zscat_find_by_name(name);
	return e ? e->id : -1;
}

int holt_fp_zscaler_super_is_blocked(const char *super_cat) {
	if (!super_cat || !super_cat[0]) return 0;
	size_t lo = 0;
	size_t hi = sizeof(k_blocked_supers) / sizeof(k_blocked_supers[0]);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		int cmp = strcasecmp(super_cat, k_blocked_supers[mid]);
		if (cmp == 0) return 1;
		if (cmp < 0) hi = mid;
		else lo = mid + 1u;
	}
	return 0;
}

/* ---- Shared monotonic clock and per-tenant live /zia/api/v1/urlCategories cache ---------------- */

static uint64_t zs_mono_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

typedef struct zscat_tenant_cache {
	char tenant[256];
	uint64_t expires_ms;
	holt_zs_live_cat *entries;
	size_t count;
	int has_live;
} zscat_tenant_cache;

static pthread_mutex_t g_zscat_mu = PTHREAD_MUTEX_INITIALIZER;
static zscat_tenant_cache g_zscat_cache;

static const char *zscat_skip_ws(const char *p, const char *end) {
	while (p < end && isspace((unsigned char)*p)) p++;
	return p;
}

static const char *zscat_skip_string(const char *p, const char *end) {
	if (p >= end || *p != '"') return NULL;
	p++;
	while (p < end) {
		if (*p == '\\') {
			p += 2;
			continue;
		}
		if (*p == '"') return p + 1;
		p++;
	}
	return NULL;
}

static const char *zscat_read_string(const char *p, const char *end, char *out, size_t cap) {
	if (p >= end || *p != '"') return NULL;
	p++;
	size_t k = 0;
	while (p < end && *p != '"') {
		if (*p == '\\' && p + 1 < end) p++;
		if (out && cap > 0 && k + 1u < cap) {
			out[k++] = *p;
		}
		p++;
	}
	if (p >= end || *p != '"') return NULL;
	if (out && cap > 0) out[k] = '\0';
	return p + 1;
}

static const char *zscat_skip_value(const char *p, const char *end) {
	p = zscat_skip_ws(p, end);
	if (p >= end) return NULL;
	if (*p == '"') return zscat_skip_string(p, end);
	if (*p == '{' || *p == '[') {
		int depth = 0;
		while (p < end) {
			if (*p == '"') {
				p = zscat_skip_string(p, end);
				if (!p) return NULL;
				continue;
			}
			if (*p == '{' || *p == '[') {
				depth++;
			} else if (*p == '}' || *p == ']') {
				depth--;
				if (depth == 0) return p + 1;
			}
			p++;
		}
		return NULL;
	}
	while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) {
		p++;
	}
	return p;
}

int holt_fp_zscaler_cat_parse_json(const char *json, size_t len,
                                   holt_zs_live_cat *out, size_t max_out,
                                   size_t *count_out) {
	if (!json || len == 0 || !out || max_out == 0 || !count_out) return -1;
	*count_out = 0;

	const char *end = json + len;
	const char *p = zscat_skip_ws(json, end);
	if (p >= end || *p != '[') return -1;
	p++;

	size_t count = 0;
	while (p < end) {
		p = zscat_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == ']') {
			*count_out = count;
			return 0;
		}
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p != '{') return -1;
		p++;

		holt_zs_live_cat item;
		memset(&item, 0, sizeof(item));
		item.id = -1;

		while (p < end) {
			p = zscat_skip_ws(p, end);
			if (p >= end) return -1;
			if (*p == '}') {
				p++;
				break;
			}
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p != '"') return -1;

			char key[64];
			p = zscat_read_string(p, end, key, sizeof(key));
			if (!p) return -1;
			p = zscat_skip_ws(p, end);
			if (p >= end || *p != ':') return -1;
			p++;
			p = zscat_skip_ws(p, end);
			if (p >= end) return -1;

			if (strcmp(key, "id") == 0 && *p == '"') {
				p = zscat_read_string(p, end, item.name, sizeof(item.name));
				if (!p) return -1;
			} else if (strcmp(key, "superCategory") == 0 && *p == '"') {
				p = zscat_read_string(p, end, item.super_category, sizeof(item.super_category));
				if (!p) return -1;
			} else if (strcmp(key, "val") == 0 && (isdigit((unsigned char)*p) || *p == '-')) {
				char numbuf[32];
				size_t nk = 0;
				while (p < end && (isdigit((unsigned char)*p) || *p == '-')) {
					if (nk + 1u < sizeof(numbuf)) numbuf[nk++] = *p;
					p++;
				}
				numbuf[nk] = '\0';
				item.id = (int)strtol(numbuf, NULL, 10);
			} else {
				p = zscat_skip_value(p, end);
				if (!p) return -1;
			}
		}

		if (item.name[0] && count < max_out) {
			if (!item.super_category[0]) {
				snprintf(item.super_category, sizeof(item.super_category), "Unknown");
			}
			out[count++] = item;
		}
	}
	return -1;
}

int holt_fp_zscaler_cat_cache_load(const char *tenant, const char *json, size_t len) {
	if (!tenant || !tenant[0] || !json || len == 0) return -1;

	holt_zs_live_cat *parsed = (holt_zs_live_cat *)calloc(HOLT_ZSCALER_LIVE_CAT_MAX, sizeof(*parsed));
	if (!parsed) return -1;

	size_t count = 0;
	if (holt_fp_zscaler_cat_parse_json(json, len, parsed, HOLT_ZSCALER_LIVE_CAT_MAX, &count) != 0 ||
	    count == 0) {
		free(parsed);
		return -1;
	}

	uint64_t now = zs_mono_ms();
	pthread_mutex_lock(&g_zscat_mu);
	free(g_zscat_cache.entries);
	g_zscat_cache.entries = parsed;
	g_zscat_cache.count = count;
	g_zscat_cache.has_live = 1;
	g_zscat_cache.expires_ms = now + HOLT_ZSCALER_CAT_TTL_MS;
	snprintf(g_zscat_cache.tenant, sizeof(g_zscat_cache.tenant), "%s", tenant);
	pthread_mutex_unlock(&g_zscat_mu);
	return (int)count;
}

void holt_fp_zscaler_cat_cache_note_failure(const char *tenant) {
	if (!tenant || !tenant[0]) return;
	uint64_t now = zs_mono_ms();
	pthread_mutex_lock(&g_zscat_mu);
	if (strcmp(g_zscat_cache.tenant, tenant) != 0) {
		free(g_zscat_cache.entries);
		g_zscat_cache.entries = NULL;
		g_zscat_cache.count = 0;
		g_zscat_cache.has_live = 0;
		snprintf(g_zscat_cache.tenant, sizeof(g_zscat_cache.tenant), "%s", tenant);
	}
	g_zscat_cache.expires_ms = now + HOLT_ZSCALER_CAT_FAIL_TTL_MS;
	pthread_mutex_unlock(&g_zscat_mu);
}

int holt_fp_zscaler_cat_cache_is_fresh(const char *tenant) {
	if (!tenant || !tenant[0]) return 1;
	uint64_t now = zs_mono_ms();
	pthread_mutex_lock(&g_zscat_mu);
	int fresh = (g_zscat_cache.tenant[0] &&
	             strcmp(g_zscat_cache.tenant, tenant) == 0 &&
	             now < g_zscat_cache.expires_ms) ? 1 : 0;
	pthread_mutex_unlock(&g_zscat_mu);
	return fresh;
}

const char *holt_fp_zscaler_cat_name_for_tenant(const char *tenant, int id,
                                                char *out, size_t cap) {
	if (!out || cap == 0) return "Unknown";
	if (tenant && tenant[0]) {
		pthread_mutex_lock(&g_zscat_mu);
		if (g_zscat_cache.has_live && g_zscat_cache.entries &&
		    strcmp(g_zscat_cache.tenant, tenant) == 0) {
			for (size_t i = 0; i < g_zscat_cache.count; i++) {
				if (g_zscat_cache.entries[i].id == id) {
					snprintf(out, cap, "%s", g_zscat_cache.entries[i].name);
					pthread_mutex_unlock(&g_zscat_mu);
					return out;
				}
			}
		}
		pthread_mutex_unlock(&g_zscat_mu);
	}
	snprintf(out, cap, "%s", holt_fp_zscaler_cat_name(id));
	return out;
}

const char *holt_fp_zscaler_cat_super_by_name_for_tenant(const char *tenant, const char *name,
                                                         char *out, size_t cap) {
	if (!out || cap == 0) return "Unknown";
	if (tenant && tenant[0] && name && name[0]) {
		pthread_mutex_lock(&g_zscat_mu);
		if (g_zscat_cache.has_live && g_zscat_cache.entries &&
		    strcmp(g_zscat_cache.tenant, tenant) == 0) {
			for (size_t i = 0; i < g_zscat_cache.count; i++) {
				if (strcasecmp(g_zscat_cache.entries[i].name, name) == 0) {
					snprintf(out, cap, "%s", g_zscat_cache.entries[i].super_category);
					pthread_mutex_unlock(&g_zscat_mu);
					return out;
				}
			}
		}
		pthread_mutex_unlock(&g_zscat_mu);
	}
	snprintf(out, cap, "%s", holt_fp_zscaler_cat_super_by_name(name));
	return out;
}

void holt_fp_zscaler_cat_cache_free(void) {
	pthread_mutex_lock(&g_zscat_mu);
	free(g_zscat_cache.entries);
	g_zscat_cache.entries = NULL;
	g_zscat_cache.count = 0;
	g_zscat_cache.has_live = 0;
	g_zscat_cache.expires_ms = 0;
	g_zscat_cache.tenant[0] = '\0';
	pthread_mutex_unlock(&g_zscat_mu);
}

/* ---- OAuth2 token cache ------------------------------------------------------------------------ */

static pthread_mutex_t g_zs_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_zs_token[ZS_TOKEN_CAP];
static char g_zs_token_tenant[256];
static uint64_t g_zs_token_exp_ms = 0;

void holt_fp_zscaler_token_cache_free(void) {
	pthread_mutex_lock(&g_zs_mu);
	holt_secure_zero(g_zs_token, sizeof(g_zs_token));
	g_zs_token_tenant[0] = '\0';
	g_zs_token_exp_ms = 0;
	pthread_mutex_unlock(&g_zs_mu);
	holt_fp_zscaler_cat_cache_free();
}

int holt_fp_zscaler_is_configured(void) {
	const char *tenant = holt_cred_get("HOLT_ZSCALER_TENANT");
	const char *cid = holt_cred_get("HOLT_ZSCALER_CLIENT_ID");
	const char *csec = holt_cred_get("HOLT_ZSCALER_CLIENT_SECRET");
	return (tenant && tenant[0] && cid && cid[0] && csec && csec[0]) ? 1 : 0;
}

static int zs_is_safe_host(const char *s, size_t len) {
	if (!s || len == 0 || len > 253u) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (s[0] == '.' || s[0] == '-' || s[len - 1u] == '.' || s[len - 1u] == '-') return 0;
	return 1;
}

int holt_fp_zscaler_build_token_url(const char *tenant, char *out, size_t cap) {
	if (!tenant || !tenant[0] || !out || cap < 32u) return -1;

	const char *start = tenant;
	if (strncasecmp(start, "https://", 8) == 0) {
		start += 8;
	} else if (strncasecmp(start, "http://", 7) == 0) {
		return -1;
	}

	size_t len = strlen(start);
	while (len > 0 && start[len - 1u] == '/') len--;
	if (!zs_is_safe_host(start, len)) return -1;

	int has_dot = (memchr(start, '.', len) != NULL);
	int n;
	if (has_dot) {
		n = snprintf(out, cap, "https://%.*s/oauth2/v1/token", (int)len, start);
	} else {
		n = snprintf(out, cap, "https://%.*s.zslogin.net/oauth2/v1/token", (int)len, start);
	}
	if (n <= 0 || (size_t)n >= cap) return -1;
	return 0;
}

/* Locate the value after `"key":` in a NUL-terminated JSON string. */
static const char *zs_json_find_key_value(const char *json, const char *key) {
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
		if (*p == ':') {
			p++;
			while (*p && isspace((unsigned char)*p)) p++;
			if (cur_len == klen && memcmp(kstart, key, klen) == 0) {
				return p;
			}
		}
	}
	return NULL;
}

/*
 * Determine whether a Zscaler ZIA urlClassifications entry is block-worthy.
 *
 * Rule:
 *   1. If the entry itself is a block-worthy superCategory (e.g. ADULT_MATERIAL),
 *      BLOCK.
 *   2. Resolve the entry's superCategory via the per-tenant live urlCategories
 *      cache (falling back to the compiled-in 110-entry predefined table). If
 *      that superCategory is in k_blocked_supers, BLOCK.
 *   3. Exact-match fallback for known blocked non-leaf or P2P/proxy/alert names
 *      so unmapped security-alert tokens or P2P_COMMUNICATION still block while
 *      benign names containing substrings like "ADULT_EDUCATION" never false-block.
 */
static int zs_cat_is_blocked(const char *tenant, const char *cat) {
	if (!cat || !cat[0]) return 0;

	if (holt_fp_zscaler_super_is_blocked(cat)) return 1;

	char super[64];
	holt_fp_zscaler_cat_super_by_name_for_tenant(tenant, cat, super, sizeof(super));
	if (holt_fp_zscaler_super_is_blocked(super)) return 1;

	static const char *const k_extra_block[] = {
		"adult",
		"adware",
		"anonymizers",
		"botnet",
		"command_and_control",
		"crypto_mining",
		"cryptomining",
		"extremism",
		"hate",
		"hate_speech",
		"illegal",
		"illegal_drugs",
		"malicious",
		"malicious_content",
		"malicious_websites",
		"malware",
		"malware_site",
		"military",
		"open_proxy",
		"p2p",
		"p2p_communication",
		"p2p_file_sharing",
		"peer-to-peer",
		"peer_to_peer",
		"phishing",
		"proxy",
		"spyware",
		"spyware_or_adware",
		"suspicious",
		"suspicious_content",
		"suspicious_destination",
		"weapons",
		"weapons_bomb",
		"web_proxy",
	};
	char lower[128];
	size_t i = 0;
	for (; cat[i] && i + 1u < sizeof(lower); i++) {
		lower[i] = (char)tolower((unsigned char)cat[i]);
	}
	lower[i] = '\0';
	size_t lo = 0;
	size_t hi = sizeof(k_extra_block) / sizeof(k_extra_block[0]);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		int cmp = strcmp(lower, k_extra_block[mid]);
		if (cmp == 0) return 1;
		if (cmp < 0) hi = mid;
		else lo = mid + 1u;
	}
	return 0;
}

static int zs_cat_is_uncategorized(const char *cat) {
	if (!cat || !cat[0]) return 1;
	return (strcasecmp(cat, "MISCELLANEOUS_OR_UNKNOWN") == 0 ||
	        strcasecmp(cat, "NON_CATEGORIZABLE") == 0 ||
	        strcasecmp(cat, "UNKNOWN") == 0 ||
	        strcasecmp(cat, "UNCATEGORIZED") == 0 ||
	        strcasecmp(cat, "NONE") == 0);
}

/*
 * Parse a JSON string array starting at `arr` (which must point to '[').
 * Writes the first non-empty string into first_out (if non-NULL), the first
 * block-worthy string into block_out (if non-NULL), and the first non-sentinel
 * string into first_known_out (if non-NULL).
 * Returns item count, or -1 if malformed.
 */
static int zs_parse_string_array(const char *tenant, const char *arr,
                                 char *first_out, size_t first_cap,
                                 char *block_out, size_t block_cap,
                                 int *all_uncat_out,
                                 char *first_known_out, size_t first_known_cap) {
	if (!arr || *arr != '[') return -1;
	const char *p = arr + 1;
	int count = 0;
	int all_uncat = 1;
	if (first_out && first_cap > 0) first_out[0] = '\0';
	if (block_out && block_cap > 0) block_out[0] = '\0';
	if (first_known_out && first_known_cap > 0) first_known_out[0] = '\0';

	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (*p == ']') {
			if (all_uncat_out) *all_uncat_out = all_uncat;
			return count;
		}
		if (*p != '"') return -1;
		p++;
		char cat[128];
		size_t k = 0;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			if (k + 1u < sizeof(cat)) cat[k++] = *p;
			p++;
		}
		if (*p != '"') return -1;
		p++;
		cat[k] = '\0';
		if (k == 0) continue;

		if (first_out && first_cap > 0 && !first_out[0]) {
			snprintf(first_out, first_cap, "%s", cat);
		}
		if (!zs_cat_is_uncategorized(cat)) {
			all_uncat = 0;
			if (first_known_out && first_known_cap > 0 && !first_known_out[0]) {
				snprintf(first_known_out, first_known_cap, "%s", cat);
			}
		}
		if (block_out && block_cap > 0 && !block_out[0] && zs_cat_is_blocked(tenant, cat)) {
			snprintf(block_out, block_cap, "%s", cat);
		}
		count++;
	}
	return -1;
}

int holt_fp_zscaler_parse_response_for_tenant(const char *tenant, const char *body,
                                              size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Empty Zscaler response");
		return -1;
	}

	char buf[HOLT_ZSCALER_RESP_CAP];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *sec_arr = zs_json_find_key_value(buf, "urlClassificationsWithSecurityAlert");
	const char *cls_arr = zs_json_find_key_value(buf, "urlClassifications");
	if (!sec_arr && !cls_arr) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Missing Zscaler classification fields");
		return -1;
	}

	if (sec_arr) {
		char sec_alert[128] = { 0 };
		int sec_count = zs_parse_string_array(tenant, sec_arr, NULL, 0,
		                                      NULL, 0, NULL,
		                                      sec_alert, sizeof(sec_alert));
		if (sec_count < 0) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Malformed Zscaler security alert list");
			return -1;
		}
		if (sec_alert[0]) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", sec_alert);
			return 0;
		}
	}

	if (!cls_arr) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	char first_cat[128] = { 0 };
	char block_cat[128] = { 0 };
	int all_uncat = 1;
	int count = zs_parse_string_array(tenant, cls_arr, first_cat, sizeof(first_cat),
	                                  block_cat, sizeof(block_cat), &all_uncat,
	                                  NULL, 0);
	if (count < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Malformed Zscaler classification list");
		return -1;
	}

	/*
	 * An empty urlClassifications array (with no security alert) yields
	 * HOLT_VERDICT_UNKNOWN ("Uncategorized"), never a false BLOCK.
	 */
	if (count == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (block_cat[0]) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", block_cat);
		return 0;
	}
	if (all_uncat) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", first_cat);
		return 0;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "%s", first_cat);
	return 0;
}

int holt_fp_zscaler_parse_response(const char *body, size_t len, holt_filter_result *out) {
	return holt_fp_zscaler_parse_response_for_tenant(NULL, body, len, out);
}

int holt_fp_zscaler_parse_lookup(const char *body, size_t len, holt_filter_result *out) {
	return holt_fp_zscaler_parse_response(body, len, out);
}

int holt_fp_zscaler_parse_sitereview(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Empty Zscaler Site Review response");
		return -1;
	}

	char buf[HOLT_ZSCALER_RESP_CAP];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	if (zs_json_find_key_value(buf, "code") != NULL &&
	    zs_json_find_key_value(buf, "zurldblist") == NULL) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Zscaler Site Review error response");
		return -1;
	}

	const char *zurl_arr = zs_json_find_key_value(buf, "zurldblist");
	const char *third_arr = zs_json_find_key_value(buf, "thirdPartyList");
	if (!zurl_arr && !third_arr) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Missing Zscaler Site Review classification fields");
		return -1;
	}

	char first_cat[128] = { 0 };
	char block_cat[128] = { 0 };
	int all_uncat = 1;
	int count = 0;

	if (zurl_arr) {
		count = zs_parse_string_array(NULL, zurl_arr, first_cat, sizeof(first_cat),
		                              block_cat, sizeof(block_cat), &all_uncat,
		                              NULL, 0);
		if (count < 0) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Malformed Zscaler zurldblist");
			return -1;
		}
	}

	/* Mirror bundlee48378984e5e.js: fall back to thirdPartyList only when zurldblist is empty. */
	if (count == 0 && third_arr) {
		first_cat[0] = '\0';
		block_cat[0] = '\0';
		all_uncat = 1;
		count = zs_parse_string_array(NULL, third_arr, first_cat, sizeof(first_cat),
		                              block_cat, sizeof(block_cat), &all_uncat,
		                              NULL, 0);
		if (count < 0) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Malformed Zscaler thirdPartyList");
			return -1;
		}
	}

	if (count == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (block_cat[0]) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", block_cat);
		return 0;
	}
	if (all_uncat) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", first_cat);
		return 0;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "%s", first_cat);
	return 0;
}

static int zs_zulu_extract_row_desc(const char *html, const char *label,
                                    char *out, size_t cap) {
	if (!html || !label || !out || cap == 0) return -1;
	out[0] = '\0';
	const char *pos = strstr(html, label);
	if (!pos) return -1;
	const char *td = strstr(pos, "<td>");
	if (!td) return -1;
	td += 4;
	const char *end = strstr(td, "</td>");
	if (!end || end <= td) return -1;
	while (td < end && isspace((unsigned char)*td)) td++;
	while (end > td && isspace((unsigned char)end[-1])) end--;
	size_t n = (size_t)(end - td);
	if (n == 0) return -1;
	if (n >= cap) n = cap - 1u;
	memcpy(out, td, n);
	out[n] = '\0';
	return 0;
}

static int zs_zulu_is_no_match(const char *s) {
	return (!s || !s[0] || strcasecmp(s, "No Match") == 0 || strcasecmp(s, "None") == 0);
}

int holt_fp_zscaler_parse_zulu_report(const char *html, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!html || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Empty Zscaler Zulu report");
		return -1;
	}

	char *buf = (char *)malloc(len + 1u);
	if (!buf) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Out of memory parsing Zulu report");
		return -1;
	}
	memcpy(buf, html, len);
	buf[len] = '\0';

	char mal_url[128] = { 0 };
	char zinline[128] = { 0 };
	(void)zs_zulu_extract_row_desc(buf, ">Zscaler Malicious URL</span></td>",
	                               mal_url, sizeof(mal_url));
	(void)zs_zulu_extract_row_desc(buf, ">Zscaler Inline</span></td>",
	                               zinline, sizeof(zinline));

	if (!zs_zulu_is_no_match(mal_url)) {
		free(buf);
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", mal_url);
		return 0;
	}
	if (!zs_zulu_is_no_match(zinline)) {
		free(buf);
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", zinline);
		return 0;
	}

	int is_danger = (strstr(buf, "report-icon danger\">Malicious</span>") != NULL);
	int is_benign = (strstr(buf, "report-icon okay\">Benign</span>") != NULL);
	free(buf);

	if (is_danger) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Malicious");
		return 0;
	}
	if (is_benign) {
		/*
		 * Zulu is a malware/phishing risk analyzer, not a ZIA content-category
		 * filter: it scores porn.com (3/100) and casino.com (0/100) as Benign.
		 * Return UNKNOWN so it never emits a false ALLOW on adult/gambling hosts.
		 */
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Benign (Zulu risk only)");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Incomplete Zscaler Zulu report");
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct zs_buf {
	char *data;
	size_t len;
	size_t cap;
	int overflow;
} zs_buf;

static size_t zs_curl_write_cb(const char *ptr, size_t size, size_t nmemb, void *ud) {
	zs_buf *b = (zs_buf *)ud;
	if (!b || !b->data || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t n = size * nmemb;
	size_t avail = (b->len < b->cap - 1u) ? ((b->cap - 1u) - b->len) : 0u;
	size_t copy = n < avail ? n : avail;
	if (copy > 0) {
		memcpy(b->data + b->len, ptr, copy);
		b->len += copy;
		b->data[b->len] = '\0';
	}
	if (n > avail) {
		b->overflow = 1;
	}
	return n;
}

/* Strict bounded write callback for /zia/api/v1/urlCategories: aborts transfer on cap overflow. */
static size_t zs_curl_write_strict_cb(const char *ptr, size_t size, size_t nmemb, void *ud) {
	zs_buf *b = (zs_buf *)ud;
	if (!b || !b->data || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t n = size * nmemb;
	if (n > (b->cap - 1u) - b->len) {
		b->overflow = 1;
		return 0;
	}
	memcpy(b->data + b->len, ptr, n);
	b->len += n;
	b->data[b->len] = '\0';
	return n;
}

static int zs_url_encode(const char *in, char *out, size_t cap) {
	if (!in || !out || cap == 0) return -1;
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

static int zs_http_post(const char *url, const char *body, const char *content_type_hdr,
                        const char *auth_hdr, char *resp_out, size_t resp_cap,
                        long *http_code_out) {
	if (!url || !body || !resp_out || resp_cap < 2u) return -1;
	if (!holt_fp_urlguard_check_https_url_impl(url)) return -1;
	resp_out[0] = '\0';
	if (http_code_out) *http_code_out = 0;

	CURL *c = curl_easy_init();
	if (!c) return -1;

	zs_buf buf = { .data = resp_out, .len = 0, .cap = resp_cap, .overflow = 0 };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (content_type_hdr && content_type_hdr[0]) {
		hdrs = curl_slist_append(hdrs, content_type_hdr);
	}
	if (auth_hdr && auth_hdr[0]) {
		hdrs = curl_slist_append(hdrs, auth_hdr);
	}

	curl_easy_setopt(c, CURLOPT_URL, url);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(c, CURLOPT_POST, 1L);
	curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_USERAGENT, ZS_USER_AGENT);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, ZS_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, ZS_HTTP_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, zs_curl_write_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);

	CURLcode rc = curl_easy_perform(c);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
	}
	if (http_code_out) *http_code_out = code;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);
	return (rc == CURLE_OK && code >= 200 && code < 300) ? 0 : -1;
}

static int zs_http_get_bounded(const char *url, const char *auth_hdr,
                               char *resp_out, size_t resp_cap,
                               size_t *resp_len_out, long *http_code_out) {
	if (!url || !resp_out || resp_cap < 2u) return -1;
	if (!holt_fp_urlguard_check_https_url_impl(url)) return -1;
	resp_out[0] = '\0';
	if (resp_len_out) *resp_len_out = 0;
	if (http_code_out) *http_code_out = 0;

	CURL *c = curl_easy_init();
	if (!c) return -1;

	zs_buf buf = { .data = resp_out, .len = 0, .cap = resp_cap, .overflow = 0 };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (auth_hdr && auth_hdr[0]) {
		hdrs = curl_slist_append(hdrs, auth_hdr);
	}

	curl_easy_setopt(c, CURLOPT_URL, url);
	curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(c, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_USERAGENT, ZS_USER_AGENT);
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, ZS_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, ZS_HTTP_TIMEOUT_MS);
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)(resp_cap - 1u));
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, zs_curl_write_strict_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &buf);

	CURLcode rc = curl_easy_perform(c);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
	}
	if (http_code_out) *http_code_out = code;
	if (resp_len_out) *resp_len_out = buf.len;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);
	return (rc == CURLE_OK && !buf.overflow && code >= 200 && code < 300) ? 0 : -1;
}

static int zs_json_extract_string(const char *json, const char *key, char *out, size_t cap) {
	if (!json || !key || !out || cap == 0) return -1;
	const char *v = zs_json_find_key_value(json, key);
	if (!v || *v != '"') return -1;
	v++;
	size_t k = 0;
	while (*v && *v != '"') {
		if (*v == '\\' && v[1]) v++;
		if (k + 1u >= cap) return -1;
		out[k++] = *v++;
	}
	if (*v != '"') return -1;
	out[k] = '\0';
	return 0;
}

static int zs_json_extract_int(const char *json, const char *key, int *out) {
	if (!json || !key || !out) return -1;
	const char *v = zs_json_find_key_value(json, key);
	if (!v || (!isdigit((unsigned char)*v) && *v != '-')) return -1;
	char *end = NULL;
	long val = strtol(v, &end, 10);
	if (end == v) return -1;
	*out = (int)val;
	return 0;
}

static int zs_get_token(const char *tenant, const char *cid, const char *csec,
                        char *tok_out, size_t tok_cap) {
	uint64_t now = zs_mono_ms();
	pthread_mutex_lock(&g_zs_mu);
	if (g_zs_token[0] && now < g_zs_token_exp_ms &&
	    strcmp(g_zs_token_tenant, tenant) == 0) {
		int n = snprintf(tok_out, tok_cap, "%s", g_zs_token);
		pthread_mutex_unlock(&g_zs_mu);
		return (n > 0 && (size_t)n < tok_cap) ? 0 : -1;
	}
	pthread_mutex_unlock(&g_zs_mu);

	char token_url[512];
	if (holt_fp_zscaler_build_token_url(tenant, token_url, sizeof(token_url)) != 0) {
		return -1;
	}

	char enc_cid[512], enc_sec[512], enc_aud[128];
	if (zs_url_encode(cid, enc_cid, sizeof(enc_cid)) != 0 ||
	    zs_url_encode(csec, enc_sec, sizeof(enc_sec)) != 0 ||
	    zs_url_encode(HOLT_ZSCALER_OAUTH_AUDIENCE, enc_aud, sizeof(enc_aud)) != 0) {
		holt_secure_zero(enc_sec, sizeof(enc_sec));
		return -1;
	}

	char form[1408];
	int fn = snprintf(form, sizeof(form),
	                  "grant_type=client_credentials&client_id=%s&client_secret=%s&audience=%s",
	                  enc_cid, enc_sec, enc_aud);
	holt_secure_zero(enc_sec, sizeof(enc_sec));
	if (fn <= 0 || (size_t)fn >= sizeof(form)) {
		holt_secure_zero(form, sizeof(form));
		return -1;
	}

	char resp[HOLT_ZSCALER_RESP_CAP];
	long code = 0;
	int post_rc = zs_http_post(token_url, form, "Content-Type: application/x-www-form-urlencoded",
	                           NULL, resp, sizeof(resp), &code);
	holt_secure_zero(form, sizeof(form));
	if (post_rc != 0) {
		holt_secure_zero(resp, sizeof(resp));
		return -1;
	}

	char tok[ZS_TOKEN_CAP];
	if (zs_json_extract_string(resp, "access_token", tok, sizeof(tok)) != 0 || !tok[0] ||
	    !holt_fp_urlguard_header_val_ok_impl(tok)) {
		holt_secure_zero(resp, sizeof(resp));
		holt_secure_zero(tok, sizeof(tok));
		return -1;
	}

	int exp_s = 3600;
	(void)zs_json_extract_int(resp, "expires_in", &exp_s);
	holt_secure_zero(resp, sizeof(resp));
	if (exp_s < 60) exp_s = 60;

	pthread_mutex_lock(&g_zs_mu);
	snprintf(g_zs_token, sizeof(g_zs_token), "%s", tok);
	snprintf(g_zs_token_tenant, sizeof(g_zs_token_tenant), "%s", tenant);
	g_zs_token_exp_ms = now + (uint64_t)(exp_s - 30) * 1000u;
	pthread_mutex_unlock(&g_zs_mu);

	int n = snprintf(tok_out, tok_cap, "%s", tok);
	holt_secure_zero(tok, sizeof(tok));
	return (n > 0 && (size_t)n < tok_cap) ? 0 : -1;
}

static int zs_build_api_url(const char *path, char *out, size_t cap) {
	const char *base = holt_cred_get("HOLT_ZSCALER_API_BASE");
	if (!base || !base[0]) base = HOLT_ZSCALER_DEFAULT_API_BASE;
	if (!holt_fp_urlguard_check_https_url_impl(base)) return -1;
	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;
	int n = snprintf(out, cap, "%.*s%s", (int)blen, base, path);
	if (n <= 0 || (size_t)n >= cap) return -1;
	return holt_fp_urlguard_check_https_url_impl(out) ? 0 : -1;
}

/*
 * Best-effort refresh of GET /zia/api/v1/urlCategories for tenant.
 * Because the endpoint is IP-allowlisted and returns 403 outside customer egress,
 * any failure records a backoff and silently falls back to the compiled-in table.
 */
static void zs_maybe_refresh_categories(const char *tenant, const char *auth_hdr) {
	if (!tenant || !tenant[0] || !auth_hdr || !auth_hdr[0]) return;
	if (holt_fp_zscaler_cat_cache_is_fresh(tenant)) return;

	char url[512];
	if (zs_build_api_url(HOLT_ZSCALER_CATS_PATH, url, sizeof(url)) != 0) {
		holt_fp_zscaler_cat_cache_note_failure(tenant);
		return;
	}

	char *resp = (char *)malloc(HOLT_ZSCALER_CATS_RESP_CAP);
	if (!resp) {
		holt_fp_zscaler_cat_cache_note_failure(tenant);
		return;
	}

	size_t resp_len = 0;
	long code = 0;
	int rc = zs_http_get_bounded(url, auth_hdr, resp, HOLT_ZSCALER_CATS_RESP_CAP,
	                             &resp_len, &code);
	if (rc != 0 || resp_len == 0 ||
	    holt_fp_zscaler_cat_cache_load(tenant, resp, resp_len) <= 0) {
		holt_fp_zscaler_cat_cache_note_failure(tenant);
	}
	free(resp);
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_zscaler_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !zs_is_safe_host(host, strlen(host))) return -1;

	const char *tenant = holt_cred_get("HOLT_ZSCALER_TENANT");
	const char *cid = holt_cred_get("HOLT_ZSCALER_CLIENT_ID");
	const char *csec = holt_cred_get("HOLT_ZSCALER_CLIENT_SECRET");
	if (!tenant || !tenant[0] || !cid || !cid[0] || !csec || !csec[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Needs HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, "
		         "HOLT_ZSCALER_CLIENT_SECRET (ZIA API)");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	char tok[ZS_TOKEN_CAP];
	if (zs_get_token(tenant, cid, csec, tok, sizeof(tok)) != 0) {
		holt_secure_zero(tok, sizeof(tok));
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Zscaler OAuth failure");
		return -1;
	}

	char url[512];
	if (zs_build_api_url(HOLT_ZSCALER_LOOKUP_PATH, url, sizeof(url)) != 0) {
		holt_secure_zero(tok, sizeof(tok));
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Zscaler API base invalid");
		return -1;
	}

	char req_body[320];
	int bn = snprintf(req_body, sizeof(req_body), "[\"%s\"]", host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) {
		holt_secure_zero(tok, sizeof(tok));
		out->verdict = HOLT_VERDICT_ERROR;
		return -1;
	}

	if (!holt_fp_urlguard_header_val_ok_impl(tok)) {
		holt_secure_zero(tok, sizeof(tok));
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Zscaler token invalid");
		return -1;
	}
	char auth_hdr[ZS_TOKEN_CAP + 32u];
	int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", tok);
	holt_secure_zero(tok, sizeof(tok));
	if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
		holt_secure_zero(auth_hdr, sizeof(auth_hdr));
		out->verdict = HOLT_VERDICT_ERROR;
		return -1;
	}

	zs_maybe_refresh_categories(tenant, auth_hdr);

	char resp[HOLT_ZSCALER_RESP_CAP];
	long code = 0;
	int post_rc = zs_http_post(url, req_body, "Content-Type: application/json", auth_hdr,
	                           resp, sizeof(resp), &code);
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));
	if (post_rc != 0) {
		if (code == 401) {
			holt_fp_zscaler_token_cache_free();
		}
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Zscaler HTTP %ld", code);
		return -1;
	}

	if (holt_fp_zscaler_parse_response_for_tenant(tenant, resp, strlen(resp), out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Zscaler parse failure");
		return -1;
	}
	return 0;
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_zscaler_register(holt_filter_engine *eng) {
	if (!eng) return -1;
#ifdef HOLT_HAVE_CURL
	if (!holt_fp_zscaler_is_configured()) {
		return 1;
	}
	holt_filter_provider_ops ops = {
		.name = "zscaler-zia-api",
		.auth = "env",
		.check = holt_fp_zscaler_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_ZSCALER_SLUG, &ops, NULL);
#else
	return 1;
#endif
}
