/*
 * src/c/filter_probe_goguardian.c - GoGuardian 93-entry category vocabulary,
 * Panther fullurl/categories parser, snat/ext/policy parser and per-district
 * cache, and multi-district probe entrypoints.
 */
#include "filter_probe_goguardian.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

/* ---- 93-entry GoGuardian category vocabulary (sorted by ascending ID) ------------------------- */

typedef struct holt_gg_cat_entry {
	int id;
	const char *name;
	int blocked;
} holt_gg_cat_entry;

static const holt_gg_cat_entry k_goguardian_cats[] = {
	{ 0,   "gn-math",                                              1 },
	{ 2,   "Pornography",                                          1 },
	{ 3,   "Online Games",                                         1 },
	{ 4,   "Weapons",                                              1 },
	{ 5,   "Adult",                                                1 },
	{ 6,   "Anime",                                                1 },
	{ 7,   "Adult & Deceptive Advertisments",                      1 },
	{ 8,   "Adult Forums/Communities",                             1 },
	{ 9,   "User Generated Adult",                                 1 },
	{ 10,  "Time Wasting",                                         1 },
	{ 11,  "Community Forums",                                     1 },
	{ 12,  "Hacking Forums",                                       1 },
	{ 13,  "General Games Websites",                               1 },
	{ 14,  "Dating",                                               1 },
	{ 15,  "Drugs/Abusive Content",                                1 },
	{ 16,  "Online Shopping",                                      0 },
	{ 17,  "Social Media",                                         1 },
	{ 19,  "Social Plugins",                                       1 },
	{ 20,  "Alcohol and Drugs",                                    1 },
	{ 22,  "Proxy",                                                1 },
	{ 23,  "Piracy/Illegal Content",                               1 },
	{ 25,  "Education & Buisness Tools",                           0 },
	{ 26,  "Search Engines & Tools",                               0 },
	{ 27,  "Music Streaming",                                      1 },
	{ 28,  "Blogs",                                                1 },
	{ 29,  "Email Services",                                       0 },
	{ 30,  "Online Communication",                                 1 },
	{ 31,  "Social Networks",                                      1 },
	{ 32,  "Canabis/Marijuana",                                    1 },
	{ 33,  "Cigars/Tobacco/Vaping",                                1 },
	{ 35,  "Multi-Media Tools",                                    0 },
	{ 36,  "General Filter Bypasses",                              1 },
	{ 37,  "Dangerous Websites",                                   1 },
	{ 38,  "Miscellaneous File Hosting",                           1 },
	{ 39,  "File Hosting",                                         1 },
	{ 40,  "Temporary Numbers",                                    1 },
	{ 41,  "Cloud Hosted Content",                                 1 },
	{ 42,  "Monetized Embedded Content (ads)",                     1 },
	{ 43,  "Celebrity Gossip/Entertainment News/Pop Culture",      1 },
	{ 44,  "Movie Theater Tickets",                                1 },
	{ 45,  "Entertainment",                                        1 },
	{ 46,  "Public Entertainment Platform (user generated content)", 1 },
	{ 47,  "Cloud Enterprise/Information Technology",              0 },
	{ 48,  "Banks",                                                0 },
	{ 49,  "Jobs and Careers",                                     0 },
	{ 50,  "Payment Gateway",                                      1 },
	{ 51,  "Financial Services",                                   1 },
	{ 52,  "Stock Market/Crypto",                                  1 },
	{ 54,  "Hate Groups",                                          1 },
	{ 55,  "Violence",                                             1 },
	{ 56,  "Firearms",                                             1 },
	{ 57,  "Useless Content",                                      1 },
	{ 58,  "Educational Games",                                    0 },
	{ 59,  "Gambling",                                             1 },
	{ 60,  "General Online Shops",                                 0 },
	{ 61,  "Large-Scale Marketplace",                              0 },
	{ 62,  "Online Trading",                                       1 },
	{ 63,  "Cell Phones and Add-ons",                              1 },
	{ 64,  "Comics",                                               1 },
	{ 65,  "Religion",                                             0 },
	{ 66,  "Sports",                                               0 },
	{ 67,  "News & Media",                                         0 },
	{ 68,  "Traveling",                                            0 },
	{ 70,  "Magazines",                                            0 },
	{ 71,  "Podcasts & Radio",                                     0 },
	{ 72,  "Inappropriate",                                        1 },
	{ 75,  "Translators",                                          0 },
	{ 76,  "Photography",                                          0 },
	{ 77,  "Fan Fiction",                                          1 },
	{ 78,  "Academic Dishonesty",                                  1 },
	{ 79,  "Adult Comics/Manga",                                   1 },
	{ 80,  "Archives",                                             1 },
	{ 81,  "Educational Resources",                                0 },
	{ 82,  "Online Education",                                     0 },
	{ 83,  "Nonprofit Education",                                  0 },
	{ 84,  "Coding Education",                                     0 },
	{ 85,  "Online Test Taking",                                   0 },
	{ 86,  "Coding Platforms",                                     0 },
	{ 87,  "Novels",                                               1 },
	{ 88,  "Discussion Forum",                                     1 },
	{ 89,  "Information",                                          0 },
	{ 91,  "Artificial Intelligence Tools",                        1 },
	{ 92,  "Non Educational Technology",                           1 },
	{ 93,  "Authentication",                                       0 },
	{ 94,  "Government",                                           0 },
	{ 95,  "Lifestyle",                                            0 },
	{ 96,  "Politics",                                             0 },
	{ 98,  "Educational Coding Tools",                             0 },
	{ 99,  "Educational Foundations",                              0 },
	{ 100, "Food",                                                 0 },
	{ 101, "Online Casinos",                                       1 },
	{ 102, "Health",                                               0 },
	{ 107, "Generative Media (Image, Video, Audio & Art)",         1 },
	{ 130, "Uncategorized",                                        0 },
};

static const holt_gg_cat_entry *gg_cat_find(int id) {
	size_t lo = 0;
	size_t hi = sizeof(k_goguardian_cats) / sizeof(k_goguardian_cats[0]);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (k_goguardian_cats[mid].id == id) {
			return &k_goguardian_cats[mid];
		}
		if (k_goguardian_cats[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

const char *holt_fp_goguardian_cat_name(int id) {
	const holt_gg_cat_entry *e = gg_cat_find(id);
	return e ? e->name : "Unknown";
}

int holt_fp_goguardian_cat_default_blocked(int id) {
	const holt_gg_cat_entry *e = gg_cat_find(id);
	return e ? e->blocked : 0;
}

size_t holt_fp_goguardian_cat_count(void) {
	return sizeof(k_goguardian_cats) / sizeof(k_goguardian_cats[0]);
}

int holt_fp_goguardian_cat_at(size_t index, int *id_out, const char **name_out, int *blocked_out) {
	size_t n = holt_fp_goguardian_cat_count();
	if (index >= n) return -1;
	if (id_out) *id_out = k_goguardian_cats[index].id;
	if (name_out) *name_out = k_goguardian_cats[index].name;
	if (blocked_out) *blocked_out = k_goguardian_cats[index].blocked;
	return 0;
}

/* ---- Bounded JSON scanning helpers ------------------------------------------------------------ */

static const char *gg_skip_ws(const char *p, const char *end) {
	while (p < end && isspace((unsigned char)*p)) p++;
	return p;
}

/* Skip a JSON string starting at the opening '"' and return pointer past closing '"'. */
static const char *gg_skip_str(const char *p, const char *end) {
	if (p >= end || *p != '"') return p;
	p++;
	while (p < end) {
		if (*p == '\\' && p + 1 < end) {
			p += 2;
			continue;
		}
		if (*p == '"') return p + 1;
		p++;
	}
	return end;
}

/* Skip any JSON value (object, array, string, primitive) and return pointer past it. */
static const char *gg_skip_value(const char *p, const char *end) {
	p = gg_skip_ws(p, end);
	if (p >= end) return end;
	if (*p == '"') return gg_skip_str(p, end);
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 0;
		while (p < end) {
			if (*p == '"') {
				p = gg_skip_str(p, end);
				continue;
			}
			if (*p == open) depth++;
			else if (*p == close) {
				depth--;
				if (depth == 0) return p + 1;
			}
			p++;
		}
		return end;
	}
	while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) {
		p++;
	}
	return p;
}

/* Find the value pointer for a named key within [start, end), skipping string interiors. */
static const char *gg_find_key_in_range(const char *start, const char *end, const char *key) {
	size_t klen = strlen(key);
	const char *p = start;
	while (p < end) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *after = gg_skip_str(p, end);
			size_t slen = (after > s && after[-1] == '"') ? (size_t)(after - s - 1) : 0u;
			if (slen == klen && memcmp(s, key, klen) == 0) {
				const char *q = gg_skip_ws(after, end);
				if (q < end && *q == ':') {
					return gg_skip_ws(q + 1, end);
				}
			}
			p = after;
			continue;
		}
		p++;
	}
	return NULL;
}

static int gg_parse_int_at(const char *p, const char *end, int *val_out, const char **next_out) {
	p = gg_skip_ws(p, end);
	if (p >= end) return -1;
	int neg = 0;
	if (*p == '-') {
		neg = 1;
		p++;
	}
	if (p >= end || !isdigit((unsigned char)*p)) return -1;
	long v = 0;
	while (p < end && isdigit((unsigned char)*p)) {
		if (v < 100000000L) v = v * 10L + (*p - '0');
		p++;
	}
	if (val_out) *val_out = neg ? (int)(-v) : (int)v;
	if (next_out) *next_out = p;
	return 0;
}

static int gg_parse_str_at(const char *p, const char *end, char *out, size_t out_cap) {
	p = gg_skip_ws(p, end);
	if (p >= end || *p != '"' || !out || out_cap == 0) return -1;
	p++;
	size_t o = 0;
	while (p < end && *p != '"') {
		if (*p == '\\' && p + 1 < end) p++;
		if (o + 1u < out_cap) out[o++] = *p;
		p++;
	}
	if (p >= end || *p != '"') return -1;
	out[o] = '\0';
	return 0;
}

static int gg_ci_eq(const char *a, const char *b) {
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

/* Return 1 if key holds a non-empty JSON array within [start, end), 0 otherwise. */
static int gg_array_key_nonempty(const char *start, const char *end, const char *key) {
	const char *v = gg_find_key_in_range(start, end, key);
	if (!v || v >= end || *v != '[') return 0;
	v = gg_skip_ws(v + 1, end);
	return (v < end && *v != ']') ? 1 : 0;
}

static void gg_policy_add_blacklist(holt_gg_policy *pol, int cat_id) {
	if (!pol || pol->blacklist_count >= HOLT_GG_MAX_BLACKLIST_IDS) return;
	for (size_t i = 0; i < pol->blacklist_count; i++) {
		if (pol->blacklist_ids[i] == cat_id) return;
	}
	pol->blacklist_ids[pol->blacklist_count++] = cat_id;
}

/* ---- Policy parser ---------------------------------------------------------------------------- */

int holt_fp_goguardian_parse_policy(const char *body, size_t len, holt_gg_policy *out) {
	if (!body || len == 0 || !out) return -1;
	memset(out, 0, sizeof(*out));

	const char *end = body + len;
	const char *p = gg_skip_ws(body, end);
	if (p >= end || *p != '{') return -1;

	/* Require a "policy" object or "policyVersion" key so arbitrary JSON is rejected. */
	const char *pol_val = gg_find_key_in_range(body, end, "policy");
	const char *ver_val = gg_find_key_in_range(body, end, "policyVersion");
	if (!pol_val && !ver_val) return -1;

	out->policy_version = 0;
	if (ver_val) {
		int pv = 0;
		if (gg_parse_int_at(ver_val, end, &pv, NULL) == 0) {
			out->policy_version = pv;
		}
	}

	const char *pol_start = body;
	const char *pol_end = end;
	if (pol_val && *pol_val == '{') {
		pol_start = pol_val;
		pol_end = gg_skip_value(pol_val, end);
	}

	int any_filters = 0;
	static const char *const filter_keys[] = {
		"siteCategoryFilters",
		"siteFilters",
		"youTubeFilters",
		"youTubeChannelFilters",
		"youTubeKeywordFilters",
		"youTubeCategoryFilters",
		"appFilters",
	};
	for (size_t i = 0; i < sizeof(filter_keys) / sizeof(filter_keys[0]); i++) {
		if (gg_array_key_nonempty(pol_start, pol_end, filter_keys[i])) {
			any_filters = 1;
			break;
		}
	}

	/* Dead districts (like Texarkana) return policyVersion == -1 with every filter list empty. */
	if (out->policy_version == -1 && !any_filters) {
		out->is_dead = 1;
		return 0;
	}

	const char *scf = gg_find_key_in_range(pol_start, pol_end, "siteCategoryFilters");
	if (scf && scf < pol_end && *scf == '[') {
		const char *arr_end = gg_skip_value(scf, pol_end);
		const char *cur = scf + 1;
		while (cur < arr_end) {
			cur = gg_skip_ws(cur, arr_end);
			if (cur >= arr_end || *cur == ']') break;
			if (*cur == ',') {
				cur++;
				continue;
			}
			if (*cur != '{') {
				cur = gg_skip_value(cur, arr_end);
				continue;
			}
			const char *obj_end = gg_skip_value(cur, arr_end);
			const char *cid_val = gg_find_key_in_range(cur, obj_end, "categoryId");
			const char *ft_val = gg_find_key_in_range(cur, obj_end, "filterType");
			int cid = -1;
			char ftype[32] = { 0 };
			if (cid_val && ft_val &&
			    gg_parse_int_at(cid_val, obj_end, &cid, NULL) == 0 &&
			    gg_parse_str_at(ft_val, obj_end, ftype, sizeof(ftype)) == 0 &&
			    gg_ci_eq(ftype, "blacklist")) {
				gg_policy_add_blacklist(out, cid);
			}
			cur = obj_end;
		}
	}

	return 0;
}

int holt_fp_goguardian_policy_blocks_cat(const holt_gg_policy *policy, int cat_id) {
	if (policy) {
		for (size_t i = 0; i < policy->blacklist_count; i++) {
			if (policy->blacklist_ids[i] == cat_id) return 1;
		}
	}
	return holt_fp_goguardian_cat_default_blocked(cat_id);
}

/* ---- Panther categories parser ---------------------------------------------------------------- */

int holt_fp_goguardian_parse_panther_ids(const char *body, size_t len, int *ids_out,
                                         size_t ids_cap, size_t *count_out) {
	if (count_out) *count_out = 0;
	if (!body || len == 0 || !ids_out || ids_cap == 0) return -1;

	const char *end = body + len;
	const char *cats_arr = gg_find_key_in_range(body, end, "categories");
	if (!cats_arr || cats_arr >= end || *cats_arr != '[') return -1;

	const char *arr_end = gg_skip_value(cats_arr, end);
	const char *cur = cats_arr + 1;
	size_t count = 0;

	while (cur < arr_end) {
		cur = gg_skip_ws(cur, arr_end);
		if (cur >= arr_end || *cur == ']') break;
		if (*cur == ',') {
			cur++;
			continue;
		}
		if (*cur == '{') {
			const char *obj_end = gg_skip_value(cur, arr_end);
			/* Reject Panther's bogus empty-url response: {"categories":[{"url":"","cats":[75,83]}]}. */
			const char *url_val = gg_find_key_in_range(cur, obj_end, "url");
			if (url_val && url_val < obj_end) {
				char url_str[16] = { 0 };
				if (gg_parse_str_at(url_val, obj_end, url_str, sizeof(url_str)) == 0 &&
				    url_str[0] == '\0') {
					return -1;
				}
			}
			const char *inner = gg_find_key_in_range(cur, obj_end, "cats");
			if (inner && inner < obj_end && *inner == '[') {
				const char *inner_end = gg_skip_value(inner, obj_end);
				const char *ic = inner + 1;
				while (ic < inner_end) {
					ic = gg_skip_ws(ic, inner_end);
					if (ic >= inner_end || *ic == ']') break;
					if (*ic == ',') {
						ic++;
						continue;
					}
					int cid = 0;
					const char *after = NULL;
					if (gg_parse_int_at(ic, inner_end, &cid, &after) == 0) {
						if (count < ids_cap) ids_out[count++] = cid;
						ic = after;
					} else {
						ic = gg_skip_value(ic, inner_end);
					}
				}
			}
			cur = obj_end;
		} else {
			/* Bare integer array fallback (e.g. {"categories":[2,22]}). */
			int cid = 0;
			const char *after = NULL;
			if (gg_parse_int_at(cur, arr_end, &cid, &after) == 0) {
				if (count < ids_cap) ids_out[count++] = cid;
				cur = after;
			} else {
				return -1;
			}
		}
	}

	if (count == 0) return -1;
	if (count_out) *count_out = count;
	return 0;
}

int holt_fp_goguardian_eval_panther(const char *body, size_t len, const holt_gg_policy *policy,
                                    holt_filter_result *out) {
	if (!out) return -1;

	if (policy && policy->is_dead) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian dead district policy");
		return -1;
	}

	int ids[HOLT_GG_MAX_PARSED_CATS];
	size_t count = 0;
	if (holt_fp_goguardian_parse_panther_ids(body, len, ids, HOLT_GG_MAX_PARSED_CATS, &count) != 0 ||
	    count == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian empty categories (dead district)");
		return -1;
	}

	for (size_t i = 0; i < count; i++) {
		if (holt_fp_goguardian_policy_blocks_cat(policy, ids[i])) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s",
			         holt_fp_goguardian_cat_name(ids[i]));
			return 0;
		}
	}

	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "%s", holt_fp_goguardian_cat_name(ids[0]));
	return 0;
}

/* ---- Per-district token and policy cache ------------------------------------------------------ */

#define GG_CACHE_SLOTS 8u
#define GG_USER_AGENT  "Mozilla/5.0 Chrome/131.0.0.0"

typedef struct gg_district_cache_slot {
	int used;
	char key[160];       /* orgRand or raw token */
	char token[160];     /* compRandUuid */
	char ver[64];
	uint64_t expires_ms;
	int policy_loaded;
	holt_gg_policy policy;
} gg_district_cache_slot;

static pthread_mutex_t g_gg_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static gg_district_cache_slot g_gg_cache[GG_CACHE_SLOTS];

void holt_fp_goguardian_cache_clear(void) {
	pthread_mutex_lock(&g_gg_cache_mu);
	memset(g_gg_cache, 0, sizeof(g_gg_cache));
	pthread_mutex_unlock(&g_gg_cache_mu);
}

#ifdef HOLT_HAVE_CURL

static uint64_t gg_mono_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int gg_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static int gg_is_safe_token(const char *s) {
	if (!s || !s[0]) return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x21u || c > 0x7Eu || c == '"' || c == '\\') return 0;
	}
	return 1;
}

static int gg_url_encode_query(const char *in, char *out, size_t out_cap) {
	if (!in || !out || out_cap == 0) return -1;
	static const char hex[] = "0123456789ABCDEF";
	size_t o = 0;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		if (isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '~') {
			if (o + 1u >= out_cap) return -1;
			out[o++] = (char)*p;
		} else {
			if (o + 3u >= out_cap) return -1;
			out[o++] = '%';
			out[o++] = hex[(*p >> 4) & 0x0Fu];
			out[o++] = hex[*p & 0x0Fu];
		}
	}
	out[o] = '\0';
	return 0;
}

typedef struct gg_curl_buf {
	char *data;
	size_t len;
	size_t cap;
	int truncated;
} gg_curl_buf;

static size_t gg_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	gg_curl_buf *b = (gg_curl_buf *)ud;
	size_t total = size * nmemb;
	if (!b || !b->data || b->cap == 0) return 0;
	size_t avail = (b->len < b->cap - 1u) ? (b->cap - 1u - b->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(b->data + b->len, ptr, copy);
		b->len += copy;
		b->data[b->len] = '\0';
	}
	if (copy < total) {
		b->truncated = 1;
		return 0;
	}
	return total;
}

static int gg_http_request(const char *url, const char *post_body, const char *auth_tok,
                           const char *ver, long timeout_ms, char *out, size_t out_cap,
                           long *status_out) {
	if (!url || !out || out_cap < 2u) return -1;
	out[0] = '\0';
	if (status_out) *status_out = 0;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	if (post_body) {
		hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	}
	char h_auth[256];
	if (auth_tok && auth_tok[0]) {
		snprintf(h_auth, sizeof(h_auth), "authorization: %s", auth_tok);
		hdrs = curl_slist_append(hdrs, h_auth);
	}
	char h_ver[96];
	snprintf(h_ver, sizeof(h_ver), "extensionversion: %s",
	         (ver && ver[0]) ? ver : HOLT_GG_FALLBACK_VER);
	hdrs = curl_slist_append(hdrs, h_ver);

	gg_curl_buf rb = { .data = out, .len = 0, .cap = out_cap, .truncated = 0 };

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, GG_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, gg_curl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
	if (post_body) {
		curl_easy_setopt(curl, CURLOPT_POST, 1L);
		curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body);
	}

	CURLcode res = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	if (status_out) *status_out = status;

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (res != CURLE_OK || rb.truncated || status < 200 || status >= 300 || rb.len == 0) {
		return -1;
	}
	return 0;
}

static int gg_register_org_rand(const char *org_rand, char *tok_out, size_t tok_cap,
                                const char *ver) {
	if (!gg_is_safe_token(org_rand)) return -1;
	char req_body[128];
	int bn = snprintf(req_body, sizeof(req_body), "{\"orgRands\":[\"%s\"]}", org_rand);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	char resp[8192];
	long status = 0;
	if (gg_http_request("https://extapi.goguardian.com/api/v1/ext/register", req_body, NULL, ver,
	                    3500L, resp, sizeof(resp), &status) != 0) {
		return -1;
	}

	const char *end = resp + strlen(resp);
	const char *v = gg_find_key_in_range(resp, end, "compRandUuid");
	if (!v || gg_parse_str_at(v, end, tok_out, tok_cap) != 0 || !tok_out[0]) {
		return -1;
	}
	return 0;
}

static int gg_fetch_policy(const char *token, const char *ver, holt_gg_policy *pol_out) {
	char *buf = (char *)malloc(HOLT_GG_POLICY_MAX_CAP);
	if (!buf) return -1;

	long status = 0;
	int rc = gg_http_request("https://snat.goguardian.com/api/v1/ext/policy", NULL, token, ver,
	                         4000L, buf, HOLT_GG_POLICY_MAX_CAP, &status);
	if (rc == 0) {
		rc = holt_fp_goguardian_parse_policy(buf, strlen(buf), pol_out);
	}
	free(buf);
	return rc;
}

static int gg_cache_lookup(const char *key, uint64_t now, char *tok_out, size_t tok_cap,
                           char *ver_out, size_t ver_cap, int *pol_loaded_out,
                           holt_gg_policy *pol_out) {
	int hit = 0;
	pthread_mutex_lock(&g_gg_cache_mu);
	for (size_t i = 0; i < GG_CACHE_SLOTS; i++) {
		if (g_gg_cache[i].used && strcmp(g_gg_cache[i].key, key) == 0 &&
		    now < g_gg_cache[i].expires_ms) {
			if (tok_out && tok_cap > 0) snprintf(tok_out, tok_cap, "%s", g_gg_cache[i].token);
			if (ver_out && ver_cap > 0) snprintf(ver_out, ver_cap, "%s", g_gg_cache[i].ver);
			if (pol_loaded_out) *pol_loaded_out = g_gg_cache[i].policy_loaded;
			if (pol_out && g_gg_cache[i].policy_loaded) *pol_out = g_gg_cache[i].policy;
			hit = 1;
			break;
		}
	}
	pthread_mutex_unlock(&g_gg_cache_mu);
	return hit;
}

static void gg_cache_store(const char *key, const char *token, const char *ver,
                           uint64_t expires_ms, int policy_loaded, const holt_gg_policy *pol) {
	pthread_mutex_lock(&g_gg_cache_mu);
	size_t slot = GG_CACHE_SLOTS;
	for (size_t i = 0; i < GG_CACHE_SLOTS; i++) {
		if (g_gg_cache[i].used && strcmp(g_gg_cache[i].key, key) == 0) {
			slot = i;
			break;
		}
	}
	if (slot == GG_CACHE_SLOTS) {
		for (size_t i = 0; i < GG_CACHE_SLOTS; i++) {
			if (!g_gg_cache[i].used) {
				slot = i;
				break;
			}
		}
	}
	if (slot == GG_CACHE_SLOTS) {
		/* Evict the earliest-expiring entry when all slots are occupied. */
		slot = 0;
		for (size_t i = 1; i < GG_CACHE_SLOTS; i++) {
			if (g_gg_cache[i].expires_ms < g_gg_cache[slot].expires_ms) slot = i;
		}
	}
	g_gg_cache[slot].used = 1;
	snprintf(g_gg_cache[slot].key, sizeof(g_gg_cache[slot].key), "%s", key);
	snprintf(g_gg_cache[slot].token, sizeof(g_gg_cache[slot].token), "%s", token ? token : "");
	snprintf(g_gg_cache[slot].ver, sizeof(g_gg_cache[slot].ver), "%s",
	         (ver && ver[0]) ? ver : HOLT_GG_FALLBACK_VER);
	g_gg_cache[slot].expires_ms = expires_ms;
	g_gg_cache[slot].policy_loaded = policy_loaded;
	if (policy_loaded && pol) {
		g_gg_cache[slot].policy = *pol;
	} else {
		memset(&g_gg_cache[slot].policy, 0, sizeof(g_gg_cache[slot].policy));
	}
	pthread_mutex_unlock(&g_gg_cache_mu);
}

static void gg_cache_invalidate(const char *key) {
	pthread_mutex_lock(&g_gg_cache_mu);
	for (size_t i = 0; i < GG_CACHE_SLOTS; i++) {
		if (g_gg_cache[i].used && strcmp(g_gg_cache[i].key, key) == 0) {
			g_gg_cache[i].expires_ms = 0;
			break;
		}
	}
	pthread_mutex_unlock(&g_gg_cache_mu);
}

static int gg_query_panther_and_eval(const char *token, const char *ver, const char *host,
                                     const holt_gg_policy *pol, const char *source_name,
                                     holt_filter_result *out, long *http_status_out) {
	char enc[512];
	if (gg_url_encode_query(host, enc, sizeof(enc)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian URL encode failed");
		return -1;
	}

	char url[768];
	int un = snprintf(url, sizeof(url),
	                  "https://panther.goguardian.com/api/v1/ext/fullurl/categories?url=%s",
	                  enc);
	if (un <= 0 || (size_t)un >= sizeof(url)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian URL too long");
		return -1;
	}

	char resp[4096];
	long status = 0;
	if (gg_http_request(url, NULL, token, ver, 4000L, resp, sizeof(resp), &status) != 0) {
		if (http_status_out) *http_status_out = status;
		out->verdict = HOLT_VERDICT_ERROR;
		if (status > 0) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: GoGuardian panther HTTP %ld", status);
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: GoGuardian panther lookup failed");
		}
		return -1;
	}
	if (http_status_out) *http_status_out = status;

	if (holt_fp_goguardian_eval_panther(resp, strlen(resp), pol, out) != 0) {
		return -1;
	}
	if (source_name && source_name[0]) {
		snprintf(out->source, sizeof(out->source), "%s", source_name);
	}
	return 0;
}

static int gg_probe_liveness(const char *token, const char *ver) {
	/* Known-category liveness probe: a live district must return category 2
	 * (Pornography) for porn.com; dead districts return {"categories":[]}. */
	char resp[1024];
	long status = 0;
	if (gg_http_request("https://panther.goguardian.com/api/v1/ext/fullurl/categories?url=porn.com",
	                    NULL, token, ver, 3000L, resp, sizeof(resp), &status) != 0) {
		return -1;
	}
	int ids[HOLT_GG_MAX_PARSED_CATS];
	size_t count = 0;
	if (holt_fp_goguardian_parse_panther_ids(resp, strlen(resp), ids, HOLT_GG_MAX_PARSED_CATS,
	                                         &count) != 0 ||
	    count == 0) {
		return 0; /* Empty categories on porn.com -> dead district. */
	}
	for (size_t i = 0; i < count; i++) {
		if (ids[i] == 2) return 1;
	}
	return 1;
}

int holt_fp_goguardian_check_with_token(const char *token, const char *ver, const char *host,
                                        const char *source_name, holt_filter_result *out) {
	if (!out) return -1;
	if (!token || !token[0] || !gg_is_safe_token(token) || !gg_is_safe_host(host)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian invalid token or host");
		return -1;
	}

	const char *use_ver = (ver && ver[0]) ? ver : HOLT_GG_FALLBACK_VER;
	uint64_t now = gg_mono_ms();
	holt_gg_policy pol;
	memset(&pol, 0, sizeof(pol));
	int pol_loaded = 0;

	if (!gg_cache_lookup(token, now, NULL, 0, NULL, 0, &pol_loaded, &pol)) {
		if (gg_fetch_policy(token, use_ver, &pol) == 0) {
			pol_loaded = 1;
		}
		if (!pol_loaded || !pol.is_dead) {
			int live = gg_probe_liveness(token, use_ver);
			if (live == 0) {
				pol.is_dead = 1;
				pol_loaded = 1;
			}
		}
		if (pol_loaded) {
			gg_cache_store(token, token, use_ver, now + HOLT_GG_CACHE_TTL_MS, 1, &pol);
		}
	}

	if (pol_loaded && pol.is_dead) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian dead district policy");
		return -1;
	}

	long status = 0;
	int rc = gg_query_panther_and_eval(token, use_ver, host, pol_loaded ? &pol : NULL,
	                                   source_name, out, &status);
	if (rc != 0 && (status == 401 || status == 403)) {
		gg_cache_invalidate(token);
	}
	return rc;
}

int holt_fp_goguardian_check_district(const char *org_rand, const char *source_name,
                                      const char *host, holt_filter_result *out) {
	if (!out) return -1;
	if (!org_rand || !org_rand[0] || !gg_is_safe_token(org_rand) || !gg_is_safe_host(host)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian invalid district orgRand or host");
		return -1;
	}

	uint64_t now = gg_mono_ms();
	char tok[160] = { 0 };
	char ver[64] = HOLT_GG_FALLBACK_VER;
	holt_gg_policy pol;
	memset(&pol, 0, sizeof(pol));
	int pol_loaded = 0;

	if (!gg_cache_lookup(org_rand, now, tok, sizeof(tok), ver, sizeof(ver), &pol_loaded, &pol) ||
	    !tok[0]) {
		if (gg_register_org_rand(org_rand, tok, sizeof(tok), ver) != 0) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category),
			         "Probe error: GoGuardian district register failed");
			return -1;
		}
		if (gg_fetch_policy(tok, ver, &pol) == 0) {
			pol_loaded = 1;
		}
		if (!pol_loaded || !pol.is_dead) {
			int live = gg_probe_liveness(tok, ver);
			if (live == 0) {
				pol.is_dead = 1;
				pol_loaded = 1;
			}
		}
		gg_cache_store(org_rand, tok, ver,
		               now + (pol_loaded ? HOLT_GG_CACHE_TTL_MS : HOLT_GG_RETRY_BACKOFF_MS),
		               pol_loaded, pol_loaded ? &pol : NULL);
	}

	if (pol_loaded && pol.is_dead) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian dead district policy");
		return -1;
	}

	long status = 0;
	int rc = gg_query_panther_and_eval(tok, ver, host, pol_loaded ? &pol : NULL,
	                                   source_name, out, &status);
	if (rc != 0 && (status == 401 || status == 403)) {
		gg_cache_invalidate(org_rand);
	}
	return rc;
}

#else

int holt_fp_goguardian_check_with_token(const char *token, const char *ver, const char *host,
                                        const char *source_name, holt_filter_result *out) {
	(void)token;
	(void)ver;
	(void)host;
	(void)source_name;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian probe needs libcurl");
	}
	return -1;
}

int holt_fp_goguardian_check_district(const char *org_rand, const char *source_name,
                                      const char *host, holt_filter_result *out) {
	(void)org_rand;
	(void)source_name;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian probe needs libcurl");
	}
	return -1;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_goguardian2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *org_rand = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND2");
	if (!org_rand || !org_rand[0]) org_rand = HOLT_GG_ORGRAND_ALBUQUERQUE;
	return holt_fp_goguardian_check_district(org_rand, "goguardian-panther-b", host, out);
}

int holt_fp_goguardian3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *org_rand = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND3");
	if (!org_rand || !org_rand[0]) org_rand = HOLT_GG_ORGRAND_BOERNE;
	return holt_fp_goguardian_check_district(org_rand, "goguardian-panther-c", host, out);
}

int holt_fp_goguardian4_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *org_rand = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND4");
	if (!org_rand || !org_rand[0]) org_rand = HOLT_GG_ORGRAND_MILWAUKEE;
	return holt_fp_goguardian_check_district(org_rand, "goguardian-panther-d", host, out);
}

int holt_fp_goguardian5_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *org_rand = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND5");
	if (!org_rand || !org_rand[0]) org_rand = HOLT_GG_ORGRAND_EXPLORE;
	return holt_fp_goguardian_check_district(org_rand, "goguardian-panther-e", host, out);
}

int holt_fp_goguardian6_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *org_rand = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND6");
	if (!org_rand || !org_rand[0]) org_rand = HOLT_GG_ORGRAND_HOOVER;
	return holt_fp_goguardian_check_district(org_rand, "goguardian-panther-f", host, out);
}
