/*
 * src/c/filter_probe_ut1_toulouse.c - UT1 Toulouse offline blocklist feed probe.
 */
#include "filter_probe_ut1_toulouse.h"
#include "holt/filter_creds.h"
#include "filter_feed_index.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ut1_cat_entry {
	const char *slug;
	const char *display_name;
	int blocked;
} ut1_cat_entry;

static const ut1_cat_entry g_ut1_cats[] = {
	{ "adult",            "Adult Content",            1 },
	{ "agressif",         "Violence & Aggression",    1 },
	{ "aggressive",       "Violence & Aggression",    1 },
	{ "arjel",            "Gambling",                 1 },
	{ "associations_religieuses", "Religion",         0 },
	{ "astrology",        "Astrology",                0 },
	{ "audio-video",      "Streaming Media",          0 },
	{ "bank",             "Banking & Finance",        0 },
	{ "bitcoin",          "Cryptocurrency",           0 },
	{ "blog",             "Blogs & Personal Sites",   0 },
	{ "celebrity",        "Entertainment",            0 },
	{ "chat",             "Webmail & Chat",           0 },
	{ "child",            "Child Safe",               0 },
	{ "cleaning",         "Software & Security",      0 },
	{ "cooking",          "Food & Recipes",           0 },
	{ "cryptojacking",    "Cryptomining",             1 },
	{ "dangerous_material", "Dangerous Material",     1 },
	{ "dating",           "Dating & Personals",       1 },
	{ "ddos",             "DDoS & Stresser",          1 },
	{ "dialer",           "Malware & Dialers",        1 },
	{ "doh",              "DNS over HTTPS Bypass",    1 },
	{ "download",         "File Downloads",           0 },
	{ "drogue",           "Drugs",                    1 },
	{ "drugs",            "Drugs",                    1 },
	{ "educational_games","Educational Games",        0 },
	{ "filehosting",      "File Hosting",             0 },
	{ "financial",        "Economy & Finance",        0 },
	{ "forums",           "Message Boards & Forums",  0 },
	{ "gambling",         "Gambling",                 1 },
	{ "games",            "Games",                    1 },
	{ "hacking",          "Hacking & Cracking",       1 },
	{ "jobsearch",        "Jobs & Careers",           0 },
	{ "lingerie",         "Adult Lingerie",           1 },
	{ "liste_blanche",    "Allowlist",                0 },
	{ "liste_bu",         "Education",                0 },
	{ "malware",          "Malware",                  1 },
	{ "manga",            "Comics & Manga",           0 },
	{ "marketingware",    "Advertising & Trackers",   1 },
	{ "mixed_adult",      "Mixed Adult",              1 },
	{ "mobile-phone",     "Mobile Phones",            0 },
	{ "phishing",         "Phishing",                 1 },
	{ "porn",             "Adult Content",            1 },
	{ "press",            "News & Media",             0 },
	{ "proxy",            "Proxy & Filter Avoidance", 1 },
	{ "publicite",        "Advertising",              1 },
	{ "radio",            "Streaming Radio",          0 },
	{ "reaffected",       "Reassigned Domains",       1 },
	{ "redirector",       "Proxy & Redirector",       1 },
	{ "remote-control",   "Remote Access",            1 },
	{ "sect",             "Cults & Sects",            1 },
	{ "sexual_education", "Sexual Education",         0 },
	{ "shopping",         "Shopping",                 0 },
	{ "shortener",        "URL Shorteners",           0 },
	{ "social_networks",  "Social Networking",        0 },
	{ "special",          "Special Blocklist",        1 },
	{ "sports",           "Sports",                   0 },
	{ "stalkerware",      "Stalkerware & Spyware",    1 },
	{ "strict_redirector","Proxy & Redirector",       1 },
	{ "strong_redirector","Proxy & Redirector",       1 },
	{ "translation",      "Translation Sites",        0 },
	{ "tricheur",         "Academic Cheating",        1 },
	{ "update",           "Software Updates",         0 },
	{ "violence",         "Violence",                 1 },
	{ "vpn",              "VPN & Proxy Avoidance",    1 },
	{ "warez",            "Warez & Piracy",           1 },
	{ "weapons",          "Weapons",                  1 },
	{ "webmail",          "Webmail",                  0 },
};

static const char *strip_ut1_prefix(const char *slug) {
	if (!slug) return NULL;
	if (strncmp(slug, "ut1_", 4) == 0 || strncmp(slug, "ut1-", 4) == 0) {
		return slug + 4;
	}
	return slug;
}

static const ut1_cat_entry *find_ut1_cat(const char *slug) {
	const char *bare = strip_ut1_prefix(slug);
	if (!bare || !bare[0]) return NULL;
	char lower[64];
	size_t i = 0;
	for (; bare[i] && i + 1 < sizeof(lower); i++) {
		lower[i] = (char)tolower((unsigned char)bare[i]);
	}
	lower[i] = '\0';
	for (size_t j = 0; j < sizeof(g_ut1_cats) / sizeof(g_ut1_cats[0]); j++) {
		if (strcmp(g_ut1_cats[j].slug, lower) == 0) {
			return &g_ut1_cats[j];
		}
	}
	return NULL;
}

const char *holt_fp_ut1_toulouse_cat_name(const char *cat_slug) {
	const ut1_cat_entry *e = find_ut1_cat(cat_slug);
	return e ? e->display_name : NULL;
}

int holt_fp_ut1_toulouse_is_blocked_cat(const char *cat_slug) {
	const ut1_cat_entry *e = find_ut1_cat(cat_slug);
	return e ? e->blocked : 1;
}

static int is_ut1_idx_name(const char *name) {
	if (!name) return 0;
	size_t len = strlen(name);
	if (len <= 8u || strcmp(name + len - 4u, ".idx") != 0) return 0;
	return (strncmp(name, "ut1_", 4u) == 0 || strncmp(name, "ut1-", 4u) == 0);
}

int holt_fp_ut1_toulouse_check_dir(const char *dir, const char *host, holt_filter_result *out) {
	if (!dir || !dir[0] || !host || !host[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_UT1_TOULOUSE_SOURCE);

	DIR *dp = opendir(dir);
	if (!dp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "UT1 feed directory unavailable");
		return 0;
	}

	int scanned = 0;
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (!is_ut1_idx_name(de->d_name)) continue;
		char full[PATH_MAX];
		int n = snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(full)) continue;

		holt_feed_index set;
		if (holt_feed_index_load(full, &set) != 0) continue;
		scanned++;
		int hit = holt_feed_index_contains(&set, host);
		char fid[64];
		snprintf(fid, sizeof(fid), "%s", set.feed_id);
		holt_feed_index_free(&set);

		if (hit == 1) {
			closedir(dp);
			const char *name = holt_fp_ut1_toulouse_cat_name(fid);
			int blocked = holt_fp_ut1_toulouse_is_blocked_cat(fid);
			out->verdict = blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
			if (name) {
				snprintf(out->category, sizeof(out->category), "UT1: %s", name);
			} else {
				const char *bare = strip_ut1_prefix(fid);
				snprintf(out->category, sizeof(out->category), "UT1: %s",
				         (bare && bare[0]) ? bare : "Listed");
			}
			return 0;
		}
	}
	closedir(dp);

	if (scanned == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "UT1 feed not indexed");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Not Listed");
	}
	return 0;
}

int holt_fp_ut1_toulouse_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *dir = holt_cred_get("HOLT_UT1_FEED_DIR");
	if (!dir || !dir[0]) dir = holt_cred_get(HOLT_FEED_INDEX_ENV_DIR);
	if (!dir || !dir[0]) dir = HOLT_FEED_INDEX_DEFAULT_DIR;
	return holt_fp_ut1_toulouse_check_dir(dir, host, out);
}

static int ut1_dir_has_indexes(const char *dir) {
	if (!dir || !dir[0]) return 0;
	DIR *dp = opendir(dir);
	if (!dp) return 0;
	int found = 0;
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (!is_ut1_idx_name(de->d_name)) continue;
		char full[PATH_MAX];
		int n = snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(full)) continue;
		holt_feed_index set;
		if (holt_feed_index_load(full, &set) == 0) {
			holt_feed_index_free(&set);
			found = 1;
			break;
		}
	}
	closedir(dp);
	return found;
}

int holt_fp_ut1_toulouse_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *dir = holt_cred_get("HOLT_UT1_FEED_DIR");
	if (!dir || !dir[0]) dir = holt_cred_get(HOLT_FEED_INDEX_ENV_DIR);
	if (!dir || !dir[0]) dir = HOLT_FEED_INDEX_DEFAULT_DIR;
	if (!ut1_dir_has_indexes(dir)) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_UT1_TOULOUSE_SOURCE,
		.auth = "none",
		.check = holt_fp_ut1_toulouse_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_UT1_TOULOUSE_SLUG, &ops, NULL);
}
