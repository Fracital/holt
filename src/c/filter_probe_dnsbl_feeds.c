/*
 * src/c/filter_probe_dnsbl_feeds.c - District open-source DNSBL feed probe
 * (StevenBlack hosts, OISD, Hagezi) backed by filter_feed_index.c.
 */
#include "filter_probe_dnsbl_feeds.h"
#include "holt/filter_creds.h"
#include "filter_feed_index.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int starts_with_ci(const char *s, const char *prefix) {
	if (!s || !prefix) return 0;
	while (*prefix) {
		if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
		s++;
		prefix++;
	}
	return 1;
}

static int contains_ci(const char *hay, const char *needle) {
	if (!hay || !needle || !needle[0]) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

const char *holt_fp_dnsbl_feeds_cat_name(const char *feed_id) {
	if (!feed_id || !feed_id[0]) return NULL;
	if (starts_with_ci(feed_id, "stevenblack")) {
		if (contains_ci(feed_id, "porn"))     return "StevenBlack: Adult Content";
		if (contains_ci(feed_id, "gambling")) return "StevenBlack: Gambling";
		if (contains_ci(feed_id, "fakenews")) return "StevenBlack: Misinformation";
		if (contains_ci(feed_id, "social"))   return "StevenBlack: Social Media";
		return "StevenBlack: Adware & Malware";
	}
	if (starts_with_ci(feed_id, "oisd")) {
		if (contains_ci(feed_id, "nsfw"))  return "OISD: Adult Content";
		if (contains_ci(feed_id, "small")) return "OISD Small: Adware & Malware";
		return "OISD: Adware & Malware";
	}
	if (starts_with_ci(feed_id, "hagezi")) {
		if (contains_ci(feed_id, "tif"))      return "Hagezi: Threat Intelligence";
		if (contains_ci(feed_id, "gambling")) return "Hagezi: Gambling";
		if (contains_ci(feed_id, "nsfw") || contains_ci(feed_id, "porn")) {
			return "Hagezi: Adult Content";
		}
		if (contains_ci(feed_id, "doh") || contains_ci(feed_id, "bypass")) {
			return "Hagezi: DoH / VPN Bypass";
		}
		if (contains_ci(feed_id, "pro-plus") || contains_ci(feed_id, "pro.plus")) {
			return "Hagezi Pro Plus: Adware & Trackers";
		}
		if (contains_ci(feed_id, "pro"))      return "Hagezi Pro: Adware & Trackers";
		if (contains_ci(feed_id, "ultimate")) return "Hagezi Ultimate: Adware & Trackers";
		if (contains_ci(feed_id, "multi"))    return "Hagezi Multi: Adware & Trackers";
		return "Hagezi: Adware & Trackers";
	}
	return NULL;
}

static int is_dnsbl_idx_name(const char *name) {
	if (!name) return 0;
	size_t len = strlen(name);
	if (len <= 4u || strcmp(name + len - 4u, ".idx") != 0) return 0;
	return starts_with_ci(name, "stevenblack") ||
	       starts_with_ci(name, "oisd") ||
	       starts_with_ci(name, "hagezi");
}

int holt_fp_dnsbl_feeds_check_dir(const char *dir, const char *host, holt_filter_result *out) {
	if (!dir || !dir[0] || !host || !host[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_DNSBL_FEEDS_SOURCE);

	DIR *dp = opendir(dir);
	if (!dp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "DNSBL feed directory unavailable");
		return 0;
	}

	int scanned = 0;
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (!is_dnsbl_idx_name(de->d_name)) continue;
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
			const char *label = holt_fp_dnsbl_feeds_cat_name(fid);
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s",
			         label ? label : "DNSBL Blocked");
			return 0;
		}
	}
	closedir(dp);

	if (scanned == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "DNSBL feeds not indexed");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Not Listed");
	}
	return 0;
}

int holt_fp_dnsbl_feeds_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *dir = holt_cred_get("HOLT_DNSBL_FEED_DIR");
	if (!dir || !dir[0]) dir = holt_cred_get(HOLT_FEED_INDEX_ENV_DIR);
	if (!dir || !dir[0]) dir = HOLT_FEED_INDEX_DEFAULT_DIR;
	return holt_fp_dnsbl_feeds_check_dir(dir, host, out);
}

static int dnsbl_dir_has_indexes(const char *dir) {
	if (!dir || !dir[0]) return 0;
	DIR *dp = opendir(dir);
	if (!dp) return 0;
	int found = 0;
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (!is_dnsbl_idx_name(de->d_name)) continue;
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

int holt_fp_dnsbl_feeds_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *dir = holt_cred_get("HOLT_DNSBL_FEED_DIR");
	if (!dir || !dir[0]) dir = holt_cred_get(HOLT_FEED_INDEX_ENV_DIR);
	if (!dir || !dir[0]) dir = HOLT_FEED_INDEX_DEFAULT_DIR;
	if (!dnsbl_dir_has_indexes(dir)) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_DNSBL_FEEDS_SOURCE,
		.auth = "none",
		.check = holt_fp_dnsbl_feeds_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DNSBL_FEEDS_SLUG, &ops, NULL);
}
