/*
 * src/c/filter_probe_gaggle_rules.c - Gaggle offline Chrome MV3 declarativeNetRequest
 * category ruleset probe.
 */
#include "filter_probe_gaggle_rules.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int host_matches_domain(const char *host_lower, size_t hlen, const char *dom, size_t dlen) {
	if (dlen == 0 || dlen > hlen) return 0;
	if (dlen == hlen) return memcmp(host_lower, dom, dlen) == 0;
	return host_lower[hlen - dlen - 1u] == '.' &&
	       memcmp(host_lower + hlen - dlen, dom, dlen) == 0;
}

int holt_fp_gaggle_rules_match_json(const char *json, size_t len, const char *host) {
	if (!json || len == 0 || !host || !host[0]) return 0;
	char hlow[256];
	size_t hlen = 0;
	for (const char *p = host; *p && hlen + 1u < sizeof(hlow); p++) {
		hlow[hlen++] = (char)tolower((unsigned char)*p);
	}
	hlow[hlen] = '\0';

	const char *p = json;
	const char *end = json + len;
	while (p < end) {
		const char *u = strstr(p, "\"urlFilter\"");
		if (!u || u >= end) break;
		u += 11;
		while (u < end && *u != '"' && *u != '\n') u++;
		if (u >= end || *u != '"') {
			p = u + 1;
			continue;
		}
		u++; /* opening quote */
		const char *q = memchr(u, '"', (size_t)(end - u));
		if (!q) break;
		size_t flen = (size_t)(q - u);
		if (flen >= 4u && u[0] == '|' && u[1] == '|') {
			const char *d = u + 2;
			const char *dend = q;
			while (d < dend && *dend != '^' && *dend != '/' && *dend != '$') {
				dend--;
			}
			const char *stop = d;
			while (stop < q && *stop != '^' && *stop != '/' && *stop != '$' && *stop != '*') {
				stop++;
			}
			size_t dlen = (size_t)(stop - d);
			if (dlen > 0 && dlen < 255u) {
				char dlow[256];
				for (size_t i = 0; i < dlen; i++) {
					dlow[i] = (char)tolower((unsigned char)d[i]);
				}
				dlow[dlen] = '\0';
				if (host_matches_domain(hlow, hlen, dlow, dlen)) {
					return 1;
				}
			}
		}
		p = q + 1;
	}
	return 0;
}

static char *read_rule_file(const char *path, size_t *len_out) {
	FILE *fp = fopen(path, "rb");
	if (!fp) return NULL;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 4L * 1024L * 1024L) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);
	char *buf = malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t got = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	buf[got] = '\0';
	if (len_out) *len_out = got;
	return buf;
}

int holt_fp_gaggle_rules_check_dir(const char *rules_dir, const char *host,
                                   holt_filter_result *out) {
	if (!rules_dir || !rules_dir[0] || !host || !host[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_GAGGLE_RULES_SOURCE);

	/* Allow / exclusion groups take precedence over category blocks. */
	static const char *const ALLOW_FILES[] = {
		"domain-groups/never_block.json",
		"domain-groups/learning_systems.json",
		"domain-groups/google.json",
		"domain-groups/microsoft.json",
	};
	int loaded_any = 0;
	for (size_t i = 0; i < sizeof(ALLOW_FILES) / sizeof(ALLOW_FILES[0]); i++) {
		char path[PATH_MAX];
		int n = snprintf(path, sizeof(path), "%s/%s", rules_dir, ALLOW_FILES[i]);
		if (n <= 0 || (size_t)n >= sizeof(path)) continue;
		size_t flen = 0;
		char *buf = read_rule_file(path, &flen);
		if (!buf) continue;
		loaded_any = 1;
		int hit = holt_fp_gaggle_rules_match_json(buf, flen, host);
		free(buf);
		if (hit) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Gaggle Allow Group");
			return 0;
		}
	}

	static const struct {
		const char *file;
		const char *label;
	} BLOCK_FILES[] = {
		{ "adult_content.json",   "Adult Content" },
		{ "gambling.json",        "Gambling" },
		{ "games.json",           "Games" },
		{ "social_media.json",    "Social Media" },
		{ "streaming.json",       "Streaming" },
		{ "online_shopping.json", "Online Shopping" },
		{ "ai_tools.json",        "AI Tools" },
		{ "penalty.json",         "Penalty / Restricted" },
	};
	for (size_t i = 0; i < sizeof(BLOCK_FILES) / sizeof(BLOCK_FILES[0]); i++) {
		char path[PATH_MAX];
		int n = snprintf(path, sizeof(path), "%s/%s", rules_dir, BLOCK_FILES[i].file);
		if (n <= 0 || (size_t)n >= sizeof(path)) continue;
		size_t flen = 0;
		char *buf = read_rule_file(path, &flen);
		if (!buf) continue;
		loaded_any = 1;
		int hit = holt_fp_gaggle_rules_match_json(buf, flen, host);
		free(buf);
		if (hit) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", BLOCK_FILES[i].label);
			return 0;
		}
	}

	if (!loaded_any) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Gaggle DNR rules not staged");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Not Listed");
	}
	return 0;
}

static const char *gaggle_rules_resolve_dir(void) {
	const char *dir = holt_cred_get("HOLT_GAGGLE_RULES_DIR");
	if (dir && dir[0]) return dir;
	return HOLT_GAGGLE_RULES_DEFAULT_DIR;
}

int holt_fp_gaggle_rules_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *dir = gaggle_rules_resolve_dir();
	if (!dir || !dir[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->source, sizeof(out->source), "%s", HOLT_GAGGLE_RULES_SOURCE);
		snprintf(out->category, sizeof(out->category), "Gaggle DNR rules not staged");
		return 0;
	}
	return holt_fp_gaggle_rules_check_dir(dir, host, out);
}

static int gaggle_rules_dir_has_files(const char *rules_dir) {
	if (!rules_dir || !rules_dir[0]) return 0;
	static const char *const CANDIDATES[] = {
		"domain-groups/never_block.json",
		"domain-groups/learning_systems.json",
		"domain-groups/google.json",
		"domain-groups/microsoft.json",
		"adult_content.json",
		"gambling.json",
		"games.json",
		"social_media.json",
		"streaming.json",
		"online_shopping.json",
		"ai_tools.json",
		"penalty.json",
	};
	for (size_t i = 0; i < sizeof(CANDIDATES) / sizeof(CANDIDATES[0]); i++) {
		char path[PATH_MAX];
		int n = snprintf(path, sizeof(path), "%s/%s", rules_dir, CANDIDATES[i]);
		if (n <= 0 || (size_t)n >= sizeof(path)) continue;
		struct stat st;
		if (stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
		    st.st_size <= 4L * 1024L * 1024L && access(path, R_OK) == 0) {
			return 1;
		}
	}
	return 0;
}

int holt_fp_gaggle_rules_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *dir = gaggle_rules_resolve_dir();
	if (!gaggle_rules_dir_has_files(dir)) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_GAGGLE_RULES_SOURCE,
		.auth = "none",
		.check = holt_fp_gaggle_rules_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_GAGGLE_RULES_SLUG, &ops, NULL);
}
