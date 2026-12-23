/*
 * src/c/filter_probe_gaggle_easylist.c - Gaggle bundled EasyList probe.
 */
#include "filter_probe_gaggle_easylist.h"
#include "holt/filter_creds.h"
#include "filter_feed_index.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int holt_fp_gaggle_easylist_valid_engine_header(const uint8_t *buf, size_t len) {
	if (!buf || len < 8u) return 0;
	/* @ghostery/adblocker FiltersEngine binary serialization magic starts with version byte 0x03 or 0x04. */
	return (buf[0] == 0x03u || buf[0] == 0x04u) && buf[2] == 0x00u && buf[3] == 0x00u;
}

static int host_eq_or_sub(const char *host, size_t hlen, const char *dom, size_t dlen) {
	if (dlen == 0 || dlen > hlen) return 0;
	if (dlen == hlen) return memcmp(host, dom, dlen) == 0;
	return host[hlen - dlen - 1u] == '.' && memcmp(host + hlen - dlen, dom, dlen) == 0;
}

int holt_fp_gaggle_easylist_match_buf(const char *buf, size_t len, const char *host,
                                      holt_filter_result *out) {
	if (!buf || !host || !host[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_GAGGLE_EASYLIST_SOURCE);

	char hlow[256];
	size_t hlen = 0;
	for (const char *p = host; *p && hlen + 1u < sizeof(hlow); p++) {
		hlow[hlen++] = (char)tolower((unsigned char)*p);
	}
	hlow[hlen] = '\0';

	const char *p = buf;
	const char *end = buf + len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
		while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == ' ' || p[l - 1] == '\t')) l--;
		if (l > 0 && p[0] != '!' && p[0] != '#' && p[0] != '[') {
			const char *s = p;
			size_t sl = l;
			if (sl >= 2u && s[0] == '|' && s[1] == '|') {
				s += 2u;
				sl -= 2u;
			}
			size_t dlen = 0;
			while (dlen < sl && s[dlen] != '^' && s[dlen] != '/' && s[dlen] != '$' && s[dlen] != '*') {
				dlen++;
			}
			if (dlen > 0 && dlen < 255u) {
				char dlow[256];
				for (size_t i = 0; i < dlen; i++) {
					dlow[i] = (char)tolower((unsigned char)s[i]);
				}
				dlow[dlen] = '\0';
				if (host_eq_or_sub(hlow, hlen, dlow, dlen)) {
					out->verdict = HOLT_VERDICT_BLOCK;
					snprintf(out->category, sizeof(out->category), "Ads / Trackers (EasyList)");
					return 0;
				}
			}
		}
		if (!nl) break;
		p = nl + 1;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Not Listed");
	return 0;
}

static const char *gaggle_easylist_resolve_path(void) {
	const char *fpath = holt_cred_get("HOLT_GAGGLE_EASYLIST_FILE");
	if (fpath && fpath[0]) return fpath;
	return HOLT_GAGGLE_EASYLIST_DEFAULT_PATH;
}

int holt_fp_gaggle_easylist_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_GAGGLE_EASYLIST_SOURCE);
	const char *fpath = gaggle_easylist_resolve_path();
	if (!fpath || !fpath[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Gaggle EasyList not staged");
		return 0;
	}
	size_t flen = strlen(fpath);
	if (flen > 4u && strcmp(fpath + flen - 4u, ".idx") == 0) {
		holt_feed_index set;
		if (holt_feed_index_load(fpath, &set) != 0) {
			out->verdict = HOLT_VERDICT_UNKNOWN;
			snprintf(out->category, sizeof(out->category), "Gaggle EasyList index unreadable");
			return 0;
		}
		int hit = holt_feed_index_contains(&set, host);
		holt_feed_index_free(&set);
		out->verdict = (hit == 1) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         (hit == 1) ? "Ads / Trackers (EasyList)" : "Not Listed");
		return 0;
	}

	FILE *fp = fopen(fpath, "rb");
	if (!fp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Gaggle EasyList file unreadable");
		return 0;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 16L * 1024L * 1024L) {
		fclose(fp);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Gaggle EasyList file empty");
		return 0;
	}
	rewind(fp);
	char *buf = malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	buf[got] = '\0';
	if (holt_fp_gaggle_easylist_valid_engine_header((const uint8_t *)buf, got)) {
		free(buf);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Gaggle EasyList engine.bin staged (export to .idx for lookup)");
		return 0;
	}
	int rc = holt_fp_gaggle_easylist_match_buf(buf, got, host, out);
	free(buf);
	return rc;
}

static int gaggle_easylist_file_usable(const char *fpath) {
	if (!fpath || !fpath[0]) return 0;
	struct stat st;
	if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > 16L * 1024L * 1024L || access(fpath, R_OK) != 0) {
		return 0;
	}
	FILE *fp = fopen(fpath, "rb");
	if (!fp) return 0;
	uint8_t hdr[8] = { 0 };
	size_t n = fread(hdr, 1, sizeof(hdr), fp);
	fclose(fp);
	if (n == 0) return 0;
	if (holt_fp_gaggle_easylist_valid_engine_header(hdr, n)) return 0;
	return 1;
}

int holt_fp_gaggle_easylist_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *fpath = gaggle_easylist_resolve_path();
	if (!gaggle_easylist_file_usable(fpath)) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_GAGGLE_EASYLIST_SOURCE,
		.auth = "none",
		.check = holt_fp_gaggle_easylist_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_GAGGLE_EASYLIST_SLUG, &ops, NULL);
}
