/*
 * src/c/filter_probe_smoothwall_iwf_ctiru.c - Smoothwall extended offline lists
 * (IWF cat 171 Child Abuse, CTIRU cat 207 Terrorism, and 24 categorydata.json IDs).
 */
#include "filter_probe_smoothwall_iwf_ctiru.h"
#include "holt/filter_creds.h"
#include "filter_probe_securly_non_cipa.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const char *holt_fp_smoothwall_cat_name(int cat_id) {
	switch (cat_id) {
	case 6:    return "Violence";
	case 9:    return "Drugs";
	case 11:   return "Adult Mixed Content";
	case 13:   return "Gambling";
	case 19:   return "Video Games";
	case 23:   return "Academic Dishonesty";
	case 26:   return "Nudity";
	case 35:   return "Intolerance";
	case 39:   return "Pornography";
	case 41:   return "Sexuality";
	case 111:  return "Gore";
	case 114:  return "Alcohol and Tobacco";
	case 171:  return "Child Abuse";
	case 181:  return "Weapons";
	case 182:  return "Hunting and Sporting";
	case 194:  return "Intimate Apparel and Swimwear";
	case 207:  return "Terrorism";
	case 214:  return "Self Harm";
	case 223:  return "Abortions";
	case 227:  return "Criminal Activity";
	case 231:  return "Fireworks";
	case 528:  return "Inappropriate/Vulgar Search Terms";
	case 747:  return "Marijuana";
	case 1536: return "Unsafe AI Tools";
	default:   return NULL;
	}
}

int holt_fp_smoothwall_json_contains_sha1(const char *buf, size_t len, const char sha1_hex[41]) {
	if (!buf || len < 40u || !sha1_hex) return 0;
	const char *p = buf;
	const char *end = buf + len;
	while (p + 40 <= end) {
		const char *hit = memchr(p, sha1_hex[0], (size_t)(end - p - 39));
		if (!hit) return 0;
		if (memcmp(hit, sha1_hex, 40u) == 0) {
			return 1;
		}
		p = hit + 1;
	}
	return 0;
}

int holt_fp_smoothwall_is_removetag(const char *buf, size_t len, const char *host, int cat_id) {
	if (!buf || len == 0 || !host || !host[0] || cat_id <= 0) return 0;
	/* Smoothwall reverses the host string with trailing dot: "canada.ca" -> "ac.adanac." */
	size_t hlen = strlen(host);
	if (hlen >= 250u) return 0;
	char rev[256];
	for (size_t i = 0; i < hlen; i++) {
		char c = host[hlen - 1u - i];
		if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
		rev[i] = c;
	}
	rev[hlen] = '.';
	rev[hlen + 1u] = '|';
	rev[hlen + 2u] = '\0';

	const char *p = strstr(buf, rev);
	if (!p || (size_t)(p - buf) >= len) return 0;
	p += hlen + 2u;
	const char *end = buf + len;
	while (p < end && *p != '"' && *p != '\\') {
		char *ep = NULL;
		long v = strtol(p, &ep, 10);
		if (ep == p) break;
		if ((int)v == cat_id) return 1;
		p = ep;
		if (p < end && *p == ',') p++;
		else break;
	}
	return 0;
}

int holt_fp_smoothwall_lookup_videoid(const char *buf, size_t len, const char *video_id) {
	if (!buf || len == 0 || !video_id || !video_id[0]) return -1;
	char needle[64];
	int n = snprintf(needle, sizeof(needle), "%s|", video_id);
	if (n <= 1 || (size_t)n >= sizeof(needle)) return -1;
	const char *p = strstr(buf, needle);
	if (!p || (size_t)(p - buf) >= len) return -1;
	p += (size_t)n;
	char *ep = NULL;
	long v = strtol(p, &ep, 10);
	return (ep != p && v > 0) ? (int)v : -1;
}

static char *read_asset_file(const char *dir, const char *name, size_t *len_out) {
	char path[PATH_MAX];
	int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
	if (n <= 0 || (size_t)n >= sizeof(path)) return NULL;
	FILE *fp = fopen(path, "rb");
	if (!fp) return NULL;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 32L * 1024L * 1024L) {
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

int holt_fp_smoothwall_iwf_ctiru_check_dir(const char *assets_dir, const char *host,
                                           holt_filter_result *out) {
	if (!assets_dir || !assets_dir[0] || !host || !host[0] || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SMOOTHWALL_IWF_CTIRU_SOURCE);

	char sha1[41];
	if (holt_fp_securly_sha1_host(host, sha1) != 0) return -1;

	int loaded_any = 0;
	size_t iwf_len = 0;
	char *iwf = read_asset_file(assets_dir, "iwflist.json", &iwf_len);
	if (iwf) {
		loaded_any = 1;
		int found = holt_fp_smoothwall_json_contains_sha1(iwf, iwf_len, sha1);
		free(iwf);
		if (found) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", holt_fp_smoothwall_cat_name(171));
			return 0;
		}
	}

	size_t ctiru_len = 0;
	char *ctiru = read_asset_file(assets_dir, "ctirulist.json", &ctiru_len);
	if (ctiru) {
		loaded_any = 1;
		int found = holt_fp_smoothwall_json_contains_sha1(ctiru, ctiru_len, sha1);
		free(ctiru);
		if (found) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", holt_fp_smoothwall_cat_name(207));
			return 0;
		}
	}

	if (!loaded_any) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Smoothwall IWF/CTIRU assets not staged");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Not Listed");
	}
	return 0;
}

static const char *smoothwall_resolve_dir(void) {
	const char *dir = holt_cred_get("HOLT_SMOOTHWALL_ASSETS_DIR");
	if (dir && dir[0]) return dir;
	return HOLT_SMOOTHWALL_ASSETS_DEFAULT_DIR;
}

static int smoothwall_asset_readable(const char *dir, const char *name) {
	if (!dir || !dir[0] || !name) return 0;
	char path[PATH_MAX];
	int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
	if (n <= 0 || (size_t)n >= sizeof(path)) return 0;
	struct stat st;
	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > 32L * 1024L * 1024L) {
		return 0;
	}
	return access(path, R_OK) == 0;
}

int holt_fp_smoothwall_iwf_ctiru_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	const char *dir = smoothwall_resolve_dir();
	if (!dir || !dir[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->source, sizeof(out->source), "%s", HOLT_SMOOTHWALL_IWF_CTIRU_SOURCE);
		snprintf(out->category, sizeof(out->category), "Smoothwall IWF/CTIRU assets not staged");
		return 0;
	}
	return holt_fp_smoothwall_iwf_ctiru_check_dir(dir, host, out);
}

int holt_fp_smoothwall_iwf_ctiru_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *dir = smoothwall_resolve_dir();
	if (!smoothwall_asset_readable(dir, "iwflist.json") &&
	    !smoothwall_asset_readable(dir, "ctirulist.json")) {
		return 1;
	}
	holt_filter_provider_ops ops = {
		.name = HOLT_SMOOTHWALL_IWF_CTIRU_SOURCE,
		.auth = "none",
		.check = holt_fp_smoothwall_iwf_ctiru_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SMOOTHWALL_IWF_CTIRU_SLUG, &ops, NULL);
}
