/*
 * src/c/filter_probe_securly_iwf.c - Securly IWF SHA-1 blocklist probe.
 */
#include "filter_probe_securly_iwf.h"
#include "holt/filter_creds.h"
#include "filter_probe_securly_non_cipa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int holt_fp_securly_iwf_match_buf(const char *buf, size_t len, const char *host,
                                  holt_filter_result *out) {
	if (!buf || !host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_IWF_SOURCE);
	char target[41];
	if (holt_fp_securly_sha1_host(host, target) != 0) return -1;

	const char *p = buf;
	const char *end = buf + len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t l = nl ? (size_t)(nl - p) : (size_t)(end - p);
		while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == ' ' || p[l - 1] == '\t')) l--;
		if (l == 40u && strncasecmp(p, target, 40u) == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "IWF / Child Abuse");
			return 0;
		}
		if (!nl) break;
		p = nl + 1;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Not Listed");
	return 0;
}

static const char *securly_iwf_resolve_path(void) {
	const char *fpath = holt_cred_get("HOLT_SECURLY_IWF_FILE");
	if (fpath && fpath[0]) return fpath;
	return HOLT_SECURLY_IWF_DEFAULT_PATH;
}

static int securly_iwf_file_readable(const char *fpath) {
	if (!fpath || !fpath[0]) return 0;
	struct stat st;
	if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 40L ||
	    st.st_size > 32L * 1024L * 1024L) {
		return 0;
	}
	return access(fpath, R_OK) == 0;
}

int holt_fp_securly_iwf_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SECURLY_IWF_SOURCE);
	const char *fpath = securly_iwf_resolve_path();
	if (!fpath || !fpath[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "IWF list not staged");
		return 0;
	}
	FILE *fp = fopen(fpath, "rb");
	if (!fp) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "IWF list unreadable");
		return 0;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 32L * 1024L * 1024L) {
		fclose(fp);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "IWF list empty");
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
	int rc = holt_fp_securly_iwf_match_buf(buf, got, host, out);
	free(buf);
	return rc;
}

int holt_fp_securly_iwf_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	if (!securly_iwf_file_readable(securly_iwf_resolve_path())) return 1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SECURLY_IWF_SOURCE,
		.auth = "none",
		.check = holt_fp_securly_iwf_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SECURLY_IWF_SLUG, &ops, NULL);
}
