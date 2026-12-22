/*
 * src/c/filter_probe_sophos_sxl4_t14.c - Sophos SXL4 T14 productivity category
 * taxonomy and lookup probe.
 */
#include "filter_probe_sophos_sxl4_t14.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *holt_fp_sophos_sxl4_t14_cat_name(int productivity_cat_id) {
	switch (productivity_cat_id) {
	case 2:  return "Alcohol and Tobacco";
	case 3:  return "Anonymizers";
	case 11:
	case 34:
	case 37: return "Illegal Drugs";
	case 12:
	case 30:
	case 38:
	case 54: return "Criminal Activity";
	case 18: return "Violence";
	case 21: return "Gambling";
	case 24: return "Hacking";
	case 31: return "Intolerance and Hate";
	case 43:
	case 66: return "Adult";
	case 52: return "Phishing and Fraud";
	case 58: return "Tasteless";
	case 69: return "Spam URLs";
	case 71: return "Spyware";
	case 80: return "Weapons";
	default: return NULL;
	}
}

const char *holt_fp_sophos_sxl4_t14_universal_name(int universal_cat_id) {
	switch (universal_cat_id) {
	case 50: return "Tasteless";
	case 52: return "Violence";
	default: return NULL;
	}
}

static int sxl_parse_int_field(const char *body, size_t len, const char *key, int *val_out) {
	if (!body || !key || !val_out) return -1;
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\"", key);
	const char *p = strstr(body, needle);
	if (!p || (size_t)(p - body) >= len) return -1;
	p += strlen(needle);
	const char *end = body + len;
	while (p < end && (*p == ' ' || *p == '\t' || *p == ':' || *p == '[')) p++;
	if (p >= end || (!isdigit((unsigned char)*p) && *p != '-')) return -1;
	char *ep = NULL;
	long v = strtol(p, &ep, 10);
	if (ep == p) return -1;
	*val_out = (int)v;
	return 0;
}

int holt_fp_sophos_sxl4_t14_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sophos SXL4 empty response");
		return -1;
	}

	int prod_id = -1;
	int univ_id = -1;
	int has_prod = (sxl_parse_int_field(body, len, "productivity_category", &prod_id) == 0 ||
	                sxl_parse_int_field(body, len, "category_id", &prod_id) == 0);
	int has_univ = (sxl_parse_int_field(body, len, "universal_category", &univ_id) == 0);

	if (has_prod) {
		const char *name = holt_fp_sophos_sxl4_t14_cat_name(prod_id);
		if (name) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", name);
			return 0;
		}
	}
	if (has_univ) {
		const char *uname = holt_fp_sophos_sxl4_t14_universal_name(univ_id);
		if (uname) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", uname);
			return 0;
		}
	}
	if (has_prod || has_univ) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Uncategorized / Allowed");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: Sophos SXL4 missing category");
	return -1;
}

int holt_fp_sophos_sxl4_t14_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_SOPHOS_SXL4_T14_SOURCE);
	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "Sophos SXL4 T14 taxonomy active (demo lookup requires SXL4 wire client)");
	return 0;
}

int holt_fp_sophos_sxl4_t14_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SOPHOS_SXL4_T14_SOURCE,
		.auth = "none",
		.check = holt_fp_sophos_sxl4_t14_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SOPHOS_SXL4_T14_SLUG, &ops, NULL);
}
