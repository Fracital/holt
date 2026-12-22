/*
 * src/c/filter_probe_googlesb.c - Google Safe Browsing site status probe.
 *
 * Route (unauthenticated GET):
 *   GET https://transparencyreport.google.com/transparencyreport/api/v3/safebrowsing/status?site=<host>
 *
 * The body is XSSI prefixed with )]}' followed by a newline, then a JSON
 * payload: [["sb.ssr",status,malware,social_engineering,phishing,unwanted,
 * cryptomining,cache_timestamp_ms,echoed_query,trailing_flag]].
 *
 * Status 1 is no unsafe content found, 2 is some unsafe content was found,
 * 3 is partial (the site is not fully loaded in Google's data).
 */
#include "filter_probe_googlesb.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int gsb_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; p && *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_' || c == '/')) return 0;
	}
	return 1;
}

int holt_fp_googlesb_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !gsb_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_GOOGLESB_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_GOOGLESB_ENDPOINT;

	/* The site parameter is percent encoded, the transparency report route
	 * takes a host or a path. */
	char enc[512];
	size_t o = 0;
	for (const char *p = host; *p && o + 4u < sizeof(enc); p++) {
		unsigned char c = (unsigned char)*p;
		if (isalnum(c) || c == '.' || c == '-' || c == '_') {
			enc[o++] = (char)c;
		} else {
			o += (size_t)snprintf(enc + o, sizeof(enc) - o, "%%%02X", c);
		}
	}
	enc[o] = '\0';

	int n = snprintf(url_out, cap, "%s?site=%s", endpoint, enc);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

/* Read the booleans of a JSON array of plain values. The payload is a flat
 * array of strings and booleans, so a small scanner is enough and no JSON
 * library is needed. */
static int gsb_field_is_true(const char *p, int index) {
	/* Skip the opening bracket and any whitespace. */
	while (*p && *p != '[') p++;
	if (*p == '[') p++;
	int seen = 0;
	while (*p) {
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ']') return 0;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == '"') {
			p++;
			while (*p && *p != '"') {
				if (*p == '\\' && p[1]) p++;
				p++;
			}
			if (*p == '"') p++;
			seen++;
			continue;
		}
		if (*p == 't' || *p == 'f') {
			int val = (*p == 't');
			while (*p && *p != ',' && *p != ']') p++;
			if (seen == index) return val;
			seen++;
			continue;
		}
		if (*p == '-' || isdigit((unsigned char)*p)) {
			while (*p && *p != ',' && *p != ']') p++;
			seen++;
			continue;
		}
		p++;
	}
	return 0;
}

/* Read the integer value of a JSON array field. */
static int gsb_field_int(const char *p, int index, int *out_value) {
	while (*p && *p != '[') p++;
	if (*p == '[') p++;
	int seen = 0;
	while (*p) {
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ']') return -1;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == '"') {
			p++;
			while (*p && *p != '"') {
				if (*p == '\\' && p[1]) p++;
				p++;
			}
			if (*p == '"') p++;
			seen++;
			continue;
		}
		if (*p == '-' || isdigit((unsigned char)*p)) {
			char *endp = NULL;
			long v = strtol(p, &endp, 10);
			while (*endp && *endp != ',' && *endp != ']') endp++;
			if (seen == index) {
				if (out_value) *out_value = (int)v;
				return 0;
			}
			seen++;
			p = endp;
			continue;
		}
		if (*p == 't' || *p == 'f') {
			while (*p && *p != ',' && *p != ']') p++;
			seen++;
			continue;
		}
		p++;
	}
	return -1;
}

int holt_fp_googlesb_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Google Safe Browsing empty response");
		return -1;
	}

	/* Strip the XSSI prefix. Google sends )]}' then a newline. */
	const char *p = body;
	const char *end = body + len;
	if (len >= 4 && strncmp(body, ")]}'", 4) == 0) {
		p = body + 4;
		while (p < end && (*p == '\n' || *p == '\r')) p++;
	}
	if (p >= end || *p != '[') {
		/*
		 * A /sorry/ redirect lands here. That is Google's rate limiter, not a
		 * verdict about the host, so it is a probe error rather than an allow.
		 */
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Google Safe Browsing rate limited");
		return -1;
	}

	int status = 0;
	if (gsb_field_int(p, 1, &status) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Google Safe Browsing malformed body");
		return -1;
	}

	/* Field 2 is malware, 3 social engineering, 4 phishing, 5 unwanted
	 * software, 6 cryptomining. */
	int malware = gsb_field_is_true(p, 2);
	int social = gsb_field_is_true(p, 3);
	int phishing = gsb_field_is_true(p, 4);
	int unwanted = gsb_field_is_true(p, 5);
	int mining = gsb_field_is_true(p, 6);

	if (malware || phishing || mining) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (malware) {
			snprintf(out->category, sizeof(out->category), "Malware");
		} else if (phishing) {
			snprintf(out->category, sizeof(out->category), "Phishing");
		} else {
			snprintf(out->category, sizeof(out->category), "Cryptomining");
		}
		return 0;
	}
	if (social) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Social Engineering");
		return 0;
	}
	if (unwanted) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "Unwanted Software");
		return 0;
	}

	if (status == 3) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Partially Loaded");
		return 0;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "No Unsafe Content Found");
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct gsb_resp_buf {
	char data[1024];
	size_t len;
} gsb_resp_buf;

static size_t gsb_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	gsb_resp_buf *rb = (gsb_resp_buf *)userdata;
	size_t total = size * nmemb;
	size_t avail = (rb->len < sizeof(rb->data) - 1u) ? (sizeof(rb->data) - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

int holt_fp_googlesb_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !gsb_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_GOOGLESB_SOURCE);

	char url[1024];
	if (holt_fp_googlesb_build_url(host, url, sizeof(url)) != 0) return -1;

	gsb_resp_buf rb;
	char ua_hdr[256];
	int hn = snprintf(ua_hdr, sizeof(ua_hdr), "User-Agent: %s", HOLT_GOOGLESB_UA);
	if (hn <= 0 || (size_t)hn >= sizeof(ua_hdr)) {
		return -1;
	}

	CURLcode rc = CURLE_FAILED_INIT;
	long status = 0;
	for (int attempt = 0; attempt < 2; attempt++) {
		CURL *curl = curl_easy_init();
		if (!curl) return -1;

		rb.len = 0;
		rb.data[0] = '\0';

		struct curl_slist *hdrs = curl_slist_append(NULL, ua_hdr);
		if (hdrs) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);

		curl_easy_setopt(curl, CURLOPT_URL, url);
		curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, gsb_write_cb);
		curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
		curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
		curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 6000L);
		curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
		curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

		rc = curl_easy_perform(curl);
		status = 0;
		if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
		curl_easy_cleanup(curl);
		if (hdrs) curl_slist_free_all(hdrs);

		if (rc == CURLE_OK && status == 200) break;
	}

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Google Safe Browsing transport failure");
		return -1;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Google Safe Browsing HTTP %ld", status);
		return -1;
	}

	return holt_fp_googlesb_parse_response(rb.data, rb.len, out);
}

int holt_fp_googlesb_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_GOOGLESB_SOURCE,
		.auth = "none",
		.check = holt_fp_googlesb_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_GOOGLESB_SLUG, &ops, NULL);
}

#else

int holt_fp_googlesb_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_googlesb_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
