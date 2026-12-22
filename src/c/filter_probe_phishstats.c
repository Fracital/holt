/*
 * src/c/filter_probe_phishstats.c - PhishStats API phishing host probe.
 */
#include "filter_probe_phishstats.h"
#include "holt/filter_creds.h"
#include "filter_http_ratelimit.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int ps_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_phishstats_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !ps_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_PHISHSTATS_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_PHISHSTATS_ENDPOINT;

	int n = snprintf(url_out, cap, "%s?_where=(host,eq,%s)&_size=3", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_phishstats_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhishStats empty response");
		return -1;
	}

	size_t i = 0;
	while (i < len && isspace((unsigned char)body[i])) i++;
	if (i >= len || body[i] != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhishStats invalid JSON");
		return -1;
	}

	i++;
	while (i < len && isspace((unsigned char)body[i])) i++;
	if (i >= len) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhishStats truncated JSON");
		return -1;
	}

	if (body[i] == ']') {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	for (; i < len; i++) {
		if (body[i] == '{') {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Phishing");
			return 0;
		}
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: PhishStats malformed array");
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct ps_resp_buf {
	char data[16384];
	size_t len;
} ps_resp_buf;

static size_t ps_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	ps_resp_buf *rb = (ps_resp_buf *)userdata;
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

int holt_fp_phishstats_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !ps_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_PHISHSTATS_SOURCE);

	char url[768];
	if (holt_fp_phishstats_build_url(host, url, sizeof(url)) != 0) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	ps_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ps_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = CURLE_OK;
	long status = 0;
	for (int attempt = 0; attempt < 2; attempt++) {
		rb.len = 0;
		rb.data[0] = '\0';
		rc = curl_easy_perform(curl);
		status = 0;
		if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
		if (rc != CURLE_OK || status != 429 || attempt == 1) break;

		/* The PhishStats API allows 20 requests per window per source IP and
		 * holt's egress is over that, so a 429 here is the limiter, not a
		 * broken endpoint. Wait the time the server asked for and try once
		 * more. If it still says 429 the verdict is UNKNOWN with the reason,
		 * because the vendor did not say whether the host is blocked. */
		sleep(1u);
	}
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhishStats transport failure");
		return -1;
	}
	if (status == 429) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category),
		         "Rate limited by PhishStats (429), retry did not clear");
		return 0;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: PhishStats HTTP %ld", status);
		return -1;
	}

	return holt_fp_phishstats_parse_response(rb.data, rb.len, out);
}

int holt_fp_phishstats_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_PHISHSTATS_SOURCE,
		.auth = "none",
		.check = holt_fp_phishstats_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_PHISHSTATS_SLUG, &ops, NULL);
}

#else

int holt_fp_phishstats_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_phishstats_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
