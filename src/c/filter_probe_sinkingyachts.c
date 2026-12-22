/*
 * src/c/filter_probe_sinkingyachts.c - Sinking Yachts phishing domain probe.
 *
 * Route (unauthenticated GET, identity header asked for by the API):
 *   GET https://phish.sinking.yachts/v2/check/<host>
 *   header X-Identity: <app name>
 *
 * The body is the JSON literal true or false. The database holds about 43000
 * phishing domains.
 */
#include "filter_probe_sinkingyachts.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int sy_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_sinkingyachts_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !sy_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_SINKINGYACHTS_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_SINKINGYACHTS_ENDPOINT;

	int n = snprintf(url_out, cap, "%s/%s", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_sinkingyachts_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sinking Yachts empty response");
		return -1;
	}

	size_t i = 0;
	while (i < len && isspace((unsigned char)body[i])) i++;
	if (i >= len) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sinking Yachts empty response");
		return -1;
	}

	if (strncmp(body + i, "true", 4) == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Phishing");
		return 0;
	}
	if (strncmp(body + i, "false", 5) == 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Not Listed");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: Sinking Yachts malformed body");
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct sy_resp_buf {
	char data[1024];
	size_t len;
} sy_resp_buf;

static size_t sy_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	sy_resp_buf *rb = (sy_resp_buf *)userdata;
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

int holt_fp_sinkingyachts_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !sy_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SINKINGYACHTS_SOURCE);

	char url[768];
	if (holt_fp_sinkingyachts_build_url(host, url, sizeof(url)) != 0) return -1;

	/* The API asks callers to say who they are. It is optional on REST. */
	const char *identity = holt_cred_get("HOLT_SINKINGYACHTS_IDENTITY");
	if (!identity || !identity[0]) identity = HOLT_SINKINGYACHTS_IDENTITY;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	sy_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	char id_hdr[256];
	int hn = snprintf(id_hdr, sizeof(id_hdr), "X-Identity: %s", identity);
	if (hn <= 0 || (size_t)hn >= sizeof(id_hdr)) {
		curl_easy_cleanup(curl);
		return -1;
	}
	struct curl_slist *hdrs = curl_slist_append(NULL, id_hdr);
	if (hdrs) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sy_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);
	if (hdrs) curl_slist_free_all(hdrs);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sinking Yachts transport failure");
		return -1;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Sinking Yachts HTTP %ld", status);
		return -1;
	}

	return holt_fp_sinkingyachts_parse_response(rb.data, rb.len, out);
}

int holt_fp_sinkingyachts_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SINKINGYACHTS_SOURCE,
		.auth = "none",
		.check = holt_fp_sinkingyachts_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SINKINGYACHTS_SLUG, &ops, NULL);
}

#else

int holt_fp_sinkingyachts_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_sinkingyachts_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
