/*
 * src/c/filter_probe_avast.c - Avast / Avira URLite v3 security classification probe.
 */
#include "filter_probe_avast.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static const char *av_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *av_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = av_skip_ws(p + pn);
		if (*after == ':') return av_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

static int av_parse_str(const char *p, char *out, size_t cap) {
	if (!p || *p != '"' || !out || cap == 0) return -1;
	p++;
	size_t o = 0;
	while (*p && *p != '"') {
		char c = *p++;
		if (c == '\\' && *p) c = *p++;
		if (o + 1u < cap) out[o++] = c;
	}
	out[o] = '\0';
	return (*p == '"') ? 0 : -1;
}

static void av_title_case(const char *raw, char *out, size_t cap) {
	if (!out || cap == 0) return;
	size_t o = 0;
	int cap_next = 1;
	for (const unsigned char *p = (const unsigned char *)raw; p && *p && o + 1u < cap; p++) {
		unsigned char c = *p;
		if (c == '-' || c == '_' || isspace(c)) {
			if (o > 0 && out[o - 1u] != ' ') out[o++] = ' ';
			cap_next = 1;
		} else {
			out[o++] = cap_next ? (char)toupper(c) : (char)tolower(c);
			cap_next = 0;
		}
	}
	while (o > 0 && out[o - 1u] == ' ') o--;
	out[o] = '\0';
}

int holt_fp_avast_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *ans = av_find_key(buf, "answers");
	if (!ans || *ans != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Avast missing answers");
		return -1;
	}

	const char *mal = av_find_key(ans, "malicious");
	if (mal && *mal == '{') {
		char tname[64] = { 0 };
		char sname[64] = { 0 };
		const char *tp = av_find_key(ans, "type-name");
		if (tp) (void)av_parse_str(tp, tname, sizeof(tname));
		const char *sp = av_find_key(ans, "severity-name");
		if (sp) (void)av_parse_str(sp, sname, sizeof(sname));
		const char *raw = tname[0] ? tname : (sname[0] ? sname : "Malicious");
		char norm[64];
		av_title_case(raw, norm, sizeof(norm));
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", norm[0] ? norm : "Malicious");
		return 0;
	}

	if (av_find_key(ans, "clean") != NULL) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	if (av_find_key(ans, "unknown") != NULL || av_find_key(ans, "success") != NULL) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "No Threat");
		return 0;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: Avast unrecognized response");
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct av_resp_buf {
	char data[8192];
	size_t len;
} av_resp_buf;

static size_t av_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	av_resp_buf *rb = (av_resp_buf *)userdata;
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

static int av_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_avast_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !av_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_AVAST_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_AVAST_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_AVAST_ENDPOINT;

	char payload[512];
	int pn = snprintf(payload, sizeof(payload),
	                  "{\"save-url-feed\":false,\"queries\":[{\"key\":{\"url-like\":\"https://%s/\"},"
	                  "\"include-domain-info\":false,\"do-not-track\":false,"
	                  "\"include\":{\"detection-infos\":true}}]}",
	                  host);
	if (pn <= 0 || (size_t)pn >= sizeof(payload)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");
	headers = curl_slist_append(headers, "Accept: application/json");

	av_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, av_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Avast HTTP %ld", status);
		return -1;
	}

	return holt_fp_avast_parse_response(rb.data, rb.len, out);
}

int holt_fp_avast_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_AVAST_SOURCE,
		.auth = "none",
		.check = holt_fp_avast_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_AVAST_SLUG, &ops, NULL);
}

#else

int holt_fp_avast_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_avast_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
