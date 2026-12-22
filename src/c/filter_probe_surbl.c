/*
 * src/c/filter_probe_surbl.c - SURBL Multi DNSBL probe via Google DoH.
 */
#include "filter_probe_surbl.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int surbl_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static void surbl_append_flag(char *dst, size_t cap, const char *flag) {
	size_t cur = strlen(dst);
	if (cur >= cap - 1u) return;
	if (cur > 0) {
		int n = snprintf(dst + cur, cap - cur, ", %s", flag);
		(void)n;
	} else {
		int n = snprintf(dst, cap, "%s", flag);
		(void)n;
	}
}

int holt_fp_surbl_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !surbl_is_safe_host(host)) return -1;

	const char *endpoint = holt_cred_get("HOLT_SURBL_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_SURBL_DOH_ENDPOINT;

	int n = snprintf(url_out, cap, "%s?name=%s.multi.surbl.org&type=A", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_surbl_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SURBL empty response");
		return -1;
	}

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int64_t status = -1;
	if (holt_json_get_int64(buf, "Status", &status) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SURBL missing Status");
		return -1;
	}

	if (status == 3) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	if (status != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SURBL DNS status %lld",
		         (long long)status);
		return -1;
	}

	int listed = 0;
	unsigned int mask = 0;
	const char *scan = buf;
	while ((scan = strstr(scan, "\"data\"")) != NULL) {
		scan += 6;
		while (*scan == ' ' || *scan == '\t' || *scan == '\r' || *scan == '\n') scan++;
		if (*scan != ':') continue;
		scan++;
		while (*scan == ' ' || *scan == '\t' || *scan == '\r' || *scan == '\n') scan++;
		if (*scan != '"') continue;
		scan++;

		if (strncmp(scan, "127.0.0.", 8) == 0) {
			const char *num = scan + 8;
			char *endp = NULL;
			long octet = strtol(num, &endp, 10);
			if (endp != num && *endp == '"' && octet >= 0 && octet <= 255) {
				if (octet == 1) {
					out->verdict = HOLT_VERDICT_ERROR;
					snprintf(out->category, sizeof(out->category),
					         "Probe error: SURBL query refused");
					return -1;
				}
				if (octet >= 2 && (octet & 1) == 0) {
					listed = 1;
					mask |= (unsigned int)octet;
				}
			}
		}
	}

	if (!listed) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	char cats[128] = { 0 };
	if (mask & 0x08u) surbl_append_flag(cats, sizeof(cats), "Phishing");
	if (mask & 0x10u) surbl_append_flag(cats, sizeof(cats), "Malware");
	if (mask & 0x40u) surbl_append_flag(cats, sizeof(cats), "Abuse");
	if (mask & 0x80u) surbl_append_flag(cats, sizeof(cats), "Cracked");
	if (mask & (0x02u | 0x04u | 0x20u)) surbl_append_flag(cats, sizeof(cats), "Spam");

	out->verdict = HOLT_VERDICT_BLOCK;
	if (cats[0]) {
		snprintf(out->category, sizeof(out->category), "%s", cats);
	} else {
		snprintf(out->category, sizeof(out->category), "Listed");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct surbl_resp_buf {
	char data[8192];
	size_t len;
} surbl_resp_buf;

static size_t surbl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	surbl_resp_buf *rb = (surbl_resp_buf *)userdata;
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

int holt_fp_surbl_check(void *ud, const holt_filter_vendor_info *vendor,
                        const char *canonical_url, const char *host,
                        holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !surbl_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SURBL_SOURCE);

	char url[768];
	if (holt_fp_surbl_build_url(host, url, sizeof(url)) != 0) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	surbl_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: application/dns-json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, surbl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SURBL transport failure");
		return -1;
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SURBL HTTP %ld", status);
		return -1;
	}

	return holt_fp_surbl_parse_response(rb.data, rb.len, out);
}

int holt_fp_surbl_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SURBL_SOURCE,
		.auth = "none",
		.check = holt_fp_surbl_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SURBL_SLUG, &ops, NULL);
}

#else

int holt_fp_surbl_check(void *ud, const holt_filter_vendor_info *vendor,
                        const char *canonical_url, const char *host,
                        holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_surbl_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
