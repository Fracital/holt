/*
 * src/c/filter_probe_netcraft.c - Netcraft Extension v4 risk-rating URL probe.
 */
#include "filter_probe_netcraft.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int nc_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_netcraft_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !nc_is_safe_host(host)) return -1;

	/* Exact requirement: "https://<host>" with NO trailing slash, base64url no padding. */
	char scheme_host[320];
	int sn = snprintf(scheme_host, sizeof(scheme_host), "https://%s", host);
	if (sn <= 0 || (size_t)sn >= sizeof(scheme_host)) return -1;

	char b64[512];
	int bn = holt_b64url_encode((const uint8_t *)scheme_host, (size_t)sn, b64, sizeof(b64));
	if (bn <= 0) return -1;

	const char *endpoint = holt_cred_get("HOLT_NETCRAFT_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_NETCRAFT_ENDPOINT;

	int un = snprintf(url_out, cap, "%s/%s/dodns/info", endpoint, b64);
	return (un > 0 && (size_t)un < cap) ? 0 : -1;
}

int holt_fp_netcraft_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	if (!body || len == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Not listed");
		return 0;
	}

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char risk_str[16] = { 0 };
	int64_t risk_val = -1;
	if (holt_json_get_string(buf, "risk", risk_str, sizeof(risk_str)) == 0 && risk_str[0]) {
		char *endp = NULL;
		long v = strtol(risk_str, &endp, 10);
		if (endp != risk_str) risk_val = (int64_t)v;
	} else if (holt_json_get_int64(buf, "risk", &risk_val) != 0) {
		/* Truncated tail windows from multi-megabyte responses (e.g. google.com) are not
		 * rooted at '{', so scan directly for the trailing "risk" field. */
		const char *rp = strstr(buf, "\"risk\"");
		if (rp) {
			rp += 6;
			while (*rp == ' ' || *rp == '\t' || *rp == '\r' || *rp == '\n') rp++;
			if (*rp == ':') {
				rp++;
				while (*rp == ' ' || *rp == '\t' || *rp == '\r' || *rp == '\n') rp++;
				if (*rp == '"') rp++;
				char *endp = NULL;
				long v = strtol(rp, &endp, 10);
				if (endp != rp) risk_val = (int64_t)v;
			}
		}
	}

	if (risk_val < 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Netcraft missing risk");
		return -1;
	}

	if (risk_val >= 3) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Risk %lld (Dangerous)", (long long)risk_val);
	} else if (risk_val == 2) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "Risk 2 (Moderate Risk)");
	} else if (risk_val == 1) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "Risk 1 (Suspicious)");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Risk 0 (Safe)");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct nc_resp_buf {
	char data[8192];
	size_t len;
	char tail[4096];
	size_t tail_len;
	int truncated;
} nc_resp_buf;

static size_t nc_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	nc_resp_buf *rb = (nc_resp_buf *)userdata;
	size_t total = size * nmemb;
	size_t avail = (rb->len < sizeof(rb->data) - 1u) ? (sizeof(rb->data) - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	if (total > copy) rb->truncated = 1;

	/* Maintain a rolling tail window because Netcraft places "risk" after large "patterns"
	 * arrays on major domains (e.g. google.com is ~15.6 MB with "risk" in the last 100 bytes). */
	const size_t tcap = sizeof(rb->tail) - 1u;
	if (total >= tcap) {
		memcpy(rb->tail, ptr + (total - tcap), tcap);
		rb->tail_len = tcap;
	} else {
		if (rb->tail_len + total > tcap) {
			size_t drop = (rb->tail_len + total) - tcap;
			memmove(rb->tail, rb->tail + drop, rb->tail_len - drop);
			rb->tail_len -= drop;
		}
		memcpy(rb->tail + rb->tail_len, ptr, total);
		rb->tail_len += total;
	}
	rb->tail[rb->tail_len] = '\0';
	return total;
}

int holt_fp_netcraft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url;
	if (!host || !out || !nc_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_NETCRAFT_SOURCE);

	char url[768];
	if (holt_fp_netcraft_build_url(host, url, sizeof(url)) != 0) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	nc_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';
	rb.tail_len = 0;
	rb.tail[0] = '\0';
	rb.truncated = 0;

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, nc_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Netcraft transport failure");
		return -1;
	}
	if (status == 204 || (status == 200 && rb.len == 0)) {
		return holt_fp_netcraft_parse_response("", 0, out);
	}
	if (status != 200) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Netcraft HTTP %ld", status);
		return -1;
	}

	int prc = holt_fp_netcraft_parse_response(rb.data, rb.len, out);
	if (prc != 0 && rb.truncated && rb.tail_len > 0) {
		prc = holt_fp_netcraft_parse_response(rb.tail, rb.tail_len, out);
	}
	return prc;
}

int holt_fp_netcraft_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_NETCRAFT_SOURCE,
		.auth = "none",
		.check = holt_fp_netcraft_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_NETCRAFT_SLUG, &ops, NULL);
}

#else

int holt_fp_netcraft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_netcraft_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
