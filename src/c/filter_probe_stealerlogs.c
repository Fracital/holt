/*
 * src/c/filter_probe_stealerlogs.c - Stealerlogs credential leak lookup probe.
 *
 * Queries GET https://stealerlogs.com/api/search?q=<host>&type=url&page=1&size=25
 * with Authorization: Bearer <HOLT_STEALERLOGS_API_KEY>.
 *
 * Because /api/search performs loose substring matching over origin URLs, this probe
 * extracts the host from each hit's "origin" field and counts only exact host matches
 * (case-insensitive, stripping a leading "www."). Subdomains, lookalike hosts, and
 * path-only matches are ignored. Stays unconfigured when HOLT_STEALERLOGS_API_KEY is unset.
 */
#include "filter_probe_stealerlogs.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define SL_MAX_RESP_BYTES (128u * 1024u)

static int sl_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static void sl_normalize_host(const char *in, char *out, size_t cap) {
	if (!in || !out || cap == 0) return;
	size_t n = 0;
	while (in[n] && n + 1u < cap) {
		out[n] = (char)tolower((unsigned char)in[n]);
		n++;
	}
	out[n] = '\0';
	if (strncmp(out, "www.", 4) == 0 && out[4] != '\0') {
		memmove(out, out + 4, strlen(out + 4) + 1u);
	}
	size_t len = strlen(out);
	while (len > 0 && out[len - 1u] == '.') {
		out[--len] = '\0';
	}
}

static int sl_extract_origin_host(const char *origin, char *host_out, size_t cap) {
	if (!origin || !origin[0] || !host_out || cap == 0) return -1;
	const char *p = origin;
	while (*p == ' ' || *p == '\t') p++;
	const char *scheme = strstr(p, "://");
	if (scheme) p = scheme + 3;
	/* Skip userinfo@ if present before slash. */
	const char *slash = strpbrk(p, "/?#");
	const char *at = strchr(p, '@');
	if (at && (!slash || at < slash)) p = at + 1;

	size_t i = 0;
	while (p[i] && p[i] != '/' && p[i] != '?' && p[i] != '#' && p[i] != ':' &&
	       !isspace((unsigned char)p[i])) {
		if (i + 1u >= cap) return -1;
		host_out[i] = p[i];
		i++;
	}
	host_out[i] = '\0';
	if (i == 0) return -1;
	sl_normalize_host(host_out, host_out, cap);
	return host_out[0] ? 0 : -1;
}

static const char *sl_skip_ws(const char *p, const char *end) {
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

static const char *sl_parse_json_string(const char *p, const char *end,
                                        char *out, size_t cap) {
	if (p >= end || *p != '"') return NULL;
	p++;
	size_t oi = 0;
	while (p < end) {
		char c = *p++;
		if (c == '"') {
			if (out && cap > 0) out[oi] = '\0';
			return p;
		}
		if (c == '\\') {
			if (p >= end) return NULL;
			char e = *p++;
			if (e == '"' || e == '\\' || e == '/') c = e;
			else if (e == 'n') c = '\n';
			else if (e == 'r') c = '\r';
			else if (e == 't') c = '\t';
			else c = e;
		}
		if (out && oi + 1u < cap) out[oi++] = c;
	}
	return NULL;
}

int holt_fp_stealerlogs_build_url(const char *host, char *url_out, size_t cap) {
	if (!host || !host[0] || !url_out || cap == 0 || !sl_is_safe_host(host)) return -1;
	const char *endpoint = getenv("HOLT_STEALERLOGS_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_STEALERLOGS_ENDPOINT;
	int n = snprintf(url_out, cap, "%s?q=%s&type=url&page=1&size=25", endpoint, host);
	return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int holt_fp_stealerlogs_parse_response(const char *host, const char *body, size_t len,
                                       holt_filter_result *out) {
	if (!host || !host[0] || !body || len == 0 || !out) return -1;

	const char *end = body + len;
	const char *p = sl_skip_ws(body, end);
	if (p >= end || *p != '{') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs malformed JSON");
		return -1;
	}

	/* Locate "hits" : [ ... ] */
	const char *hits_key = NULL;
	for (const char *scan = p; scan + 6 <= end; scan++) {
		if (memcmp(scan, "\"hits\"", 6) == 0) {
			const char *after = sl_skip_ws(scan + 6, end);
			if (after < end && *after == ':') {
				hits_key = sl_skip_ws(after + 1, end);
				break;
			}
		}
	}
	if (!hits_key || hits_key >= end || *hits_key != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs missing hits");
		return -1;
	}

	char target_host[256];
	sl_normalize_host(host, target_host, sizeof(target_host));

	size_t exact_matches = 0;
	int depth = 0;
	const char *q = hits_key + 1;
	while (q < end) {
		q = sl_skip_ws(q, end);
		if (q >= end) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs truncated hits");
			return -1;
		}
		if (*q == ']' && depth == 0) {
			break;
		}
		if (*q == '{') {
			depth++;
			q++;
			continue;
		}
		if (*q == '}') {
			if (depth > 0) depth--;
			q++;
			continue;
		}
		if (*q == '"') {
			char key[64];
			const char *next = sl_parse_json_string(q, end, key, sizeof(key));
			if (!next) {
				out->verdict = HOLT_VERDICT_ERROR;
				snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs bad string");
				return -1;
			}
			const char *colon = sl_skip_ws(next, end);
			if (depth == 1 && colon < end && *colon == ':' && strcmp(key, "origin") == 0) {
				const char *val = sl_skip_ws(colon + 1, end);
				if (val < end && *val == '"') {
					char origin[512];
					const char *after_val = sl_parse_json_string(val, end, origin, sizeof(origin));
					if (!after_val) {
						out->verdict = HOLT_VERDICT_ERROR;
						snprintf(out->category, sizeof(out->category),
						         "Probe error: Stealerlogs bad origin");
						return -1;
					}
					char origin_host[256];
					if (sl_extract_origin_host(origin, origin_host, sizeof(origin_host)) == 0 &&
					    strcmp(origin_host, target_host) == 0) {
						exact_matches++;
					}
					q = after_val;
					continue;
				}
			}
			q = next;
			continue;
		}
		q++;
	}

	if (exact_matches > 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category),
		         "Credential stealer log hits (%zu)", exact_matches);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "No stealer log hits");
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct sl_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} sl_resp_buf;

static size_t sl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	sl_resp_buf *rb = (sl_resp_buf *)userdata;
	size_t total = size * nmemb;
	if (!rb->data || rb->len >= rb->cap - 1u) return total;
	size_t avail = rb->cap - 1u - rb->len;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

int holt_fp_stealerlogs_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !host[0] || !out) return -1;

	snprintf(out->source, sizeof(out->source), "stealerlogs-api");

	const char *api_key = getenv("HOLT_STEALERLOGS_API_KEY");
	if (!api_key || !api_key[0]) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured");
		return 0;
	}

	char url[512];
	if (holt_fp_stealerlogs_build_url(host, url, sizeof(url)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs invalid host");
		return -1;
	}

	char auth_hdr[384];
	int hn = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", api_key);
	if (hn <= 0 || (size_t)hn >= sizeof(auth_hdr)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Stealerlogs key too long");
		return -1;
	}

	char *buf = (char *)malloc(SL_MAX_RESP_BYTES);
	if (!buf) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: OOM");
		return -1;
	}
	buf[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: curl init");
		return -1;
	}

	sl_resp_buf rb = { .data = buf, .len = 0, .cap = SL_MAX_RESP_BYTES };

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, auth_hdr);
	hdrs = curl_slist_append(hdrs, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "holt/1.0");
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4500L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode cres = curl_easy_perform(curl);
	long http_code = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (cres != CURLE_OK) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Stealerlogs curl %d", (int)cres);
		return -1;
	}
	if (http_code != 200) {
		free(buf);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Stealerlogs HTTP %ld", http_code);
		return -1;
	}

	int rc = holt_fp_stealerlogs_parse_response(host, rb.data, rb.len, out);
	free(buf);
	return rc;
}

#else

int holt_fp_stealerlogs_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->source, sizeof(out->source), "stealerlogs-api");
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_stealerlogs_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	const char *api_key = getenv("HOLT_STEALERLOGS_API_KEY");
	if (!api_key || !api_key[0]) return -1;
	holt_filter_provider_ops ops = {
		.name = "stealerlogs-api",
		.auth = "env",
		.check = holt_fp_stealerlogs_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, "stealerlogs", &ops, NULL);
}
