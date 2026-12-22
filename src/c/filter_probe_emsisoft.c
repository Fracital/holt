/*
 * src/c/filter_probe_emsisoft.c - Emsisoft Browser Security (Alomar) URL probe.
 */
#include "filter_probe_emsisoft.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static int em_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

int holt_fp_emsisoft_is_shared_host(const char *host) {
	if (!host || !host[0]) return 0;
	static const char *const k_shared[] = {
		"github.com", "raw.githubusercontent.com", "gist.github.com",
		"drive.google.com", "docs.google.com", "sites.google.com",
		"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
		"dropbox.com", "pastebin.com", "discord.com", "cdn.discordapp.com",
	};
	for (size_t i = 0; i < sizeof(k_shared) / sizeof(k_shared[0]); i++) {
		if (em_ci_eq(host, k_shared[i])) return 1;
	}
	return 0;
}

int holt_fp_emsisoft_hash_host(const char *host, char hex_out[33]) {
#if defined(HOLT_HAVE_OPENSSL_CRYPTO)
	if (!host || !host[0] || !hex_out) return -1;
	char buf[320];
	size_t salt_len = strlen(HOLT_EMSISOFT_SALT);
	size_t hlen = strlen(host);
	if (salt_len + hlen >= sizeof(buf)) return -1;
	memcpy(buf, HOLT_EMSISOFT_SALT, salt_len);
	for (size_t i = 0; i < hlen; i++) {
		buf[salt_len + i] = (char)tolower((unsigned char)host[i]);
	}
	uint8_t digest[16];
	if (holt_md5((const uint8_t *)buf, salt_len + hlen, digest) != 0) return -1;
	static const char hex[] = "0123456789ABCDEF";
	for (size_t i = 0; i < 16u; i++) {
		hex_out[i * 2u] = hex[(digest[i] >> 4) & 0x0Fu];
		hex_out[i * 2u + 1u] = hex[digest[i] & 0x0Fu];
	}
	hex_out[32] = '\0';
	return 0;
#else
	(void)host; (void)hex_out;
	return -1;
#endif
}

static const char *em_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *em_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = em_skip_ws(p + pn);
		if (*after == ':') return em_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

static void em_title_case(const char *raw, char *out, size_t cap) {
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

int holt_fp_emsisoft_parse_response(const char *host, const char *body, size_t len,
                                    holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *mp = em_find_key(buf, "matches");
	if (!mp || *mp != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Emsisoft missing matches");
		return -1;
	}
	const char *inner = em_skip_ws(mp + 1);
	if (*inner == ']') {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean");
		return 0;
	}

	/* Guard: shared hosting/shortener domains carry path-level RC4 regexes; never block bare host. */
	if (host && holt_fp_emsisoft_is_shared_host(host)) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Shared Host");
		return 0;
	}

	char mtype[64] = { 0 };
	const char *tp = em_find_key(inner, "type");
	if (tp && *tp == '"') {
		tp++;
		size_t o = 0;
		while (*tp && *tp != '"' && o + 1u < sizeof(mtype)) mtype[o++] = *tp++;
		mtype[o] = '\0';
	}
	char norm[64];
	em_title_case(mtype[0] ? mtype : "Malicious", norm, sizeof(norm));
	out->verdict = HOLT_VERDICT_BLOCK;
	snprintf(out->category, sizeof(out->category), "%s", norm[0] ? norm : "Malicious");
	return 0;
}

#if defined(HOLT_HAVE_CURL) && defined(HOLT_HAVE_OPENSSL_CRYPTO)

typedef struct em_resp_buf {
	char data[8192];
	size_t len;
} em_resp_buf;

static size_t em_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	em_resp_buf *rb = (em_resp_buf *)userdata;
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

static int em_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_emsisoft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !em_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_EMSISOFT_SOURCE);

	char hex[33];
	if (holt_fp_emsisoft_hash_host(host, hex) != 0) return -1;

	const char *endpoint = holt_cred_get("HOLT_EMSISOFT_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_EMSISOFT_ENDPOINT;

	char url[512];
	int un = snprintf(url, sizeof(url), "%s/%s", endpoint, hex);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	em_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, em_write_cb);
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
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Emsisoft HTTP %ld", status);
		return -1;
	}

	return holt_fp_emsisoft_parse_response(host, rb.data, rb.len, out);
}

int holt_fp_emsisoft_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_EMSISOFT_SOURCE,
		.auth = "none",
		.check = holt_fp_emsisoft_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_EMSISOFT_SLUG, &ops, NULL);
}

#else

int holt_fp_emsisoft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: curl/crypto not enabled");
	}
	return -1;
}

int holt_fp_emsisoft_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
