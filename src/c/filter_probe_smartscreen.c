/*
 * src/c/filter_probe_smartscreen.c - Microsoft Defender SmartScreen Navigate/1 probe.
 *
 * Implements the PatentHash signer from Microsoft Defender Browser Protection
 * (bkbeeeffjjeopflfhgeknacdieedcoml/libs/PatentHash.js).
 */
#include "filter_probe_smartscreen.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

static uint32_t ss_swap16(uint32_t x) {
	return (x >> 16) | (x << 16);
}

static uint32_t ss_get_le32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void ss_put_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

int holt_fp_smartscreen_sign(const char *body, size_t body_len,
                             char *auth_hdr_out, size_t auth_cap) {
#if defined(HOLT_HAVE_OPENSSL_CRYPTO)
	if (!body || !auth_hdr_out || auth_cap == 0) return -1;

	uint8_t md5_raw[16];
	if (holt_md5((const uint8_t *)body, body_len, md5_raw) != 0) return -1;

	uint32_t r0 = ss_get_le32(md5_raw + 0);
	uint32_t r1 = ss_get_le32(md5_raw + 4);

	size_t nwords = (body_len / 4u) & ~(size_t)1u;
	uint32_t o0 = 0, o1 = 0;

	if (nwords >= 2u) {
		uint32_t e = r0 | 1u;
		uint32_t u = r1 | 1u;

		/* Pass 1 (a) */
		uint32_t t1 = 0, sum1 = 0;
		for (size_t idx = 0; idx + 1u < nwords; idx += 2u) {
			uint32_t w0 = ss_get_le32((const uint8_t *)body + idx * 4u);
			t1 += w0;
			t1 = t1 * e + ss_swap16(t1) * 4010109435u;
			t1 = ss_swap16(t1) * 1755016095u + t1 * 240755605u;
			t1 = t1 + ss_swap16(t1) * 3287280279u;
			sum1 += t1;

			uint32_t w1 = ss_get_le32((const uint8_t *)body + (idx + 1u) * 4u);
			t1 += w1;
			t1 = t1 * u + ss_swap16(t1) * 3273069531u;
			t1 = ss_swap16(t1) * 3721207567u + t1 * 984919853u;
			t1 = t1 + ss_swap16(t1) * 901586633u;
			sum1 += t1;
		}

		/* Pass 2 (h) */
		uint32_t t2 = 0, sum2 = 0;
		for (size_t idx = 0; idx + 1u < nwords; idx += 2u) {
			uint32_t w0 = ss_get_le32((const uint8_t *)body + idx * 4u);
			t2 += w0;
			t2 = t2 * e;
			uint32_t u0 = ss_swap16(t2);
			t2 = u0 * 3482890513u;
			t2 = ss_swap16(t2) * 2265471903u;
			t2 = ss_swap16(t2) * 315537773u;
			t2 = ss_swap16(t2) * 629022083u;
			sum2 += t2;

			uint32_t w1 = ss_get_le32((const uint8_t *)body + (idx + 1u) * 4u);
			t2 += w1;
			t2 = t2 * u;
			uint32_t u1 = ss_swap16(t2);
			t2 = u1 * 2725517045u;
			t2 = ss_swap16(t2) * 3548616447u;
			t2 = ss_swap16(t2) * 2090019721u;
			t2 = ss_swap16(t2) * 3215236969u;
			sum2 += t2;
		}

		o0 = t1 ^ t2;
		o1 = sum1 ^ sum2;
	}

	uint8_t hash_raw[8];
	ss_put_le32(hash_raw + 0, o0);
	ss_put_le32(hash_raw + 4, o1);

	char key_b64[64];
	char hash_b64[32];
	if (holt_b64_encode(md5_raw, 16, key_b64, sizeof(key_b64)) < 0) return -1;
	if (holt_b64_encode(hash_raw, 8, hash_b64, sizeof(hash_b64)) < 0) return -1;

	char auth_json[256];
	int jn = snprintf(auth_json, sizeof(auth_json),
	                  "{\"authId\":\"%s\",\"hash\":\"%s\",\"key\":\"%s\"}",
	                  HOLT_SMARTSCREEN_AUTH_ID, hash_b64, key_b64);
	if (jn <= 0 || (size_t)jn >= sizeof(auth_json)) return -1;

	char auth_b64[384];
	if (holt_b64_encode((const uint8_t *)auth_json, (size_t)jn, auth_b64, sizeof(auth_b64)) < 0) {
		return -1;
	}

	int an = snprintf(auth_hdr_out, auth_cap, "SmartScreenHash %s", auth_b64);
	return (an > 0 && (size_t)an < auth_cap) ? 0 : -1;
#else
	(void)body; (void)body_len; (void)auth_hdr_out; (void)auth_cap;
	return -1;
#endif
}

int holt_fp_smartscreen_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int allow = -1;
	if (holt_json_get_bool(buf, "allow", &allow) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: SmartScreen missing allow");
		return -1;
	}

	char rcat[64] = { 0 };
	(void)holt_json_get_string(buf, "responseCategory", rcat, sizeof(rcat));

	if (allow) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         rcat[0] ? rcat : "Allowed");
	} else {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         rcat[0] ? rcat : "Malicious");
	}
	return 0;
}

#if defined(HOLT_HAVE_CURL) && defined(HOLT_HAVE_OPENSSL_CRYPTO)

typedef struct ss_resp_buf {
	char data[4096];
	size_t len;
} ss_resp_buf;

static size_t ss_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	ss_resp_buf *rb = (ss_resp_buf *)userdata;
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

static int ss_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_smartscreen_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !ss_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_SMARTSCREEN_SOURCE);

	const char *endpoint = holt_cred_get("HOLT_SMARTSCREEN_ENDPOINT");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_SMARTSCREEN_ENDPOINT;

	char payload[512];
	int pn = snprintf(payload, sizeof(payload),
	                  "{\"correlationId\":\"11111111-2222-4333-8444-555555555555\","
	                  "\"destination\":{\"uri\":\"%s\"},"
	                  "\"identity\":{\"client\":{\"version\":\"1010\"},"
	                  "\"device\":{\"id\":\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\"},"
	                  "\"user\":{\"locale\":\"en-US\"}},"
	                  "\"userAgent\":\"Mozilla/5.0\"}",
	                  host);
	if (pn <= 0 || (size_t)pn >= sizeof(payload)) return -1;

	char auth_val[512];
	if (holt_fp_smartscreen_sign(payload, (size_t)pn, auth_val, sizeof(auth_val)) != 0) {
		return -1;
	}
	char auth_hdr[560];
	snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: %s", auth_val);

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json; charset=utf-8");
	headers = curl_slist_append(headers, auth_hdr);

	ss_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ss_write_cb);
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
		         "Probe error: SmartScreen HTTP %ld", status);
		return -1;
	}

	return holt_fp_smartscreen_parse_response(rb.data, rb.len, out);
}

int holt_fp_smartscreen_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_SMARTSCREEN_SOURCE,
		.auth = "none",
		.check = holt_fp_smartscreen_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_SMARTSCREEN_SLUG, &ops, NULL);
}

#else

int holt_fp_smartscreen_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: curl/crypto not enabled");
	}
	return -1;
}

int holt_fp_smartscreen_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
