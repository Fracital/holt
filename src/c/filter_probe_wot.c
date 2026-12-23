/*
 * src/c/filter_probe_wot.c - WOT (Web of Trust) URL classification probe.
 */
#include "filter_probe_wot.h"
#include "holt/filter_creds.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

/* 2892-byte XOR key from WOT CRX (bhmmomiinigofkjcapegjjndpbikblnp) background.js@210361. */
static const char k_wot_xor_key[] =
	"91FMsADLywSNyIDL5kTMsADOxwyN1EDL5MDLxwSN1IDLzAjMsAzNsQTNywCN3EDLygTMsADN"
	"sYzNsIDOxwyN1EDLxkDLxEjMsQzMxwCOzIDLxETMsMzNxwiNzIDL1MDLyITMsQTMxwSM2wCM"
	"zwSN5wCOyEDL5QDL1EjMsMjNsAzNsMTMywCO4wSMzIDLzAjMsYDNxwyM4wSM1EDL2MDL5EDL"
	"1cDLyATMsQTMxwCNzwSMxEDL0UTMsIDNywyMxwyMwEDL2gTMsITNsIzNxwiN0IDLzMjMsYTO"
	"xwyM1IDL3IjMsIDNywiN5EDL1gTMsQDNxwCOwEDLyYTMsATMywSNzEDL0AjMsQDOxwSO5EDL"
	"1YTMsUTOxwyM0IDL2YDL3ETMscDMxwiM4EDLygDL0YDLzcTMsMDOsITNywiM2wSOwEDL5MDL"
	"zcDLxIjMsQzMsIDMywCM1EDL3IjMsMDLycDLwYTMsUzNxwyM1IDL5cTMskDOxwCO3EDLwMjM"
	"skjMywSN3EDL3UDL1ITMscTNsUzMxwyNzEDLxAjMsITOxwiMzEDLzIDL0MTMsIzMsYTOsYDN"
	"xwiN2EDLyEjMsEDNsgjMywSM3EDLxIjMsADMywyMwEDL4kDL1IjMsQTMxwiM2wCO2EDL5MTM"
	"sgDMywyNywyMyIDLxEjMsAzNsADMywSNzEDL0gTMsATMsgzNsYDMxwSN1wiNwIDL4ITMsczN"
	"xwCN3EDLwEjMscDMxwSO5EDLyAjMsIzNxwSNwEDLwkDL5AjMsMzMywiN1EDLyUDL0cTMsYzM"
	"sYzMxwyN4EDL4AjMsYjNsgDMxwCM0EDL3QjMsIDOxwyNzIDLxQTMsMDNsEDNscjMywCN1wCN"
	"zIDL5wCM1IDLyQDL5cTMsADNywSMsgTMywyN4wyN1wSNsATOsEjMxwCMyIDLygDL2ITMsMDO"
	"xwSNzEDL5UTMsgTOsMTOxwSN0IDLyYDL0UDL0gTMscDOxwCOyIDLykDLxMTMsADNxwCO3EDL"
	"1UDL1MDL3ETMsEDMywSNxEDLwQjMsgzMywyNxEDLxQjMsIjNscjMywCNzIDL1UTMsMzMywCO"
	"1EDL1MDLzYDLzcTMsEDNywiN5wSM4wCMxwyMywSN3wiN4wCO0IDL4kDL0QjMsMjMsADNxwiM"
	"0wSOywSM4wCNwEDLykTMsITMxwiM5EDL5IDL5MDL4UDL0IDLxwCO3EDL5YTMsAzMsIjMywSO"
	"wIDLzETMscjMskDMxwSN4wCOzEDLyQjMsUzMywyM1EDL3MjMsAjNxwiMzwSN4EDL4MTMsQzM"
	"ywSO1wCM4EDLyQTMsQDOxwyM1EDLwETMsUzMywyNwIDL4QjMsYjNxwCO0EDL4MTMsYDL4MjM"
	"sETNsgjMxwSM4wyMyEDL1kDLyUTMsUjNsAjMsEjMscDOxwCOyIDLwMDLzATMsYjMxwSO0wCN"
	"1EDL2IDLxITMsYDMxwSOxIDL5QDLxEjMsQjMywCM1EDL4IDL0gTMsgDNywSMywCMxwCN0IDL"
	"xQDLycTMsMzNsAjMxwCN1wCO4wCOwIDL3EDL0gTMsYDNxwCMzIDL1ETMskDMxwSMxIDLzITM"
	"sATNsMTMywCN0IDL1QTMsczNxwyM1EDL4UDLwAjMscTNsgTMywCNxEDLwgTMsYTMxwCNzwiN"
	"4EDL3MDLwQDLxQTMsMDOsATNskzMscDNsUjMsMDMywyN1wSM3wCN3wCO4EDL3gDL5EDL0MTM"
	"sQDNywCMxIDL0UjMsQTOsIjMsUTMywCMzEDL0IDLzUTMsUzMywSMwIDL2EDL5cTMsETNsMjM"
	"ywiM4EDL5ETMsgTOxwSMywyM4wCOywiMwEDLwQDL3cTMsgjMywSM1EDL4ETMsgDNywSO3wSO"
	"wEDLwIDL2gTMsgzMxwyN4wiM4EDL5MTMsEDNywyNxIDLyUjMsEzMsIDNywSOwEDL1IDLxwCM"
	"wIDL2ITMsEjMsATNywyN2EDL2AjMsgDNsUTOxwCNzEDL4kTMsczNxwCOzIDLzgDL3QDL4kTM"
	"sQjMywiN3EDL2gTMsUTNywiN3wCOyIDLyETMsEzNsUTOsIDNsEjMxwSOsYjMxwCMwIDL2QDL"
	"1IDLzcDLyUTMsIzMxwSNyIDLwMDLyYDLzMTMskDNxwCN2EDL2MjMsATMskDNxwCN3wiN5wSO"
	"2wyN0wyNzwCN3wyNxEDLyUjMsYDLzETMsMDNsEDOskDOskjNxwyN0IDLyYTMsUjMywiM5wyN"
	"wIDLzMjMskzMxwSMxEDLwMTMskTMxwCNwIDLzMTMsATMywSN1EDLyEjMsATOxwCNyIDL2UTM"
	"sADNskTOsQDOxwCMywyMywSOxEDL1ITMsgTNxwyNywSN1IDLzgDL1MDL3cDL4EDLzEjMsMTO"
	"sgDMxwyMywyN1EDL3AjMsYjNxwyNxwCM0wSMyIDL4UTMsEzMxwSNzEDL0cTMsMzNxwSMxwiM"
	"4EDL2gDLxUjMsAjMxwSOxEDL5ETMsIDOsEDNxwCOxIDL5YDLwQDLyQTMsUzMywCO0wiNzIDL"
	"xUDL2MDLycDLwkTMsIzNxwCMzIDL2kTMsETNsUzMywiNzwiM2wSOzIDLwgTMsQTOsUzMsEzN"
	"sgjMywiNxwyNzwSN1wCO0IDLykTMsQDNsMTNsUjNscjMsUDNscjMsUjNxwSN4wyN4EDL5YTM"
	"sgzNskDNxwiM4wSN1wSNxEDL3ITMsUzNxwCOyIDLykTMsUjMsITNxwSNywCOzwyNsMTMxwCO"
	"0wCMwEDLyUTMscTNsUDL4gTMsgDOsczNsAzMxwyMyEDL4kTMsETOxwCO2wiMxwCN2wSM3EDL"
	"4cTMskTOxwiN0EDLxIDL5EDLwwCMsADLwwCMsADL4wSOzEDLxMzW6ISY0FGZiwiIyVmZmVnQ"
	"iojIlBXe0Jye";

static int wot_custom_encode(const char *json_str, char *out, size_t cap) {
	size_t jlen = strlen(json_str);
	char b64_1[2048];
	int n1 = holt_b64_encode((const uint8_t *)json_str, jlen, b64_1, sizeof(b64_1));
	if (n1 < 0) return -1;

	/* Reverse b64_1 and XOR with k_wot_xor_key. */
	uint8_t xored[2048];
	size_t klen = sizeof(k_wot_xor_key) - 1u;
	for (int i = 0; i < n1; i++) {
		unsigned char c = (unsigned char)b64_1[n1 - 1 - i];
		xored[i] = (uint8_t)(c ^ (unsigned char)k_wot_xor_key[(size_t)i % klen]);
	}
	return (holt_b64_encode(xored, (size_t)n1, out, cap) >= 0) ? 0 : -1;
}

static int wot_url_encode(const char *src, char *dst, size_t cap) {
	static const char hex[] = "0123456789ABCDEF";
	size_t o = 0;
	for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (o + 1u >= cap) return -1;
			dst[o++] = (char)c;
		} else {
			if (o + 3u >= cap) return -1;
			dst[o++] = '%';
			dst[o++] = hex[(c >> 4) & 0x0Fu];
			dst[o++] = hex[c & 0x0Fu];
		}
	}
	dst[o] = '\0';
	return 0;
}

int holt_fp_wot_encode_iged(const char *host, char *out, size_t cap) {
	if (!host || !host[0] || !out || cap == 0) return -1;

	/* Mirror WOT's be.a.encode({iged: [host]}):
	 *   k = customEncode(JSON.stringify("iged"))
	 *   v = customEncode(JSON.stringify([host]))
	 *   qs = urlencode(k) + "=" + urlencode(v)
	 *   result = customEncode(JSON.stringify(qs))
	 */
	char enc_k[128];
	if (wot_custom_encode("\"iged\"", enc_k, sizeof(enc_k)) != 0) return -1;

	char val_json[384];
	int vn = snprintf(val_json, sizeof(val_json), "[\"%s\"]", host);
	if (vn <= 0 || (size_t)vn >= sizeof(val_json)) return -1;

	char enc_v[768];
	if (wot_custom_encode(val_json, enc_v, sizeof(enc_v)) != 0) return -1;

	char uk[256];
	char uv[1536];
	if (wot_url_encode(enc_k, uk, sizeof(uk)) != 0) return -1;
	if (wot_url_encode(enc_v, uv, sizeof(uv)) != 0) return -1;

	char qs_json[2048];
	int qn = snprintf(qs_json, sizeof(qs_json), "\"%s=%s\"", uk, uv);
	if (qn <= 0 || (size_t)qn >= sizeof(qs_json)) return -1;

	return wot_custom_encode(qs_json, out, cap);
}

static const char *wot_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *wot_find_key(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *p = json;
	while ((p = strstr(p, pat)) != NULL) {
		const char *after = wot_skip_ws(p + pn);
		if (*after == ':') return wot_skip_ws(after + 1);
		p += pn;
	}
	return NULL;
}

static int wot_parse_str(const char *p, char *out, size_t cap) {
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

static void wot_title_case(const char *raw, char *out, size_t cap) {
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

static int wot_array_has_entry(const char *arr_p) {
	if (!arr_p || *arr_p != '[') return 0;
	const char *p = wot_skip_ws(arr_p + 1);
	while (*p && *p != ']') {
		if (*p == '"' || *p == '{') return 1;
		p++;
	}
	return 0;
}

int holt_fp_wot_parse_response(const char *host, const char *body, size_t len,
                               holt_filter_result *out) {
	(void)host;
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char safety[32] = { 0 };
	char child[32] = { 0 };
	const char *sp = wot_find_key(buf, "safety");
	if (sp) (void)wot_parse_str(sp, safety, sizeof(safety));
	const char *cp = wot_find_key(buf, "childSafety");
	if (cp) (void)wot_parse_str(cp, child, sizeof(child));

	if (!safety[0] && !child[0]) {
		/* WOT returns HTTP 200 with "{}" for unrated/unknown domains; treat as Unknown rating, not an error. */
		const char *p = buf;
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
		if (*p == '{') {
			p++;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			if (*p == '}') {
				out->verdict = HOLT_VERDICT_UNKNOWN;
				snprintf(out->category, sizeof(out->category), "Unknown rating");
				return 0;
			}
		}
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: WOT missing safety");
		return -1;
	}

	/* Check blackList array for any non-empty string or object entry. */
	int has_blacklist = 0;
	const char *bl_p = wot_find_key(buf, "blackList");
	if (bl_p && *bl_p == '[') {
		has_blacklist = wot_array_has_entry(bl_p);
	}

	/* Collect category names and per-category confidence from "categories":[{...},...] */
	char cats[128] = { 0 };
	size_t cats_len = 0;
	int cat_count = 0;
	int has_block_cat = 0;
	const char *cat_arr = wot_find_key(buf, "categories");
	if (cat_arr && *cat_arr == '[') {
		const char *p = cat_arr + 1;
		int depth = 1;
		long cur_id = -1;
		long cur_conf = -1;
		char cur_name[64] = { 0 };
		while (*p && depth > 0) {
			if (*p == '[') { depth++; p++; continue; }
			if (*p == ']') { depth--; p++; continue; }
			if (*p == '{') { cur_id = -1; cur_conf = -1; cur_name[0] = '\0'; p++; continue; }
			if (*p == '}') {
				int is_blk_id = (cur_id == 101 || cur_id == 103 || cur_id == 104 || cur_id == 105 ||
				                 cur_id == 401 || cur_id == 402 || cur_id == 403 || cur_id == 405);
				/* Require confidence >= 25 (or omitted) so low-confidence crowd noise
				 * (e.g. example.com id=101 confidence=14) does not false-block. */
				if (is_blk_id && (cur_conf < 0 || cur_conf >= 25)) {
					has_block_cat = 1;
				}
				/* The category label is only meaningful at the same confidence: a
				 * crowd rating of 14 still names the category it guessed, and that
				 * name ("malware or viruses", "spam") is what the fleet's keyword
				 * scan reads, so it would mark a clean host as risky. The name is
				 * therefore taken at the confidence of its own category. */
				if (cur_name[0] && (cur_conf < 0 || cur_conf >= 25)) {
					char norm_name[64];
					wot_title_case(cur_name, norm_name, sizeof(norm_name));
					if (cats_len + 1u < sizeof(cats)) {
						int w = snprintf(cats + cats_len, sizeof(cats) - cats_len,
						                 "%s%s", cat_count > 0 ? ", " : "", norm_name);
						if (w > 0) {
							size_t rem = sizeof(cats) - cats_len - 1u;
							cats_len += ((size_t)w < rem) ? (size_t)w : rem;
						}
					}
					cat_count++;
				}
				cur_id = -1;
				cur_conf = -1;
				cur_name[0] = '\0';
				p++;
				continue;
			}
			if (strncmp(p, "\"id\"", 4) == 0) {
				const char *a = wot_skip_ws(p + 4);
				if (*a == ':') cur_id = strtol(wot_skip_ws(a + 1), NULL, 10);
			} else if (strncmp(p, "\"confidence\"", 12) == 0) {
				const char *a = wot_skip_ws(p + 12);
				if (*a == ':') cur_conf = strtol(wot_skip_ws(a + 1), NULL, 10);
			} else if (strncmp(p, "\"name\"", 6) == 0) {
				const char *a = wot_skip_ws(p + 6);
				if (*a == ':') {
					char nm[64] = { 0 };
					if (wot_parse_str(wot_skip_ws(a + 1), nm, sizeof(nm)) == 0 && nm[0]) {
						snprintf(cur_name, sizeof(cur_name), "%s", nm);
					}
				}
			}
			p++;
		}
	}

	/* Top-level rating and confidence (after "childSafety" or last occurrence). */
	long rating = -1;
	const char *rp = wot_find_key(buf, "rating");
	if (rp) rating = strtol(rp, NULL, 10);

	long top_conf = -1;
	const char *tc_p = cp ? wot_find_key(cp, "confidence") : NULL;
	if (!tc_p) tc_p = wot_find_key(buf, "confidence");
	if (tc_p) top_conf = strtol(tc_p, NULL, 10);

	int safety_blocks = (strcmp(safety, "UNSAFE") == 0 || strcmp(safety, "RISKY") == 0 ||
	                     strcmp(safety, "NOT_SAFE") == 0 || strcmp(safety, "MALICIOUS") == 0);
	int child_blocks = (strcmp(child, "NOT_SAFE") == 0 && (top_conf < 0 || top_conf >= 20));
	/* WOT's own SUSPICIOUS rating is only as good as its confidence. A crowd rating
	 * of confidence 21 that names four categories at 5 to 14 confidence each (what
	 * example.com gets) is noise, not a signal: as a WARN with the label
	 * "SUSPICIOUS" it marked a clean host yellow, because the fleet's keyword scan
	 * reads "suspicious" as a risk word. A SUSPICIOUS rating warns from confidence
	 * 30 up, which is where the crowd rating is worth anything. */
	int is_suspicious = (strcmp(safety, "SUSPICIOUS") == 0 && (top_conf < 0 || top_conf >= 30));
	int safety_low_conf = (strcmp(safety, "SUSPICIOUS") == 0 && !is_suspicious);
	int is_unrated = (rating == 0 && top_conf == 0 && cat_count == 0 &&
	                  !safety_blocks && !child_blocks && !has_block_cat &&
	                  !has_blacklist && !is_suspicious);
	/* The safety word is WOT's verdict, not a category. It only reaches the label
	 * when the verdict itself is the risk, so that a host WOT rates SAFE or rates
	 * SUSPICIOUS with no confidence never carries the word "suspicious" as its
	 * category. */
	char safety_norm[32] = { 0 };
	if (safety[0]) wot_title_case(safety, safety_norm, sizeof(safety_norm));
	const char *safety_label = safety_low_conf ? "Low-confidence rating" : safety_norm;
	/* "SAFE" is WOT's verdict, not a category. Shipping it as the category made a
	 * trusted host read as if it were a category name, so an allowed host gets the
	 * verdict in words instead. */
	const char *allow_label = (strcmp(safety, "SAFE") == 0) ? "Trusted" : safety_label;

	if (safety_blocks || child_blocks || has_block_cat || has_blacklist) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         cats[0] ? cats : (has_blacklist ? "Blacklisted" : (safety_norm[0] ? safety_norm : "Uncategorized")));
	} else if (is_suspicious) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "%s",
		         cats[0] ? cats : safety_label);
	} else if (is_unrated) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unrated");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         cats[0] ? cats : (allow_label[0] ? allow_label : "Uncategorized"));
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct wot_resp_buf {
	char data[8192];
	size_t len;
} wot_resp_buf;

static size_t wot_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	wot_resp_buf *rb = (wot_resp_buf *)userdata;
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

static pthread_mutex_t g_wot_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_wot_wid[64] = { 0 };

static int wot_ensure_wid(char *wid_out, size_t cap) {
	pthread_mutex_lock(&g_wot_mu);
	if (g_wot_wid[0]) {
		snprintf(wid_out, cap, "%s", g_wot_wid);
		pthread_mutex_unlock(&g_wot_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_wot_mu);

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	wot_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	const char *reg_url = HOLT_WOT_REGISTER_URL "?nonce=register-1700000000000&lang=en-US&version=5.2.7";
	curl_easy_setopt(curl, CURLOPT_URL, reg_url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wot_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) return -1;

	char id[64] = { 0 };
	if (holt_json_get_string(rb.data, "id", id, sizeof(id)) != 0 || !id[0]) return -1;

	pthread_mutex_lock(&g_wot_mu);
	snprintf(g_wot_wid, sizeof(g_wot_wid), "%s", id);
	snprintf(wid_out, cap, "%s", g_wot_wid);
	pthread_mutex_unlock(&g_wot_mu);
	return 0;
}

static int wot_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_wot_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !wot_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_WOT_SOURCE);

	char wid[64];
	if (wot_ensure_wid(wid, sizeof(wid)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: WOT registerClient failed");
		return -1;
	}

	char iged[2048];
	if (holt_fp_wot_encode_iged(host, iged, sizeof(iged)) != 0) return -1;

	char wid_hdr[96];
	char iged_hdr[2100];
	snprintf(wid_hdr, sizeof(wid_hdr), "wid: %s", wid);
	snprintf(iged_hdr, sizeof(iged_hdr), "iged: %s", iged);

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, wid_hdr);
	headers = curl_slist_append(headers, iged_hdr);
	headers = curl_slist_append(headers, "dch: doef");
	headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");

	wot_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	const char *endpoint = holt_cred_get("HOLT_WOT_SCORE_URL");
	if (!endpoint || !endpoint[0]) endpoint = HOLT_WOT_SCORE_URL;

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, 0L);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, wot_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: WOT HTTP %ld", status);
		return -1;
	}

	return holt_fp_wot_parse_response(host, rb.data, rb.len, out);
}

int holt_fp_wot_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_WOT_SOURCE,
		.auth = "none",
		.check = holt_fp_wot_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_WOT_SLUG, &ops, NULL);
}

#else

int holt_fp_wot_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out) {
	(void)ud; (void)vendor; (void)canonical_url; (void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_wot_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
