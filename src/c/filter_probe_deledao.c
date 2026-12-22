/*
 * src/c/filter_probe_deledao.c - Deledao GetCategory URL check probe.
 *
 *   POST https://cc.deledao.com/GetCategory
 *   Headers:
 *     Content-Type: application/json
 *   Body:
 *     {"version":"1.2","auth":"56afc0786f82c9e6fc4d49b5e63789dd","hostlist":["<host>"]}
 *
 * Response shapes observed live:
 *   - Uncategorized / benign host (e.g. example.com):
 *       {"Version":"1.2","DomainCategoryList":[]}
 *     Empty DomainCategoryList means Deledao has no blocklist or category entry
 *     for the host, so the filter allows it (HOLT_VERDICT_ALLOW, "Allowed").
 *   - Categorized host (e.g. porn.com, google.com):
 *       {"Version":"1.2","DomainCategoryList":[{"Domain":"porn.com","Cats":[105],"Exp":"1d"}]}
 *     Evaluates all IDs in "Cats" against the K-12 policy table.
 */
#include "filter_probe_deledao.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define DL_CONNECT_TIMEOUT_MS 2000L
#define DL_HTTP_TIMEOUT_MS    4000L
#define DL_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

const char *holt_fp_deledao_cat_name(int id, int *is_blocked) {
	if (is_blocked) *is_blocked = 0;
	switch (id) {
	case 0:   return "Uncategorized";
	case 1:   return "Test";
	case 2:   if (is_blocked) *is_blocked = 1; return "Blocked List";
	case 3:   return "Reserved";
	case 4:   return "Allowlist";
	case 20:  return "Business";
	case 21:  return "Education";
	case 22:  return "Reference";
	case 23:  if (is_blocked) *is_blocked = 1; return "Entertainment";
	case 24:  return "News and Media";
	case 25:  return "Government";
	case 26:  return "Military";
	case 27:  return "Political Organizations";
	case 28:  return "Health";
	case 29:  return "Information Technology";
	case 30:  return "Search Engines and Portals";
	case 31:  return "Religion";
	case 32:  if (is_blocked) *is_blocked = 1; return "Shopping";
	case 34:  return "Real Estate";
	case 35:  return "Society and Lifestyles";
	case 36:  if (is_blocked) *is_blocked = 1; return "Brokerage and Trading";
	case 37:  if (is_blocked) *is_blocked = 1; return "Sports";
	case 38:  if (is_blocked) *is_blocked = 1; return "Sports Hunting and Gun Clubs";
	case 39:  if (is_blocked) *is_blocked = 1; return "Personal Websites and Blogs";
	case 40:  return "Email";
	case 41:  return "Content Servers";
	case 42:  if (is_blocked) *is_blocked = 1; return "Streaming Media";
	case 43:  return "File Sharing and Storage";
	case 44:  return "Travel";
	case 45:  return "Vehicles";
	case 46:  return "Finance and Banking";
	case 47:  if (is_blocked) *is_blocked = 1; return "Parked Domain";
	case 51:  if (is_blocked) *is_blocked = 1; return "Proxy and VPN Services";
	case 53:  if (is_blocked) *is_blocked = 1; return "Generative AI";
	case 90:  if (is_blocked) *is_blocked = 1; return "Advertising";
	case 101: return "Abortion";
	case 102: return "Reserved";
	case 103: if (is_blocked) *is_blocked = 1; return "Intimate Apparel";
	case 104: if (is_blocked) *is_blocked = 1; return "Nudity";
	case 105: if (is_blocked) *is_blocked = 1; return "Adult Content";
	case 106: return "Sex Education";
	case 107: if (is_blocked) *is_blocked = 1; return "Drugs";
	case 108: if (is_blocked) *is_blocked = 1; return "Marijuana";
	case 109: if (is_blocked) *is_blocked = 1; return "Gambling";
	case 110: if (is_blocked) *is_blocked = 1; return "Illegal or Questionable";
	case 111: if (is_blocked) *is_blocked = 1; return "Extremist Groups";
	case 112: if (is_blocked) *is_blocked = 1; return "Alcohol and Tobacco";
	case 113: if (is_blocked) *is_blocked = 1; return "Sexuality";
	case 114: if (is_blocked) *is_blocked = 1; return "Tasteless";
	case 115: if (is_blocked) *is_blocked = 1; return "Violence";
	case 116: if (is_blocked) *is_blocked = 1; return "Dating";
	case 117: if (is_blocked) *is_blocked = 1; return "Social Networking";
	case 118: if (is_blocked) *is_blocked = 1; return "Games";
	case 119: if (is_blocked) *is_blocked = 1; return "Weapons";
	case 120: if (is_blocked) *is_blocked = 1; return "Self-harm";
	case 121: return "Educational Games";
	default:  return NULL;
	}
}

static const char *dl_skip_ws(const char *p) {
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

/* Locate the value token after "<key>": in JSON text, skipping string interiors. */
static const char *dl_find_json_key(const char *buf, const char *key) {
	size_t klen = strlen(key);
	const char *p = buf;
	while ((p = strchr(p, '"')) != NULL) {
		p++;
		if (strncmp(p, key, klen) == 0 && p[klen] == '"') {
			const char *after = dl_skip_ws(p + klen + 1u);
			if (*after == ':') {
				return dl_skip_ws(after + 1u);
			}
		}
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p++;
			p++;
		}
		if (*p == '"') p++;
	}
	return NULL;
}

int holt_fp_deledao_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) return -1;

	char *buf = (char *)malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	const char *start = dl_skip_ws(buf);
	if (*start != '{') {
		free(buf);
		return -1;
	}

	const char *cats_val = dl_find_json_key(start, "Cats");
	if (cats_val) {
		if (*cats_val != '[') {
			free(buf);
			return -1;
		}
		const char *p = dl_skip_ws(cats_val + 1);
		int first_id = -1;
		int blocked_id = -1;
		int cat_count = 0;

		while (*p && *p != ']') {
			if (!isdigit((unsigned char)*p)) {
				free(buf);
				return -1;
			}
			char *end = NULL;
			long v = strtol(p, &end, 10);
			if (end == p || v < 0 || v > 100000L) {
				free(buf);
				return -1;
			}
			int id = (int)v;
			if (id > 0) {
				if (first_id < 0) first_id = id;
				int blk = 0;
				(void)holt_fp_deledao_cat_name(id, &blk);
				if (blk && blocked_id < 0) blocked_id = id;
				cat_count++;
			}
			p = dl_skip_ws(end);
			if (*p == ',') {
				p = dl_skip_ws(p + 1);
			} else if (*p != ']') {
				free(buf);
				return -1;
			}
		}
		if (*p != ']') {
			free(buf);
			return -1;
		}
		free(buf);

		if (cat_count == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Allowed");
			return 0;
		}

		int chosen = blocked_id >= 0 ? blocked_id : first_id;
		int is_blocked = 0;
		const char *cname = holt_fp_deledao_cat_name(chosen, &is_blocked);
		if (cname) {
			snprintf(out->category, sizeof(out->category), "%s", cname);
		} else {
			snprintf(out->category, sizeof(out->category), "Category %d", chosen);
		}
		out->verdict = is_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		return 0;
	}

	/* No "Cats" key: accept a valid empty "DomainCategoryList": [] (or null) as ALLOW. */
	const char *dcl_val = dl_find_json_key(start, "DomainCategoryList");
	if (!dcl_val) {
		free(buf);
		return -1;
	}

	if (*dcl_val == '[') {
		const char *p = dl_skip_ws(dcl_val + 1);
		if (*p == ']') {
			free(buf);
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Allowed");
			return 0;
		}
	} else if (strncmp(dcl_val, "null", 4) == 0) {
		free(buf);
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Allowed");
		return 0;
	}

	free(buf);
	return -1;
}

#ifdef HOLT_HAVE_CURL

typedef struct dl_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} dl_resp_buf;

static size_t dl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	dl_resp_buf *rb = (dl_resp_buf *)userdata;
	size_t total = size * nmemb;
	size_t avail = (rb->len < rb->cap - 1u) ? (rb->cap - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

static int dl_host_is_safe_json(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '/') {
			return 0;
		}
	}
	return 1;
}

int holt_fp_deledao_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	if (!dl_host_is_safe_json(host) || !out) return -1;

	/* HOLT_DELEDAO_DEFAULT_AUTH is a vendor-wide public API key shared by all
	 * Deledao deployments (verified 2026-12-20 across shayderrr/idk,
	 * zaka13alt/zakalinkbot, and Sablinova/Sablinova-Cogs), not a per-tenant secret. */
	const char *auth = holt_cred_get("HOLT_DELEDAO_AUTH");
	if (!auth || !auth[0]) auth = HOLT_DELEDAO_DEFAULT_AUTH;
	if (!dl_host_is_safe_json(auth)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: invalid HOLT_DELEDAO_AUTH");
		return -1;
	}

	char req_body[512];
	int bn = snprintf(req_body, sizeof(req_body),
	                  "{\"version\":\"1.2\",\"auth\":\"%s\","
	                  "\"hostlist\":[\"%s\"]}",
	                  auth, host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	char *body = (char *)malloc(HOLT_DELEDAO_RESP_CAP);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	dl_resp_buf rb = { .data = body, .len = 0, .cap = HOLT_DELEDAO_RESP_CAP };

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_DELEDAO_ENDPOINT);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, DL_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)bn);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, dl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, DL_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, DL_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		free(body);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Deledao HTTP failure");
		return -1;
	}

	int prc = holt_fp_deledao_parse_response(rb.data, rb.len, out);
	free(body);
	if (prc != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Deledao parse failure");
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "deledao-api");
	return 0;
}

int holt_fp_deledao_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = "deledao-api",
		.auth = "none",
		.check = holt_fp_deledao_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DELEDAO_SLUG, &ops, NULL);
}

#else

int holt_fp_deledao_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	(void)out;
	return -1;
}

int holt_fp_deledao_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
