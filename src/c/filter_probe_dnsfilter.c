/*
 * src/c/filter_probe_dnsfilter.c - DNSFilter domain categorization probe.
 *
 * Endpoint (verified live 2026-12-20):
 *   GET https://api.dnsfilter.com/v1/domains/user_lookup?fqdn=<percent-encoded-host>
 *   Headers:
 *     Authorization: Token <token>
 *     Accept: application/json
 *
 * Live-verified category table from GET https://api.dnsfilter.com/v1/categories
 * (2026-12-20, zero-auth, 55 categories). Token is read from HOLT_DNSFILTER_TOKEN
 * with a fallback to HOLT_DNSFILTER_TOKEN_FILE; without either the probe is
 * unconfigured and fails closed with HOLT_VERDICT_ERROR.
 */
#include "filter_probe_dnsfilter.h"
#include "holt/filter_creds.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define DF_CONNECT_TIMEOUT_MS 2000L
#define DF_HTTP_TIMEOUT_MS    4000L
#define DF_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"
#define DF_MAX_CATS           16u

/*
 * Source of truth: GET https://api.dnsfilter.com/v1/categories (zero-auth,
 * 55 categories, verified live 2026-12-20). Sorted ascending by category id.
 * Negative vendor sentinels (-1 uncategorized, -2 unknown host) and unmapped
 * ids intentionally return NULL here so callers distinguish official names
 * from unmapped or sentinel ids.
 */
const char *holt_fp_dnsfilter_cat_name(int id) {
	switch (id) {
	case 1:  return "Abortion";
	case 2:  return "Adult Content";
	case 3:  return "Advertising";
	case 4:  return "Alcohol & Tobacco";
	case 5:  return "Blogs & Personal Sites";
	case 6:  return "Business";
	case 7:  return "Webmail & Chat";
	case 8:  return "Dating & Personals";
	case 9:  return "Drugs";
	case 10: return "Economy & Finance";
	case 11: return "Education & Self Help";
	case 12: return "Entertainment";
	case 13: return "Food & Recipes";
	case 14: return "Gambling";
	case 15: return "Games";
	case 16: return "Hacking & Cracking";
	case 17: return "Health";
	case 18: return "Humor";
	case 19: return "Information Technology";
	case 20: return "Jobs & Careers";
	case 21: return "Media Sharing";
	case 22: return "Message Boards & Forums";
	case 23: return "News & Media";
	case 24: return "Parked Sites & Domains";
	case 25: return "Proxy & Filter Avoidance";
	case 26: return "Real Estate";
	case 27: return "Religion";
	case 28: return "Search Engines & Portals";
	case 29: return "Shopping";
	case 30: return "Social Networking";
	case 31: return "Sports";
	case 32: return "Streaming Media";
	case 33: return "Translation Sites";
	case 34: return "Travel";
	case 36: return "Vehicles";
	case 37: return "Virtual Reality";
	case 38: return "Weapons";
	case 39: return "P2P & Illegal";
	case 52: return "Phishing";
	case 54: return "Botnet";
	case 55: return "Cryptomining";
	case 66: return "Malware";
	case 67: return "New Domains";
	case 68: return "Terrorism & Hate";
	case 70: return "Government";
	case 71: return "Trackers";
	case 72: return "Very New Domains";
	case 73: return "Contentious & Misinformation";
	case 74: return "Advertising Lite";
	case 75: return "Trackers Lite";
	case 76: return "Malicious Domain Protection";
	case 77: return "Generative AI Tools";
	case 81: return "Self Harm";
	case 82: return "Newly Observed Domains";
	case 83: return "Suspicious & Deceptive";
	default: return NULL;
	}
}

int holt_fp_dnsfilter_is_blocked_cat(int id) {
	switch (id) {
	case 2:  /* Adult Content */
	case 9:  /* Drugs */
	case 14: /* Gambling */
	case 16: /* Hacking & Cracking */
	case 25: /* Proxy & Filter Avoidance */
	case 38: /* Weapons */
	case 39: /* P2P & Illegal */
	case 52: /* Phishing */
	case 54: /* Botnet */
	case 55: /* Cryptomining */
	case 66: /* Malware */
	case 68: /* Terrorism & Hate */
	case 76: /* Malicious Domain Protection */
	case 81: /* Self Harm */
	case 83: /* Suspicious & Deceptive */
		return 1;
	default:
		return 0;
	}
}

static const char *df_skip_ws(const char *p, const char *end) {
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
		p++;
	}
	return p;
}

static int df_hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

static int df_parse_json_string(const char **pp, const char *end, char *dst, size_t dst_cap) {
	const char *p = *pp;
	if (p >= end || *p != '"') return -1;
	p++;

	size_t out_len = 0;
	while (p < end) {
		char c = *p++;
		if (c == '"') {
			if (dst && dst_cap > 0) dst[out_len] = '\0';
			*pp = p;
			return 0;
		}
		if ((unsigned char)c < 0x20u) return -1;
		if (c == '\\') {
			if (p >= end) return -1;
			char esc = *p++;
			switch (esc) {
			case '"':  c = '"'; break;
			case '\\': c = '\\'; break;
			case '/':  c = '/'; break;
			case 'b':  c = '\b'; break;
			case 'f':  c = '\f'; break;
			case 'n':  c = '\n'; break;
			case 'r':  c = '\r'; break;
			case 't':  c = '\t'; break;
			case 'u': {
				if (end - p < 4) return -1;
				int h0 = df_hex_val(p[0]);
				int h1 = df_hex_val(p[1]);
				int h2 = df_hex_val(p[2]);
				int h3 = df_hex_val(p[3]);
				if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return -1;
				unsigned int cp = ((unsigned int)h0 << 12) | ((unsigned int)h1 << 8) |
				                  ((unsigned int)h2 << 4) | (unsigned int)h3;
				p += 4;
				c = (cp < 0x80u) ? (char)cp : '?';
				break;
			}
			default:
				return -1;
			}
		}
		if (dst && dst_cap > 0 && out_len + 1u < dst_cap) {
			dst[out_len++] = c;
		}
	}
	return -1;
}

static int df_skip_json_value(const char **pp, const char *end, int depth) {
	if (depth > 32) return -1;
	const char *p = df_skip_ws(*pp, end);
	if (p >= end) return -1;

	if (*p == '"') {
		if (df_parse_json_string(&p, end, NULL, 0) != 0) return -1;
		*pp = p;
		return 0;
	}
	if (*p == '{') {
		p++;
		p = df_skip_ws(p, end);
		if (p < end && *p == '}') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			p = df_skip_ws(p, end);
			if (df_parse_json_string(&p, end, NULL, 0) != 0) return -1;
			p = df_skip_ws(p, end);
			if (p >= end || *p != ':') return -1;
			p++;
			if (df_skip_json_value(&p, end, depth + 1) != 0) return -1;
			p = df_skip_ws(p, end);
			if (p >= end) return -1;
			if (*p == '}') {
				*pp = p + 1;
				return 0;
			}
			if (*p != ',') return -1;
			p++;
		}
	}
	if (*p == '[') {
		p++;
		p = df_skip_ws(p, end);
		if (p < end && *p == ']') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			if (df_skip_json_value(&p, end, depth + 1) != 0) return -1;
			p = df_skip_ws(p, end);
			if (p >= end) return -1;
			if (*p == ']') {
				*pp = p + 1;
				return 0;
			}
			if (*p != ',') return -1;
			p++;
		}
	}
	if (end - p >= 4 && memcmp(p, "true", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (end - p >= 5 && memcmp(p, "false", 5) == 0) {
		*pp = p + 5;
		return 0;
	}
	if (end - p >= 4 && memcmp(p, "null", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (*p == '-' || (*p >= '0' && *p <= '9')) {
		if (*p == '-') p++;
		if (p >= end || *p < '0' || *p > '9') return -1;
		while (p < end && *p >= '0' && *p <= '9') p++;
		if (p < end && *p == '.') {
			p++;
			if (p >= end || *p < '0' || *p > '9') return -1;
			while (p < end && *p >= '0' && *p <= '9') p++;
		}
		if (p < end && (*p == 'e' || *p == 'E')) {
			p++;
			if (p < end && (*p == '+' || *p == '-')) p++;
			if (p >= end || *p < '0' || *p > '9') return -1;
			while (p < end && *p >= '0' && *p <= '9') p++;
		}
		*pp = p;
		return 0;
	}
	return -1;
}

/* Parse a JSON string or integer into a signed category ID (including negative sentinels -1, -2). */
static int df_parse_cat_id_value(const char **pp, const char *end, int *out_id) {
	const char *p = df_skip_ws(*pp, end);
	if (p >= end) return -1;
	char buf[32];
	if (*p == '"') {
		if (df_parse_json_string(&p, end, buf, sizeof(buf)) != 0) return -1;
		if (!buf[0]) return -1;
		char *ep = NULL;
		long v = strtol(buf, &ep, 10);
		if (!ep || *ep != '\0' || v < -10000 || v > 10000) return -1;
		*out_id = (int)v;
		*pp = p;
		return 0;
	}
	if (*p == '-' || (*p >= '0' && *p <= '9')) {
		int neg = 0;
		if (*p == '-') {
			neg = 1;
			p++;
			if (p >= end || *p < '0' || *p > '9') return -1;
		}
		long v = 0;
		while (p < end && *p >= '0' && *p <= '9') {
			v = v * 10 + (*p - '0');
			if (v > 10000) return -1;
			p++;
		}
		if (neg) v = -v;
		*out_id = (int)v;
		*pp = p;
		return 0;
	}
	return -1;
}

/* Parse relationships.categories.data array: [{"id":"19","type":"categories"}, ...] */
static int df_parse_categories_array(const char **pp, const char *end, int *ids, size_t max_ids,
                                     size_t *out_count) {
	const char *p = df_skip_ws(*pp, end);
	if (p >= end || *p != '[') return -1;
	p++;
	p = df_skip_ws(p, end);
	*out_count = 0;
	if (p < end && *p == ']') {
		*pp = p + 1;
		return 0;
	}
	for (;;) {
		p = df_skip_ws(p, end);
		if (p >= end || *p != '{') return -1;
		p++;
		p = df_skip_ws(p, end);
		int got_id = 0;
		int cat_id = 0;
		if (p < end && *p == '}') {
			p++;
		} else {
			for (;;) {
				char key[32];
				p = df_skip_ws(p, end);
				if (df_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
				p = df_skip_ws(p, end);
				if (p >= end || *p != ':') return -1;
				p++;
				if (strcmp(key, "id") == 0) {
					if (df_parse_cat_id_value(&p, end, &cat_id) == 0) {
						got_id = 1;
					} else {
						if (df_skip_json_value(&p, end, 0) != 0) return -1;
					}
				} else {
					if (df_skip_json_value(&p, end, 0) != 0) return -1;
				}
				p = df_skip_ws(p, end);
				if (p >= end) return -1;
				if (*p == '}') {
					p++;
					break;
				}
				if (*p != ',') return -1;
				p++;
			}
		}
		if (got_id && *out_count < max_ids) {
			int dup = 0;
			for (size_t i = 0; i < *out_count; i++) {
				if (ids[i] == cat_id) {
					dup = 1;
					break;
				}
			}
			if (!dup) ids[(*out_count)++] = cat_id;
		}
		p = df_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == ']') {
			*pp = p + 1;
			return 0;
		}
		if (*p != ',') return -1;
		p++;
	}
}

static int df_parse_categories_obj(const char **pp, const char *end, int *ids, size_t max_ids,
                                   size_t *out_count, int *found_data) {
	const char *p = df_skip_ws(*pp, end);
	if (p >= end || *p != '{') return -1;
	p++;
	p = df_skip_ws(p, end);
	if (p < end && *p == '}') {
		*pp = p + 1;
		return 0;
	}
	for (;;) {
		char key[32];
		p = df_skip_ws(p, end);
		if (df_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
		p = df_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p++;
		if (strcmp(key, "data") == 0) {
			if (df_parse_categories_array(&p, end, ids, max_ids, out_count) != 0) return -1;
			*found_data = 1;
		} else {
			if (df_skip_json_value(&p, end, 0) != 0) return -1;
		}
		p = df_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == '}') {
			*pp = p + 1;
			return 0;
		}
		if (*p != ',') return -1;
		p++;
	}
}

static int df_parse_relationships_obj(const char **pp, const char *end, int *ids, size_t max_ids,
                                      size_t *out_count, int *found_cats) {
	const char *p = df_skip_ws(*pp, end);
	if (p >= end || *p != '{') return -1;
	p++;
	p = df_skip_ws(p, end);
	if (p < end && *p == '}') {
		*pp = p + 1;
		return 0;
	}
	for (;;) {
		char key[32];
		p = df_skip_ws(p, end);
		if (df_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
		p = df_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p++;
		if (strcmp(key, "categories") == 0) {
			if (df_parse_categories_obj(&p, end, ids, max_ids, out_count, found_cats) != 0) {
				return -1;
			}
		} else {
			if (df_skip_json_value(&p, end, 0) != 0) return -1;
		}
		p = df_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == '}') {
			*pp = p + 1;
			return 0;
		}
		if (*p != ',') return -1;
		p++;
	}
}

static int df_parse_data_obj(const char **pp, const char *end, int *ids, size_t max_ids,
                             size_t *out_count, int *found_cats) {
	const char *p = df_skip_ws(*pp, end);
	if (p >= end || *p != '{') return -1;
	p++;
	p = df_skip_ws(p, end);
	if (p < end && *p == '}') {
		*pp = p + 1;
		return 0;
	}
	for (;;) {
		char key[32];
		p = df_skip_ws(p, end);
		if (df_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
		p = df_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p++;
		if (strcmp(key, "relationships") == 0) {
			if (df_parse_relationships_obj(&p, end, ids, max_ids, out_count, found_cats) != 0) {
				return -1;
			}
		} else {
			if (df_skip_json_value(&p, end, 0) != 0) return -1;
		}
		p = df_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == '}') {
			*pp = p + 1;
			return 0;
		}
		if (*p != ',') return -1;
		p++;
	}
}

int holt_fp_dnsfilter_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	const char *p = df_skip_ws(body, body + len);
	const char *end = body + len;
	if (p >= end || *p != '{') return -1;
	p++;
	p = df_skip_ws(p, end);
	if (p >= end || *p == '}') return -1;

	int ids[DF_MAX_CATS];
	size_t count = 0;
	int found_cats = 0;
	int has_error = 0;

	for (;;) {
		char key[32];
		p = df_skip_ws(p, end);
		if (df_parse_json_string(&p, end, key, sizeof(key)) != 0) return -1;
		p = df_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p++;

		if (strcmp(key, "data") == 0) {
			if (df_parse_data_obj(&p, end, ids, DF_MAX_CATS, &count, &found_cats) != 0) {
				return -1;
			}
		} else if (strcmp(key, "error") == 0 || strcmp(key, "errors") == 0) {
			has_error = 1;
			if (df_skip_json_value(&p, end, 0) != 0) return -1;
		} else {
			if (df_skip_json_value(&p, end, 0) != 0) return -1;
		}

		p = df_skip_ws(p, end);
		if (p >= end) return -1;
		if (*p == '}') {
			p++;
			break;
		}
		if (*p != ',') return -1;
		p++;
	}

	p = df_skip_ws(p, end);
	if (p != end) return -1;
	if (has_error || !found_cats) return -1;

	if (count == 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	int blocked = 0;
	int has_known = 0;
	int has_unknown = 0;
	size_t pos = 0;
	out->category[0] = '\0';
	for (size_t i = 0; i < count; i++) {
		int id = ids[i];
		const char *name = holt_fp_dnsfilter_cat_name(id);
		char tmp[48];
		if (name) {
			has_known = 1;
			if (holt_fp_dnsfilter_is_blocked_cat(id)) blocked = 1;
		} else if (id == -1) {
			/* Vendor sentinel for uncategorized domain; never emit a fabricated category name. */
			name = "Uncategorized (vendor id -1)";
		} else if (id == -2) {
			/* Vendor sentinel for unknown/unresolvable host seen in live lookups. */
			name = "Unknown host (vendor id -2)";
		} else {
			/* Unknown id could be a new or internal blockable category; avoid false ALLOW and
			 * never fabricate a "Category <id>" label. */
			has_unknown = 1;
			snprintf(tmp, sizeof(tmp), "Unmapped (vendor id %d)", id);
			name = tmp;
		}
		int n = snprintf(out->category + pos, sizeof(out->category) - pos, "%s%s",
		                 i > 0 ? ", " : "", name);
		if (n > 0 && (size_t)n < sizeof(out->category) - pos) {
			pos += (size_t)n;
		}
	}

	if (blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else if (has_unknown || !has_known) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

static int df_token_is_clean(const char *tok) {
	if (!tok || !tok[0]) return 0;
	for (const char *p = tok; *p; p++) {
		unsigned char c = (unsigned char)*p;
		/* Reject control characters so a corrupt token file cannot inject HTTP headers. */
		if (c < 0x21u || c == 0x7fu) return 0;
	}
	return 1;
}

int holt_fp_dnsfilter_load_token(char *out, size_t cap) {
	if (!out || cap < 2u) return -1;
	out[0] = '\0';

	const char *env_tok = holt_cred_get("HOLT_DNSFILTER_TOKEN");
	if (env_tok && env_tok[0]) {
		size_t n = strlen(env_tok);
		if (n >= cap || !df_token_is_clean(env_tok)) return -1;
		memcpy(out, env_tok, n + 1u);
		return 0;
	}

	const char *tok_path = holt_cred_get("HOLT_DNSFILTER_TOKEN_FILE");
	if (!tok_path || !tok_path[0]) return -1;

	FILE *fp = fopen(tok_path, "r");
	if (!fp) return -1;

	char raw[1024];
	size_t nread = fread(raw, 1, sizeof(raw) - 1u, fp);
	int f_err = ferror(fp);
	fclose(fp);
	if (f_err || nread == 0) return -1;
	raw[nread] = '\0';

	char *start = raw;
	while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
		start++;
	}
	char *end = raw + nread;
	while (end > start &&
	       (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
		end--;
	}
	*end = '\0';

	size_t len = (size_t)(end - start);
	if (len == 0 || len >= cap || !df_token_is_clean(start)) return -1;
	memcpy(out, start, len + 1u);
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct df_resp_buf {
	char data[HOLT_DNSFILTER_RESP_CAP];
	size_t len;
} df_resp_buf;

static size_t df_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	df_resp_buf *rb = (df_resp_buf *)userdata;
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

static int df_is_safe_host(const char *host) {
	if (!host || !host[0] || strlen(host) > 253u) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_dnsfilter_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	if (!out || !df_is_safe_host(host)) return -1;

	char token[1024];
	if (holt_fp_dnsfilter_load_token(token, sizeof(token)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: HOLT_DNSFILTER_TOKEN and HOLT_DNSFILTER_TOKEN_FILE not set");
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char *enc_host = curl_easy_escape(curl, host, (int)strlen(host));
	if (!enc_host) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char req_url[1024];
	int un = snprintf(req_url, sizeof(req_url), "%s?fqdn=%s", HOLT_DNSFILTER_ENDPOINT, enc_host);
	curl_free(enc_host);
	if (un <= 0 || (size_t)un >= sizeof(req_url)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char auth_hdr[1088];
	int an = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Token %s", token);
	if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	df_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: application/json");
	headers = curl_slist_append(headers, auth_hdr);

	curl_easy_setopt(curl, CURLOPT_URL, req_url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, DF_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, df_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, DF_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, DF_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		return -1;
	}

	if (holt_fp_dnsfilter_parse_response(rb.data, rb.len, out) != 0) {
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "dnsfilter-api");
	return 0;
}

int holt_fp_dnsfilter_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	char token[1024];
	if (holt_fp_dnsfilter_load_token(token, sizeof(token)) != 0) return 1;
	holt_filter_provider_ops ops = {
		.name = "dnsfilter-api",
		.auth = "env",
		.check = holt_fp_dnsfilter_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_DNSFILTER_SLUG, &ops, NULL);
}

#else

int holt_fp_dnsfilter_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	}
	return -1;
}

int holt_fp_dnsfilter_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
