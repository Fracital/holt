/*
 * src/c/filter_probe_loilo.c - LoiLo Web Filters fallback categorization probe.
 *
 *   POST https://n.loilo.tv/fallback_api/web_filtering/can_view
 *   Headers:
 *     Content-Type: application/json
 *   Body:
 *     {"url":"https://<host>/","language":"en","is_teacher":false}
 *
 * Student mode (is_teacher:false) is required because teacher mode returns
 * can:true for student-blocked categories such as Gambling (casino.com).
 * Because student mode also returns can:false for uncategorized domains
 * (example.com -> categories:["Uncategorized"]), can:false without a
 * meaningful category is reported as HOLT_VERDICT_UNKNOWN rather than BLOCK.
 */
#include "filter_probe_loilo.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define LOILO_CONNECT_TIMEOUT_MS 2000L
#define LOILO_HTTP_TIMEOUT_MS    4000L
#define LOILO_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

static const char *loilo_skip_ws(const char *p) {
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

static int loilo_is_value_delim(char c) {
	return c == '\0' || c == ',' || c == '}' || c == ']' ||
	       c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int loilo_ci_eq(const char *a, const char *b) {
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

/* Locate the value token after "<key>": in JSON text, skipping string interiors. */
static const char *loilo_find_json_key(const char *buf, const char *key) {
	size_t klen = strlen(key);
	const char *p = buf;
	while ((p = strchr(p, '"')) != NULL) {
		p++;
		if (strncmp(p, key, klen) == 0 && p[klen] == '"') {
			const char *after = loilo_skip_ws(p + klen + 1u);
			if (*after == ':') {
				return loilo_skip_ws(after + 1u);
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

static int loilo_find_bool_key(const char *buf, const char *key, int *out_val) {
	const char *v = loilo_find_json_key(buf, key);
	if (!v) return -1;
	if (strncmp(v, "true", 4) == 0 && loilo_is_value_delim(v[4])) {
		*out_val = 1;
		return 0;
	}
	if (strncmp(v, "false", 5) == 0 && loilo_is_value_delim(v[5])) {
		*out_val = 0;
		return 0;
	}
	return -1;
}

static int loilo_cat_is_uncategorized(const char *cat) {
	if (!cat || !cat[0]) return 1;
	return loilo_ci_eq(cat, "Uncategorized") ||
	       loilo_ci_eq(cat, "Unknown") ||
	       loilo_ci_eq(cat, "None");
}

/*
 * LoiLo abbreviates some of its category names. "SNS" is the one that shows up
 * on every social network, and shipping it as the category made a blocked
 * social host read as "SNS" with no meaning. The full names are here so the
 * label a person reads is the category.
 */
static void loilo_map_category(const char *cat, char *out, size_t out_cap) {
	if (!cat || !out || out_cap == 0) return;

	if (loilo_ci_eq(cat, "SNS")) {
		snprintf(out, out_cap, "Social Networking");
		return;
	}
	if (loilo_ci_eq(cat, "Streaming Media")) {
		snprintf(out, out_cap, "Streaming Media");
		return;
	}
	snprintf(out, out_cap, "%s", cat);
}

/*
 * Parse the "categories" JSON string array into a comma-separated string.
 * Sets *has_meaningful to 1 if at least one non-empty category is not
 * Uncategorized/Unknown/None.
 */
static void loilo_parse_categories(const char *buf, char *out, size_t out_cap,
                                   int *has_meaningful) {
	out[0] = '\0';
	*has_meaningful = 0;

	const char *v = loilo_find_json_key(buf, "categories");
	if (!v || *v != '[') return;

	const char *p = loilo_skip_ws(v + 1);
	size_t out_len = 0;
	int count = 0;

	while (*p && *p != ']') {
		if (*p != '"') break;
		p++;

		char item[128];
		size_t ilen = 0;
		while (*p && *p != '"') {
			char c = *p++;
			if (c == '\\' && *p) {
				c = *p++;
			}
			if (ilen + 1u < sizeof(item)) {
				item[ilen++] = c;
			}
		}
		item[ilen] = '\0';
		if (*p != '"') break;
		p++;

		/* Trim leading and trailing whitespace so blank entries do not count as categories. */
		size_t s = 0;
		while (s < ilen && isspace((unsigned char)item[s])) s++;
		size_t e = ilen;
		while (e > s && isspace((unsigned char)item[e - 1u])) e--;
		item[e] = '\0';
		const char *trimmed = item + s;

		if (trimmed[0] != '\0') {
			if (!loilo_cat_is_uncategorized(trimmed)) {
				*has_meaningful = 1;
			}
			char mapped[128];
			loilo_map_category(trimmed, mapped, sizeof(mapped));
			if (out_len + 1u < out_cap) {
				int w = snprintf(out + out_len, out_cap - out_len, "%s%s",
				                 count > 0 ? ", " : "", mapped);
				if (w > 0) {
					size_t uw = (size_t)w;
					out_len += (uw < out_cap - out_len) ? uw : (out_cap - out_len - 1u);
				}
			}
			count++;
		}

		p = loilo_skip_ws(p);
		if (*p == ',') {
			p = loilo_skip_ws(p + 1);
		} else {
			break;
		}
	}
}

int holt_fp_loilo_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	out->category[0] = '\0';
	if (!body || len == 0) return -1;

	/* Copy into a bounded NUL-terminated buffer so callers passing a non-NUL-terminated
	 * slice cannot trigger out-of-bounds reads in strchr/strncmp. */
	char stack_buf[4096];
	char *buf = stack_buf;
	if (len >= sizeof(stack_buf)) {
		buf = (char *)malloc(len + 1u);
		if (!buf) return -1;
	}
	memcpy(buf, body, len);
	buf[len] = '\0';

	const char *start = loilo_skip_ws(buf);
	if (*start != '{') {
		if (buf != stack_buf) free(buf);
		return -1;
	}

	int can = 0;
	if (loilo_find_bool_key(start, "can", &can) != 0) {
		if (buf != stack_buf) free(buf);
		return -1;
	}

	int categorizing = 0;
	if (loilo_find_bool_key(start, "categorizing", &categorizing) == 0 && categorizing) {
		if (buf != stack_buf) free(buf);
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Categorizing");
		return 0;
	}

	char cats[128];
	int has_meaningful = 0;
	loilo_parse_categories(start, cats, sizeof(cats), &has_meaningful);

	if (buf != stack_buf) free(buf);

	if (can) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", cats[0] ? cats : "Uncategorized");
		return 0;
	}

	/* In student mode, can:false with only "Uncategorized" (or no categories) means
	 * LoiLo has not classified the domain, not that it matched a block category. */
	if (has_meaningful) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", cats);
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s", cats[0] ? cats : "Uncategorized");
	}
	return 0;
}

static int loilo_host_is_safe(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '/') {
			return 0;
		}
	}
	return 1;
}

#ifdef HOLT_HAVE_CURL

typedef struct loilo_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} loilo_resp_buf;

static size_t loilo_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	loilo_resp_buf *rb = (loilo_resp_buf *)userdata;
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

static int loilo_curl_post(void *ud, const char *endpoint,
                           const char *req_body, size_t req_len,
                           char *resp_out, size_t resp_cap,
                           size_t *resp_len_out, long *http_status_out) {
	(void)ud;
	if (!endpoint || !req_body || !resp_out || resp_cap == 0 || !resp_len_out || !http_status_out) {
		return -1;
	}
	resp_out[0] = '\0';
	*resp_len_out = 0;
	*http_status_out = 0;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	loilo_resp_buf rb = { .data = resp_out, .len = 0, .cap = resp_cap };
	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, endpoint);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, LOILO_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)req_len);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, loilo_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, LOILO_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, LOILO_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK) return -1;
	*resp_len_out = rb.len;
	*http_status_out = status;
	return 0;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_loilo_probe_check_with_transport(holt_loilo_http_fn transport, void *transport_ud,
                                             const char *host, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!loilo_host_is_safe(host)) {
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return -1;
	}

	holt_loilo_http_fn fn = transport;
#ifdef HOLT_HAVE_CURL
	if (!fn) fn = loilo_curl_post;
#endif
	if (!fn) {
		snprintf(out->category, sizeof(out->category), "Probe error: LoiLo HTTP unavailable");
		return -1;
	}

	char req_body[640];
	int bn = snprintf(req_body, sizeof(req_body),
	                  "{\"url\":\"https://%s/\",\"language\":\"en\",\"is_teacher\":false}",
	                  host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) {
		snprintf(out->category, sizeof(out->category), "Probe error: LoiLo host too long");
		return -1;
	}

	char body[HOLT_LOILO_RESP_CAP];
	size_t body_len = 0;
	long status = 0;
	if (fn(transport_ud, HOLT_LOILO_ENDPOINT, req_body, (size_t)bn,
	       body, sizeof(body), &body_len, &status) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: LoiLo HTTP failure");
		return -1;
	}
	if (status < 200 || status >= 300 || body_len == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: LoiLo HTTP %ld", status);
		return -1;
	}

	if (holt_fp_loilo_parse_response(body, body_len, out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: LoiLo parse failure");
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "loilo-fallback");
	return 0;
}

int holt_fp_loilo_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	return holt_fp_loilo_probe_check_with_transport(NULL, NULL, host, out);
}

int holt_fp_loilo_register(holt_filter_engine *eng) {
	if (!eng) return -1;
#ifdef HOLT_HAVE_CURL
	holt_filter_provider_ops ops = {
		.name = "loilo-fallback",
		.auth = "none",
		.check = holt_fp_loilo_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_LOILO_SLUG, &ops, NULL);
#else
	return 1;
#endif
}
