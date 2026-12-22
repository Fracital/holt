/*
 * src/c/filter_probe_secondtenant.c - Second-tenant probes for AristotleK12
 * and ContentKeeper, plus the ContentKeeper re_u.cgi HTML verdict parser.
 */
#include "filter_probe_goguardian.h"
#include "holt/filter_creds.h"
#include "filter_probe_lstenant.h"
#include "filter_probe_netsupport.h"
#include "filter_probe_secondtenant.h"
#include "filter_probe_zeroroute.h"
#include "filter_probe_nsw.h"
#include "holt/filter_probe_parsers.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define CK2_CONNECT_TIMEOUT_MS 2000L
#define CK2_HTTP_TIMEOUT_MS    4000L
#define CK2_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

static int st_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
			return 0;
		}
	}
	return 1;
}

static int st_ci_prefix(const char *s, size_t rem, const char *lit) {
	size_t n = strlen(lit);
	if (rem < n) return 0;
	for (size_t i = 0; i < n; i++) {
		if (tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i])) {
			return 0;
		}
	}
	return 1;
}

static void st_decode_html_text(const char *src, size_t src_len, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	size_t oi = 0;
	size_t i = 0;
	while (i < src_len && oi + 1u < out_cap) {
		if (src[i] == '&') {
			size_t rem = src_len - i;
			if (st_ci_prefix(src + i, rem, "&amp;")) {
				out[oi++] = '&';
				i += 5u;
				continue;
			}
			if (st_ci_prefix(src + i, rem, "&nbsp;")) {
				out[oi++] = ' ';
				i += 6u;
				continue;
			}
			if (st_ci_prefix(src + i, rem, "&lt;")) {
				out[oi++] = '<';
				i += 4u;
				continue;
			}
			if (st_ci_prefix(src + i, rem, "&gt;")) {
				out[oi++] = '>';
				i += 4u;
				continue;
			}
			if (st_ci_prefix(src + i, rem, "&quot;")) {
				out[oi++] = '"';
				i += 6u;
				continue;
			}
		}
		out[oi++] = src[i++];
	}
	out[oi] = '\0';

	/* Trim leading and trailing ASCII whitespace. */
	size_t start = 0;
	while (out[start] && isspace((unsigned char)out[start])) start++;
	size_t end = strlen(out);
	while (end > start && isspace((unsigned char)out[end - 1u])) end--;
	if (start > 0) {
		memmove(out, out + start, end - start);
	}
	out[end - start] = '\0';
}

/*
 * Scan forward past a <style>...</style> or <script>...</script> block so CSS
 * declarations or inline JS strings cannot be mistaken for a verdict cell.
 */
static size_t st_skip_block(const char *body, size_t len, size_t pos, const char *close_tag) {
	size_t clen = strlen(close_tag);
	for (size_t i = pos; i + clen <= len; i++) {
		if (body[i] == '<' && st_ci_prefix(body + i, len - i, close_tag)) {
			size_t j = i + clen;
			while (j < len && body[j] != '>') j++;
			return j < len ? j + 1u : len;
		}
	}
	return len;
}

int holt_fp_ck_reu_parse_html(const char *body, size_t len, holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper re_u.cgi empty response");
		return -1;
	}

	/*
	 * ContentKeeper re_u.cgi emits the verdict inside a styled cell whose
	 * attribute ends with either:
	 *   color: #ff0000;'>CATEGORY   (blocked)
	 *   color: Blue;'>CATEGORY      (allowed)
	 * Match the attribute-terminated verdict marker outside <style>/<script>
	 * blocks and extract the text node up to the next HTML tag.
	 */
	size_t i = 0;
	while (i < len) {
		if (body[i] == '<') {
			size_t rem = len - i;
			if (st_ci_prefix(body + i, rem, "<style")) {
				i = st_skip_block(body, len, i + 6u, "</style");
				continue;
			}
			if (st_ci_prefix(body + i, rem, "<script")) {
				i = st_skip_block(body, len, i + 7u, "</script");
				continue;
			}
		}

		if (tolower((unsigned char)body[i]) == 'c' &&
		    st_ci_prefix(body + i, len - i, "color:")) {
			size_t p = i + 6u;
			while (p < len && (body[p] == ' ' || body[p] == '\t')) p++;

			int matched_verdict = -1;
			if (st_ci_prefix(body + p, len - p, "#ff0000")) {
				matched_verdict = HOLT_VERDICT_BLOCK;
				p += 7u;
			} else if (st_ci_prefix(body + p, len - p, "blue")) {
				matched_verdict = HOLT_VERDICT_ALLOW;
				p += 4u;
			}

			if (matched_verdict >= 0) {
				while (p < len && (body[p] == ' ' || body[p] == '\t')) p++;
				if (p < len && body[p] == ';') p++;
				while (p < len && (body[p] == ' ' || body[p] == '\t')) p++;
				if (p + 1u < len && (body[p] == '\'' || body[p] == '"') &&
				    body[p + 1u] == '>') {
					size_t text_start = p + 2u;
					size_t text_end = text_start;
					while (text_end < len && body[text_end] != '<') text_end++;

					char cat[128];
					st_decode_html_text(body + text_start, text_end - text_start,
					                    cat, sizeof(cat));
					if (cat[0] != '\0') {
						out->verdict = (enum holt_filter_verdict)matched_verdict;
						snprintf(out->category, sizeof(out->category), "%s", cat);
						return 0;
					}
				}
			}
		}
		i++;
	}

	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category),
	         "Probe error: ContentKeeper re_u.cgi verdict not found");
	return -1;
}

int holt_fp_aristotle2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *api_host = holt_cred_get("HOLT_ARISTOTLE_HOST2");
	if (!api_host || !api_host[0]) api_host = HOLT_ARISTOTLE2_DEFAULT_HOST;
	const char *secret = holt_cred_get("HOLT_ARISTOTLE_SECRET2");
	if (!secret || !secret[0]) secret = HOLT_ARISTOTLE2_DEFAULT_SECRET;

	int rc = holt_fp_aristotle_check_tenant(api_host, secret, host, out);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "aristotle-ws-b");
	}
	return rc;
}

int holt_fp_aristotle3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *api_host = holt_cred_get("HOLT_ARISTOTLE_HOST3");
	if (!api_host || !api_host[0]) api_host = HOLT_ARISTOTLE3_DEFAULT_HOST;
	const char *secret = holt_cred_get("HOLT_ARISTOTLE_SECRET3");
	if (!secret || !secret[0]) secret = HOLT_ARISTOTLE3_DEFAULT_SECRET;

	int rc = holt_fp_aristotle_check_tenant(api_host, secret, host, out);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "aristotle-ws-c");
	}
	return rc;
}

#ifdef HOLT_HAVE_CURL

typedef struct ck2_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} ck2_resp_buf;

static size_t ck2_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	ck2_resp_buf *rb = (ck2_resp_buf *)userdata;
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

int holt_fp_contentkeeper2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	if (!host || !out || !st_is_safe_host(host)) return -1;

	const char *ck_host = holt_cred_get("HOLT_CONTENTKEEPER_HOST2");
	if (!ck_host || !ck_host[0]) ck_host = HOLT_CONTENTKEEPER2_DEFAULT_HOST;
	if (!st_is_safe_host(ck_host)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: invalid HOLT_CONTENTKEEPER_HOST2");
		return -1;
	}

	char url[512];
	int un = snprintf(url, sizeof(url), "https://%s%s", ck_host, HOLT_CONTENTKEEPER2_REU_PATH);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	char req_body[1024];
	int bn = snprintf(req_body, sizeof(req_body),
	                  "USER=&URL_AREA=%s&NUM_SUBMIT_URL=1&SEL_1=29&CAT_1=-1"
	                  "&URL_1=%s&DAT_1=Global&SUBMIT_SITE_SECOND_CANCEL=Cancel",
	                  host, host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	char *body = (char *)malloc(HOLT_CONTENTKEEPER2_RESP_CAP);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	ck2_resp_buf rb = { .data = body, .len = 0, .cap = HOLT_CONTENTKEEPER2_RESP_CAP };

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, CK2_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)bn);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ck2_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, CK2_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, CK2_HTTP_TIMEOUT_MS);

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
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper re_u.cgi HTTP failure");
		return -1;
	}

	int prc = holt_fp_ck_reu_parse_html(rb.data, rb.len, out);
	free(body);
	if (prc != 0) return -1;

	snprintf(out->source, sizeof(out->source), "contentkeeper-reu");
	return 0;
}

#else

int holt_fp_contentkeeper2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper re_u.cgi needs libcurl");
	}
	return -1;
}

#endif /* HOLT_HAVE_CURL */

/* ---- ContentKeeper sync second tenants (ee1126 and UK pool) ---------------------------------- */

/* Three live UK sync responders share the same UK regional policy, so one
 * pooled entry cycles across them for failover without tripling registry slots. */
static const char *const k_ck_uk_servers[] = {
	"http://2ad5d0.pa.ep.uk.contentkeeper.net",
	"http://877981.pa.ep.uk.contentkeeper.net",
	"http://a95453.pa.ep.uk.contentkeeper.net",
};

static unsigned g_ck_uk_rr = 0;

size_t holt_fp_contentkeeper_uk_server_count(void) {
	return sizeof(k_ck_uk_servers) / sizeof(k_ck_uk_servers[0]);
}

const char *holt_fp_contentkeeper_uk_server(size_t index) {
	if (index >= holt_fp_contentkeeper_uk_server_count()) return NULL;
	return k_ck_uk_servers[index];
}

static int ck_sync_check_server(const char *ck_server, const char *source_tag,
                                const char *host, holt_filter_result *out) {
	if (!host || !out || !st_is_safe_host(host)) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!ck_server || !ck_server[0]) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper sync server missing");
		return -1;
	}

#if defined(HOLT_HAVE_CURL) && defined(HOLT_HAVE_OPENSSL_CRYPTO)
	char server_buf[256];
	const char *base_url = ck_server;
	if (strncmp(ck_server, "http://", 7u) != 0 && strncmp(ck_server, "https://", 8u) != 0) {
		if (!st_is_safe_host(ck_server)) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: invalid ContentKeeper sync server");
			return -1;
		}
		int sn = snprintf(server_buf, sizeof(server_buf), "http://%s", ck_server);
		if (sn <= 0 || (size_t)sn >= sizeof(server_buf)) return -1;
		base_url = server_buf;
	}

	const char *ck_pub = holt_cred_get("HOLT_CONTENTKEEPER_PUBLIC_KEY");
	if (!ck_pub || !ck_pub[0]) ck_pub = HOLT_CONTENTKEEPER_SYNC_PUBLIC_KEY;

	char plaintext[512];
	int pn = snprintf(plaintext, sizeof(plaintext),
	                  "<a>probe@example.invalid</a><i>1</i><os>1</os><c>%s</c>", host);
	if (pn <= 0 || (size_t)pn >= sizeof(plaintext)) return -1;

	char payload[1024];
	if (holt_fp_ck_encrypt_container(plaintext, payload, sizeof(payload)) != 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper sync encrypt failure");
		return -1;
	}

	/* Angle brackets and base64 stay raw; percent-encoding makes the sync
	 * responder return its banner string instead of an encrypted policy body. */
	char url[2048];
	int un = snprintf(url, sizeof(url), "%s/?sPol=<e>%s</e><g>%s</g>",
	                  base_url, ck_pub, payload);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	const size_t body_cap = 8192u;
	char *body = (char *)malloc(body_cap);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	ck2_resp_buf rb = { .data = body, .len = 0, .cap = body_cap };
	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, CK2_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ck2_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 2L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, CK2_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, CK2_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status < 200 || status >= 300 || rb.len == 0) {
		free(body);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper sync HTTP failure");
		return -1;
	}

	char plain[4096];
	if (holt_fp_ck_decrypt_container(body, plain, sizeof(plain)) != 0) {
		free(body);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper sync decrypt failure");
		return -1;
	}
	free(body);

	int prc = holt_fp_contentkeeper_parse_reply(plain, strlen(plain), out);
	if (prc != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: ContentKeeper sync parse failure");
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "%s", source_tag);
	return 0;
#else
	(void)source_tag;
	snprintf(out->category, sizeof(out->category),
	         "Probe error: ContentKeeper sync needs libcurl and OpenSSL");
	return -1;
#endif
}

int holt_fp_contentkeeper3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *ck_server = holt_cred_get("HOLT_CONTENTKEEPER_SERVER3");
	if (!ck_server || !ck_server[0]) ck_server = HOLT_CONTENTKEEPER3_DEFAULT_SERVER;
	return ck_sync_check_server(ck_server, "contentkeeper-sync-c", host, out);
}

int holt_fp_contentkeeper_uk_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                         const char *canonical_url, const char *host,
                                         holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *override = holt_cred_get("HOLT_CONTENTKEEPER_SERVER_UK");
	if (override && override[0]) {
		return ck_sync_check_server(override, "contentkeeper-sync-uk", host, out);
	}

	size_t n = holt_fp_contentkeeper_uk_server_count();
	unsigned start = __atomic_fetch_add(&g_ck_uk_rr, 1u, __ATOMIC_RELAXED);
	for (size_t i = 0; i < n; i++) {
		const char *srv = k_ck_uk_servers[(start + i) % n];
		if (ck_sync_check_server(srv, "contentkeeper-sync-uk", host, out) == 0) {
			return 0;
		}
	}
	return -1;
}

int holt_fp_netsweeper_demo_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                        const char *canonical_url, const char *host,
                                        holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *node = holt_cred_get("HOLT_NETSWEEPER_DEMO_HOST");
	if (!node || !node[0]) node = holt_cred_get("HOLT_LANSCHOOL_DEMO_HOST");
	if (!node || !node[0]) node = HOLT_NETSWEEPER_DEMO_HOST;
	const char *group_id = holt_cred_get("HOLT_LANSCHOOL_GROUP_ID");
	if (!group_id || !group_id[0]) group_id = HOLT_NSW_DEFAULT_GROUP_ID;

	/* demo.netsweeper.com:3431 verifies strictly over TLS. */
	int rc = holt_fp_nsw_check_node(node, group_id, 0, host, out, NULL);
	if (rc == 0 && out) {
		snprintf(out->source, sizeof(out->source), "%s", HOLT_NETSWEEPER_DEMO_SOURCE);
	}
	return rc;
}

/* ---- Structured metadata for staged second-tenant entries ------------------------------------ */

static const holt_fp_secondtenant_meta k_st_meta[] = {
	{
		.key = HOLT_IBOSS3_SLUG,
		.display_name = HOLT_IBOSS3_DISPLAY_NAME,
		.vendor = HOLT_IBOSS3_PRIMARY_SLUG,
		.host = HOLT_IBOSS3_DEFAULT_CLUSTER,
		.alt_host = HOLT_IBOSS2_DEFAULT_CLUSTER,
		.port = 8026u,
		.tls_posture = "tls-strict",
		.method = "GET",
		.path = "/json/mobileClient/performUrlFiltering",
		.credential_const = "securityKey=" HOLT_IBOSS_DEFAULT_KEY
		                    "; tenant=124891/711; sibling=122542/1393",
		.category_vocab = "iboss-filtering (blockReason, categoryName, groupName)",
		.source_tag = "iboss-api-c",
		.credential_env_var = "HOLT_IBOSS_SECURITY_KEY,HOLT_IBOSS_CLUSTER3",
	},
	{
		.key = HOLT_IBOSS2_SLUG,
		.display_name = HOLT_IBOSS2_DISPLAY_NAME,
		.vendor = HOLT_IBOSS2_PRIMARY_SLUG,
		.host = HOLT_IBOSS2_DEFAULT_CLUSTER,
		.alt_host = HOLT_IBOSS3_DEFAULT_CLUSTER,
		.port = 8026u,
		.tls_posture = "tls-strict",
		.method = "GET",
		.path = "/json/mobileClient/performUrlFiltering",
		.credential_const = "securityKey=" HOLT_IBOSS_DEFAULT_KEY
		                    "; tenant=122542/1393; sibling=124891/711",
		.category_vocab = "iboss-filtering (blockReason, categoryName, groupName)",
		.source_tag = "iboss-api-b",
		.credential_env_var = "HOLT_IBOSS_SECURITY_KEY,HOLT_IBOSS_CLUSTER2",
	},
	{
		.key = HOLT_LINEWIZE_NZ_SLUG,
		.display_name = HOLT_LINEWIZE_NZ_DISPLAY_NAME,
		.vendor = HOLT_LINEWIZE_NZ_PRIMARY_SLUG,
		.host = "mvgateway.syd-1.linewize.net",
		.alt_host = NULL,
		.port = 443u,
		.tls_posture = "tls-strict",
		.method = "GET",
		.path = "/get/verdict",
		.credential_const = "deviceid=" HOLT_LINEWIZE_NZ_DEFAULT_DEVICE_ID
		                    " (18 verified .school.nz tenants); cev=3.3.0",
		.category_vocab = "sphirewall.{theme,category,subcategory} (27 blocked signatures)",
		.source_tag = "linewize-api-nz",
		.credential_env_var = "HOLT_LINEWIZE_DEVICE_ID_NZ,HOLT_LINEWIZE_BASE_URL_NZ",
	},
	{
		.key = HOLT_BLOCKSI_V2_SLUG,
		.display_name = HOLT_BLOCKSI_V2_DISPLAY_NAME,
		.vendor = HOLT_BLOCKSI_V2_PRIMARY_SLUG,
		.host = "api.blocksi.net",
		.alt_host = NULL,
		.port = 443u,
		.tls_posture = "tls-strict",
		.method = "POST",
		.path = "/v2/url-classifier-llm/full-url-existence",
		.credential_const = HOLT_BLOCKSI_V2_DEFAULT_AUTH_HEADER,
		.category_vocab = "blocksi-ai-v2 (89 categories; undefined -> UNKNOWN)",
		.source_tag = "blocksi-v2",
		.credential_env_var = "HOLT_BLOCKSI_V2_AUTH",
	},
	{
		.key = HOLT_CONTENTKEEPER3_SLUG,
		.display_name = HOLT_CONTENTKEEPER3_DISPLAY_NAME,
		.vendor = HOLT_CONTENTKEEPER3_PRIMARY_SLUG,
		.host = "ee1126.pa.ep.contentkeeper.net",
		.alt_host = "c93600.pa.ep.contentkeeper.net",
		.port = 80u,
		.tls_posture = "plaintext-http-aes256cbc",
		.method = "GET",
		.path = "/?sPol=<e>ycyxT-S</e><g>...</g>",
		.credential_const = "publicKey=" HOLT_CONTENTKEEPER_SYNC_PUBLIC_KEY
		                    "; tenant=ee1126 (primary=c93600)",
		.category_vocab = "contentkeeper-sync (status, catDesc)",
		.source_tag = "contentkeeper-sync-c",
		.credential_env_var = "HOLT_CONTENTKEEPER_PUBLIC_KEY,HOLT_CONTENTKEEPER_PASSWORD,"
		                      "HOLT_CONTENTKEEPER_SERVER3",
	},
	{
		.key = HOLT_NETSWEEPER_DEMO_SLUG,
		.display_name = HOLT_NETSWEEPER_DEMO_DISPLAY_NAME,
		.vendor = HOLT_NETSWEEPER_DEMO_PRIMARY_SLUG,
		.host = HOLT_NETSWEEPER_DEMO_HOST,
		.alt_host = NULL,
		.port = HOLT_NSW_DEFAULT_PORT,
		.tls_posture = "tls-strict",
		.method = "GET",
		.path = "/<base64url(001 <url> - - - <group_id>)>",
		.credential_const = "group_id=" HOLT_NSW_DEFAULT_GROUP_ID,
		.category_vocab = "netsweeper-cat-id (788 renderer-confirmed categories)",
		.source_tag = HOLT_NETSWEEPER_DEMO_SOURCE,
		.credential_env_var = "HOLT_NETSWEEPER_DEMO_HOST,HOLT_LANSCHOOL_GROUP_ID",
	},
};

size_t holt_fp_secondtenant_meta_count(void) {
	return sizeof(k_st_meta) / sizeof(k_st_meta[0]);
}

const holt_fp_secondtenant_meta *holt_fp_secondtenant_meta_at(size_t index) {
	if (index >= holt_fp_secondtenant_meta_count()) return NULL;
	return &k_st_meta[index];
}

const holt_fp_secondtenant_meta *holt_fp_secondtenant_meta_find(const char *key) {
	if (!key || !key[0]) return NULL;
	size_t n = holt_fp_secondtenant_meta_count();
	for (size_t i = 0; i < n; i++) {
		if (strcmp(k_st_meta[i].key, key) == 0) {
			return &k_st_meta[i];
		}
	}
	return NULL;
}

/* ---- Explicit cross-check pairing table & tautology guard ------------------------------------ */

static const holt_fp_crosscheck_pair k_xc_pairs[] = {
	{
		.primary_slug = "aristotlek12",
		.secondary_slug = HOLT_ARISTOTLE3_SLUG,
		.primary_endpoint = "lenape.aristotleinsight.com:443/wss/wf",
		.secondary_endpoint = "aims.aristotleinsight.com:443/wss/wf",
		.disagreement_meaning = "Tenant policy divergence between Lenape and AIMS (9/29 hosts, clean on example.com)",
	},
	{
		.primary_slug = "contentkeeper",
		.secondary_slug = HOLT_CONTENTKEEPER3_SLUG,
		.primary_endpoint = "c93600.pa.ep.contentkeeper.net:80",
		.secondary_endpoint = "ee1126.pa.ep.contentkeeper.net:80",
		.disagreement_meaning = "Sync policy divergence between c93600 and ee1126 (12/29 hosts)",
	},
	{
		.primary_slug = "lightspeed",
		.secondary_slug = HOLT_LSTENANT2_SLUG,
		.primary_endpoint = "production-gc.lsfilter.com/62-2124-A000",
		.secondary_endpoint = "production-gc.lsfilter.com/62-2201-A000",
		.disagreement_meaning = "District policy divergence between Evergreen PS and Beaverton SD",
	},
	{
		.primary_slug = "blocksi",
		.secondary_slug = HOLT_BLOCKSI_AI_SLUG,
		.primary_endpoint = "service1.blocksi.net/getRating.json",
		.secondary_endpoint = "api.blocksi.net/url-classifier-llm/predict_url",
		.disagreement_meaning = "Web v1 rating table vs AI LLM classifier divergence",
	},
	{
		.primary_slug = "iboss",
		.secondary_slug = HOLT_IBOSS2_SLUG,
		.primary_endpoint = "cn1759617341-vnsg10840.ibosscloud.com:8026",
		.secondary_endpoint = "cn-1174729911-vnsg11510.ibosscloud.com:8026",
		.disagreement_meaning = "Tenant policy divergence between primary cluster and 122542/1393",
	},
	{
		.primary_slug = "securly",
		.secondary_slug = HOLT_SECURLY2_SLUG,
		.primary_endpoint = "www.securly.com/crextn",
		.secondary_endpoint = "useast-www.securly.com/crextn",
		.disagreement_meaning = "Regional broker policy divergence between default and US-East",
	},
	{
		.primary_slug = "linewize",
		.secondary_slug = HOLT_LINEWIZE2_SLUG,
		.primary_endpoint = "mvgateway.syd-1.linewize.net/primary",
		.secondary_endpoint = "mvgateway.syd-1.linewize.net/PHYS-SMIC-US-0000-3190",
		.disagreement_meaning = "Device policy divergence between primary and PHYS-SMIC-US-0000-3190",
	},
	{
		.primary_slug = "lanschool",
		.secondary_slug = "lanschool_b",
		.primary_endpoint = "demo.netsweeper.com:3431",
		.secondary_endpoint = "filter.wavenetcloud.netsweeper.com:3431",
		.disagreement_meaning = "District policy divergence between vendor demo and wavenetcloud (15/29 hosts)",
	},
	{
		.primary_slug = "goguardian",
		.secondary_slug = HOLT_GG2_SLUG,
		.primary_endpoint = "panther.goguardian.com/primary",
		.secondary_endpoint = "panther.goguardian.com/albuquerque",
		.disagreement_meaning = "District policy divergence between primary orgRand and Albuquerque",
	},
	{
		.primary_slug = "netsupport",
		.secondary_slug = HOLT_NETSUPPORT_CTIRU_SLUG,
		.primary_endpoint = "api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig",
		.secondary_endpoint = "offline/netsupport/Data/ctiru.txt",
		.disagreement_meaning = "Per-school restriction policy vs offline UK CTIRU blocklist",
	},
};

static void st_normalize_endpoint(const char *in, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	out[0] = '\0';
	if (!in) return;
	while (*in == ' ' || *in == '\t') in++;
	if (st_ci_prefix(in, strlen(in), "https://")) {
		in += 8u;
	} else if (st_ci_prefix(in, strlen(in), "http://")) {
		in += 7u;
	} else if (st_ci_prefix(in, strlen(in), "wss://")) {
		in += 6u;
	} else if (st_ci_prefix(in, strlen(in), "ws://")) {
		in += 5u;
	}
	size_t len = strlen(in);
	while (len > 0 && (in[len - 1u] == '/' || in[len - 1u] == ' ' || in[len - 1u] == '\t')) {
		len--;
	}
	if (len >= out_cap) len = out_cap - 1u;
	for (size_t i = 0; i < len; i++) {
		out[i] = (char)tolower((unsigned char)in[i]);
	}
	out[len] = '\0';
}

int holt_fp_secondtenant_endpoints_equal(const char *a, const char *b) {
	if (!a || !a[0] || !b || !b[0]) return 0;
	char na[256];
	char nb[256];
	st_normalize_endpoint(a, na, sizeof(na));
	st_normalize_endpoint(b, nb, sizeof(nb));
	return na[0] != '\0' && strcmp(na, nb) == 0;
}

size_t holt_fp_secondtenant_pair_count(void) {
	return sizeof(k_xc_pairs) / sizeof(k_xc_pairs[0]);
}

const holt_fp_crosscheck_pair *holt_fp_secondtenant_pair_at(size_t index) {
	if (index >= holt_fp_secondtenant_pair_count()) return NULL;
	return &k_xc_pairs[index];
}

const holt_fp_crosscheck_pair *holt_fp_secondtenant_pair_find(const char *primary_slug) {
	if (!primary_slug || !primary_slug[0]) return NULL;
	size_t n = holt_fp_secondtenant_pair_count();
	for (size_t i = 0; i < n; i++) {
		if (strcmp(k_xc_pairs[i].primary_slug, primary_slug) == 0) {
			return &k_xc_pairs[i];
		}
	}
	return NULL;
}

static int st_is_tautological_pair(const char *primary_slug, const char *second_slug) {
	if (!primary_slug || !primary_slug[0] || !second_slug || !second_slug[0]) return 1;
	if (strcmp(second_slug, primary_slug) == 0) return 1;
	const holt_fp_crosscheck_pair *pair = holt_fp_secondtenant_pair_find(primary_slug);
	const holt_fp_secondtenant_meta *meta = holt_fp_secondtenant_meta_find(second_slug);
	if (pair && pair->primary_endpoint && meta && meta->host && meta->host[0]) {
		char sec_ep[256];
		if (meta->port > 0) {
			snprintf(sec_ep, sizeof(sec_ep), "%s:%u", meta->host, (unsigned)meta->port);
		} else {
			snprintf(sec_ep, sizeof(sec_ep), "%s", meta->host);
		}
		if (holt_fp_secondtenant_endpoints_equal(pair->primary_endpoint, sec_ep)) {
			return 1;
		}
	}
	return 0;
}

static int st_entry_is_tautological_for_primary(const holt_fp_secondtenant_entry *entry) {
	if (!entry) return 1;
	return st_is_tautological_pair(entry->primary_slug, entry->slug);
}

/* ---- Second-tenant registry ------------------------------------------------------------------ */

/* Raised from 32 to 64 because 21 direct entries plus 16 Netsweeper district
 * entries (37 total) exceed the original 32-slot capacity. */
#define ST_MAX_ENTRIES 64u

static pthread_mutex_t g_st_mu = PTHREAD_MUTEX_INITIALIZER;
static holt_fp_secondtenant_entry g_st_entries[ST_MAX_ENTRIES];
static size_t g_st_count = 0;

static int st_register_entry_locked(const holt_fp_secondtenant_entry *entry) {
	if (!entry || !entry->slug || !entry->slug[0] || !entry->primary_slug ||
	    !entry->primary_slug[0] || !entry->ops.check) {
		return -1;
	}
	if (strcmp(entry->slug, entry->primary_slug) == 0) {
		fprintf(stderr,
		        "holt: rejecting tautological second-tenant registration: slug \"%s\" equals primary_slug\n",
		        entry->slug);
		return -1;
	}
	for (size_t i = 0; i < g_st_count; i++) {
		if (strcmp(g_st_entries[i].slug, entry->slug) == 0) {
			g_st_entries[i] = *entry;
			return 0;
		}
	}
	if (g_st_count < ST_MAX_ENTRIES) {
		g_st_entries[g_st_count++] = *entry;
		return 0;
	}
	return -1;
}

int holt_fp_secondtenant_register(const holt_fp_secondtenant_entry *entry) {
	pthread_mutex_lock(&g_st_mu);
	int rc = st_register_entry_locked(entry);
	pthread_mutex_unlock(&g_st_mu);
	return rc;
}

int holt_fp_secondtenant_register_pair(const holt_fp_secondtenant_entry *entry,
                                       const char *primary_endpoint,
                                       const char *secondary_endpoint,
                                       char *err_out, size_t err_cap) {
	if (err_out && err_cap > 0) err_out[0] = '\0';
	if (!entry || !entry->slug || !entry->slug[0] || !entry->primary_slug ||
	    !entry->primary_slug[0] || !entry->ops.check) {
		if (err_out && err_cap > 0) {
			snprintf(err_out, err_cap, "invalid second-tenant entry");
		}
		return -1;
	}
	if (strcmp(entry->slug, entry->primary_slug) == 0) {
		if (err_out && err_cap > 0) {
			snprintf(err_out, err_cap,
			         "tautological cross-check pair: slug \"%s\" equals primary_slug",
			         entry->slug);
		} else {
			fprintf(stderr,
			        "holt: rejecting tautological cross-check pair: slug \"%s\" equals primary_slug\n",
			        entry->slug);
		}
		return -1;
	}
	if (holt_fp_secondtenant_endpoints_equal(primary_endpoint, secondary_endpoint)) {
		if (err_out && err_cap > 0) {
			snprintf(err_out, err_cap,
			         "tautological cross-check pair: %s primary and %s share endpoint %s",
			         entry->primary_slug, entry->slug,
			         secondary_endpoint ? secondary_endpoint : "(empty)");
		} else {
			fprintf(stderr,
			        "holt: rejecting tautological cross-check pair: %s primary and %s share endpoint %s\n",
			        entry->primary_slug, entry->slug,
			        secondary_endpoint ? secondary_endpoint : "(empty)");
		}
		return -1;
	}
	return holt_fp_secondtenant_register(entry);
}

int holt_fp_secondtenant_register_all(void) {
#ifdef HOLT_HAVE_CURL
	static const holt_fp_secondtenant_entry aristotle2 = {
		.slug = HOLT_ARISTOTLE2_SLUG,
		.primary_slug = HOLT_ARISTOTLE2_PRIMARY_SLUG,
		.display_name = HOLT_ARISTOTLE2_DISPLAY_NAME,
		.ops = {
			.name = "aristotle-ws-b",
			.auth = "none",
			.check = holt_fp_aristotle2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry aristotle3 = {
		.slug = HOLT_ARISTOTLE3_SLUG,
		.primary_slug = HOLT_ARISTOTLE3_PRIMARY_SLUG,
		.display_name = HOLT_ARISTOTLE3_DISPLAY_NAME,
		.ops = {
			.name = "aristotle-ws-c",
			.auth = "none",
			.check = holt_fp_aristotle3_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry contentkeeper2 = {
		.slug = HOLT_CONTENTKEEPER2_SLUG,
		.primary_slug = HOLT_CONTENTKEEPER2_PRIMARY_SLUG,
		.display_name = HOLT_CONTENTKEEPER2_DISPLAY_NAME,
		.ops = {
			.name = "contentkeeper-reu",
			.auth = "none",
			.check = holt_fp_contentkeeper2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry contentkeeper3 = {
		.slug = HOLT_CONTENTKEEPER3_SLUG,
		.primary_slug = HOLT_CONTENTKEEPER3_PRIMARY_SLUG,
		.display_name = HOLT_CONTENTKEEPER3_DISPLAY_NAME,
		.ops = {
			.name = "contentkeeper-sync-c",
			.auth = "none",
			.check = holt_fp_contentkeeper3_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry contentkeeper_uk = {
		.slug = HOLT_CONTENTKEEPER_UK_SLUG,
		.primary_slug = HOLT_CONTENTKEEPER_UK_PRIMARY_SLUG,
		.display_name = HOLT_CONTENTKEEPER_UK_DISPLAY_NAME,
		.ops = {
			.name = "contentkeeper-sync-uk",
			.auth = "none",
			.check = holt_fp_contentkeeper_uk_probe_check,
			.destroy = NULL,
		},
	};

	static const holt_fp_secondtenant_entry lightspeed2 = {
		.slug = HOLT_LSTENANT2_SLUG,
		.primary_slug = HOLT_LSTENANT2_PRIMARY_SLUG,
		.display_name = HOLT_LSTENANT2_DISPLAY_NAME,
		.ops = {
			.name = "lightspeed-ws-b",
			.auth = "none",
			.check = holt_fp_lightspeed2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry lightspeed3 = {
		.slug = HOLT_LSTENANT3_SLUG,
		.primary_slug = HOLT_LSTENANT3_PRIMARY_SLUG,
		.display_name = HOLT_LSTENANT3_DISPLAY_NAME,
		.ops = {
			.name = "lightspeed-ws-c",
			.auth = "none",
			.check = holt_fp_lightspeed3_probe_check,
			.destroy = NULL,
		},
	};

	static const holt_fp_secondtenant_entry blocksi2 = {
		.slug = HOLT_BLOCKSI_AI_SLUG,
		.primary_slug = HOLT_BLOCKSI_AI_PRIMARY_SLUG,
		.display_name = HOLT_BLOCKSI_AI_DISPLAY_NAME,
		.ops = {
			.name = "blocksi-ai",
			.auth = "none",
			.check = holt_fp_blocksi_ai_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry blocksi_v2 = {
		.slug = HOLT_BLOCKSI_V2_SLUG,
		.primary_slug = HOLT_BLOCKSI_V2_PRIMARY_SLUG,
		.display_name = HOLT_BLOCKSI_V2_DISPLAY_NAME,
		.ops = {
			.name = "blocksi-v2",
			.auth = "none",
			.check = holt_fp_blocksi_v2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry iboss2 = {
		.slug = HOLT_IBOSS2_SLUG,
		.primary_slug = HOLT_IBOSS2_PRIMARY_SLUG,
		.display_name = HOLT_IBOSS2_DISPLAY_NAME,
		.ops = {
			.name = "iboss-api-b",
			.auth = "none",
			.check = holt_fp_iboss2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry iboss3 = {
		.slug = HOLT_IBOSS3_SLUG,
		.primary_slug = HOLT_IBOSS3_PRIMARY_SLUG,
		.display_name = HOLT_IBOSS3_DISPLAY_NAME,
		.ops = {
			.name = "iboss-api-c",
			.auth = "none",
			.check = holt_fp_iboss3_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry securly2 = {
		.slug = HOLT_SECURLY2_SLUG,
		.primary_slug = HOLT_SECURLY2_PRIMARY_SLUG,
		.display_name = HOLT_SECURLY2_DISPLAY_NAME,
		.ops = {
			.name = "securly-broker-b",
			.auth = "none",
			.check = holt_fp_securly2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry securly_squid = {
		.slug = HOLT_SECURLY_SQUID_SLUG,
		.primary_slug = HOLT_SECURLY_SQUID_PRIMARY_SLUG,
		.display_name = HOLT_SECURLY_SQUID_DISPLAY_NAME,
		.ops = {
			.name = "securly-squid",
			.auth = "none",
			.check = holt_fp_securly_squid_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry linewize2 = {
		.slug = HOLT_LINEWIZE2_SLUG,
		.primary_slug = HOLT_LINEWIZE2_PRIMARY_SLUG,
		.display_name = HOLT_LINEWIZE2_DISPLAY_NAME,
		.ops = {
			.name = "linewize-api-b",
			.auth = "none",
			.check = holt_fp_linewize2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry linewize_nz = {
		.slug = HOLT_LINEWIZE_NZ_SLUG,
		.primary_slug = HOLT_LINEWIZE_NZ_PRIMARY_SLUG,
		.display_name = HOLT_LINEWIZE_NZ_DISPLAY_NAME,
		.ops = {
			.name = "linewize-api-nz",
			.auth = "none",
			.check = holt_fp_linewize_nz_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry netsweeper_demo = {
		.slug = HOLT_NETSWEEPER_DEMO_SLUG,
		.primary_slug = HOLT_NETSWEEPER_DEMO_PRIMARY_SLUG,
		.display_name = HOLT_NETSWEEPER_DEMO_DISPLAY_NAME,
		.ops = {
			.name = HOLT_NETSWEEPER_DEMO_SOURCE,
			.auth = "none",
			.check = holt_fp_netsweeper_demo_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry goguardian2 = {
		.slug = HOLT_GG2_SLUG,
		.primary_slug = HOLT_GG2_PRIMARY_SLUG,
		.display_name = HOLT_GG2_DISPLAY_NAME,
		.ops = {
			.name = "goguardian-panther-b",
			.auth = "none",
			.check = holt_fp_goguardian2_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry goguardian3 = {
		.slug = HOLT_GG3_SLUG,
		.primary_slug = HOLT_GG3_PRIMARY_SLUG,
		.display_name = HOLT_GG3_DISPLAY_NAME,
		.ops = {
			.name = "goguardian-panther-c",
			.auth = "none",
			.check = holt_fp_goguardian3_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry goguardian4 = {
		.slug = HOLT_GG4_SLUG,
		.primary_slug = HOLT_GG4_PRIMARY_SLUG,
		.display_name = HOLT_GG4_DISPLAY_NAME,
		.ops = {
			.name = "goguardian-panther-d",
			.auth = "none",
			.check = holt_fp_goguardian4_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry goguardian5 = {
		.slug = HOLT_GG5_SLUG,
		.primary_slug = HOLT_GG5_PRIMARY_SLUG,
		.display_name = HOLT_GG5_DISPLAY_NAME,
		.ops = {
			.name = "goguardian-panther-e",
			.auth = "none",
			.check = holt_fp_goguardian5_probe_check,
			.destroy = NULL,
		},
	};
	static const holt_fp_secondtenant_entry goguardian6 = {
		.slug = HOLT_GG6_SLUG,
		.primary_slug = HOLT_GG6_PRIMARY_SLUG,
		.display_name = HOLT_GG6_DISPLAY_NAME,
		.ops = {
			.name = "goguardian-panther-f",
			.auth = "none",
			.check = holt_fp_goguardian6_probe_check,
			.destroy = NULL,
		},
	};

	pthread_mutex_lock(&g_st_mu);
	/* Register aristotlek12_c (aims) before aristotlek12_b (hamiltoncstn) to
	 * match k_xc_pairs[0] (9/29 disagreements with lenape, clean on example.com). */
	(void)st_register_entry_locked(&aristotle3);
	(void)st_register_entry_locked(&aristotle2);
	/* Register contentkeeper_c (ee1126 sync) before contentkeeper_b (re_u.cgi) so
	 * find_for_primary("contentkeeper") pairs c93600 against ee1126 (12/29
	 * disagreements, clean on example.com) rather than Millsap ISD's re_u.cgi
	 * (which blocks Computing/IT including example.com). */
	(void)st_register_entry_locked(&contentkeeper3);
	(void)st_register_entry_locked(&contentkeeper2);
	(void)st_register_entry_locked(&contentkeeper_uk);
	(void)st_register_entry_locked(&lightspeed2);
	(void)st_register_entry_locked(&lightspeed3);
	(void)st_register_entry_locked(&blocksi2);
	(void)st_register_entry_locked(&blocksi_v2);
	(void)st_register_entry_locked(&iboss2);
	(void)st_register_entry_locked(&iboss3);
	(void)st_register_entry_locked(&securly2);
	(void)st_register_entry_locked(&securly_squid);
	(void)st_register_entry_locked(&linewize2);
	(void)st_register_entry_locked(&linewize_nz);
	(void)st_register_entry_locked(&goguardian2);
	(void)st_register_entry_locked(&goguardian3);
	(void)st_register_entry_locked(&goguardian4);
	(void)st_register_entry_locked(&goguardian5);
	(void)st_register_entry_locked(&goguardian6);
	pthread_mutex_unlock(&g_st_mu);

	/* Register Netsweeper district tenants (lanschool_b..q) before netsweeper_demo
	 * so find_for_primary("lanschool") selects lanschool_b (wavenetcloud, 15/29
	 * disagreements) instead of netsweeper_demo, which hits the same
	 * demo.netsweeper.com:3431 host as the lanschool primary probe. */
	(void)holt_fp_nsw_register_secondtenants();
	(void)holt_fp_secondtenant_register(&netsweeper_demo);
	return (int)holt_fp_secondtenant_count();
#else
	return 0;
#endif
}

const holt_fp_secondtenant_entry *holt_fp_secondtenant_find(const char *slug) {
	if (!slug || !slug[0]) return NULL;
	pthread_mutex_lock(&g_st_mu);
	const holt_fp_secondtenant_entry *found = NULL;
	for (size_t i = 0; i < g_st_count; i++) {
		if (strcmp(g_st_entries[i].slug, slug) == 0) {
			found = &g_st_entries[i];
			break;
		}
	}
	pthread_mutex_unlock(&g_st_mu);
	return found;
}

const holt_fp_secondtenant_entry *holt_fp_secondtenant_find_for_primary(const char *primary_slug) {
	if (!primary_slug || !primary_slug[0]) return NULL;
	const holt_fp_crosscheck_pair *pair = holt_fp_secondtenant_pair_find(primary_slug);
	pthread_mutex_lock(&g_st_mu);
	const holt_fp_secondtenant_entry *found = NULL;
	if (pair && !holt_fp_secondtenant_endpoints_equal(pair->primary_endpoint,
	                                                  pair->secondary_endpoint)) {
		for (size_t i = 0; i < g_st_count; i++) {
			if (strcmp(g_st_entries[i].slug, pair->secondary_slug) == 0 &&
			    strcmp(g_st_entries[i].primary_slug, primary_slug) == 0) {
				found = &g_st_entries[i];
				break;
			}
		}
	}
	if (!found) {
		for (size_t i = 0; i < g_st_count; i++) {
			if (strcmp(g_st_entries[i].primary_slug, primary_slug) == 0 &&
			    !st_entry_is_tautological_for_primary(&g_st_entries[i])) {
				found = &g_st_entries[i];
				break;
			}
		}
	}
	pthread_mutex_unlock(&g_st_mu);
	return found;
}

size_t holt_fp_secondtenant_count(void) {
	pthread_mutex_lock(&g_st_mu);
	size_t n = g_st_count;
	pthread_mutex_unlock(&g_st_mu);
	return n;
}

int holt_fp_secondtenant_check(const char *slug, const char *canonical_url,
                               const char *host, holt_filter_result *out) {
	if (!slug || !host || !out) return -1;
	const holt_fp_secondtenant_entry *entry = holt_fp_secondtenant_find(slug);
	if (!entry || !entry->ops.check) return -1;

	memset(out, 0, sizeof(*out));
	snprintf(out->slug, sizeof(out->slug), "%s", entry->slug);
	snprintf(out->display_name, sizeof(out->display_name), "%s", entry->display_name);
	snprintf(out->source, sizeof(out->source), "%s", entry->ops.name);

	const holt_filter_vendor_info *primary = holt_filter_find_vendor(entry->primary_slug);
	if (primary) out->vendor = primary->id;

	return entry->ops.check(NULL, primary, canonical_url, host, out);
}

/* ---- Primary-versus-second tenant cross-check ------------------------------------------------ */

const char *holt_fp_crosscheck_agreement_name(holt_fp_crosscheck_agreement agreement) {
	switch (agreement) {
	case HOLT_CROSSCHECK_AGREE:    return "agree";
	case HOLT_CROSSCHECK_DISAGREE: return "disagree";
	case HOLT_CROSSCHECK_ERROR:    return "error";
	}
	return "error";
}

static void st_crosscheck_finalize(holt_fp_crosscheck_result *out) {
	/* Compare verdicts explicitly; never silently prefer one tenant over the other.
	 * Both failed -> ERROR (never ALLOW). One failed and one answered -> DISAGREE. */
	int primary_ok = (out->primary_rc == 0 && out->primary.verdict != HOLT_VERDICT_ERROR);
	int second_ok = (out->second_rc == 0 && out->second.verdict != HOLT_VERDICT_ERROR);
	if (!primary_ok && !second_ok) {
		out->agreement = HOLT_CROSSCHECK_ERROR;
		out->agrees = 0;
		out->disagrees = 0;
	} else if (primary_ok && second_ok && out->primary.verdict == out->second.verdict) {
		out->agreement = HOLT_CROSSCHECK_AGREE;
		out->agrees = 1;
		out->disagrees = 0;
	} else {
		out->agreement = HOLT_CROSSCHECK_DISAGREE;
		out->agrees = 0;
		out->disagrees = 1;
	}
}

int holt_fp_secondtenant_crosscheck_ops(const char *primary_slug,
                                        const holt_filter_provider_ops *primary_ops,
                                        void *primary_ud,
                                        const char *second_slug,
                                        const holt_filter_provider_ops *second_ops,
                                        void *second_ud,
                                        const char *canonical_url,
                                        const char *host,
                                        holt_fp_crosscheck_result *out) {
	if (!primary_slug || !primary_slug[0] || !primary_ops || !primary_ops->check ||
	    !second_slug || !second_slug[0] || !second_ops || !second_ops->check ||
	    !host || !host[0] || !out || !st_is_safe_host(host)) {
		return -1;
	}
	/* Reject tautological cross-check pairs: same slug or identical (check, ud). */
	if (strcmp(primary_slug, second_slug) == 0 ||
	    (primary_ops->check == second_ops->check && primary_ud == second_ud)) {
		return -1;
	}

	char url_buf[512];
	if (canonical_url && canonical_url[0]) {
		int un = snprintf(url_buf, sizeof(url_buf), "%s", canonical_url);
		if (un <= 0 || (size_t)un >= sizeof(url_buf)) return -1;
	} else {
		int un = snprintf(url_buf, sizeof(url_buf), "https://%s/", host);
		if (un <= 0 || (size_t)un >= sizeof(url_buf)) return -1;
	}

	memset(out, 0, sizeof(*out));
	snprintf(out->vendor_slug, sizeof(out->vendor_slug), "%s", primary_slug);
	snprintf(out->second_slug, sizeof(out->second_slug), "%s", second_slug);
	snprintf(out->host, sizeof(out->host), "%s", host);

	const holt_filter_vendor_info *vinfo = holt_filter_find_vendor(primary_slug);

	/* Primary probe via injected callback. */
	if (vinfo) out->primary.vendor = vinfo->id;
	snprintf(out->primary.slug, sizeof(out->primary.slug), "%s", primary_slug);
	if (primary_ops->name && primary_ops->name[0]) {
		snprintf(out->primary.source, sizeof(out->primary.source), "%s", primary_ops->name);
	}
	int prc = primary_ops->check(primary_ud, vinfo, url_buf, host, &out->primary);
	if (prc != 0) {
		out->primary.verdict = HOLT_VERDICT_ERROR;
		if (!out->primary.category[0]) {
			snprintf(out->primary.category, sizeof(out->primary.category),
			         "Probe error: primary tenant check failed");
		}
	}
	if (!out->primary.source[0]) {
		snprintf(out->primary.source, sizeof(out->primary.source), "%s",
		         (primary_ops->name && primary_ops->name[0]) ? primary_ops->name : primary_slug);
	}
	out->primary_rc = (prc == 0 && out->primary.verdict != HOLT_VERDICT_ERROR) ? 0 : -1;

	/* Second-tenant probe via injected callback. */
	if (vinfo) out->second.vendor = vinfo->id;
	snprintf(out->second.slug, sizeof(out->second.slug), "%s", second_slug);
	if (second_ops->name && second_ops->name[0]) {
		snprintf(out->second.source, sizeof(out->second.source), "%s", second_ops->name);
	}
	int src = second_ops->check(second_ud, vinfo, url_buf, host, &out->second);
	if (src != 0) {
		out->second.verdict = HOLT_VERDICT_ERROR;
		if (!out->second.category[0]) {
			snprintf(out->second.category, sizeof(out->second.category),
			         "Probe error: second tenant check failed");
		}
	}
	if (!out->second.source[0]) {
		snprintf(out->second.source, sizeof(out->second.source), "%s",
		         (second_ops->name && second_ops->name[0]) ? second_ops->name : second_slug);
	}
	out->second_rc = (src == 0 && out->second.verdict != HOLT_VERDICT_ERROR) ? 0 : -1;

	st_crosscheck_finalize(out);
	return 0;
}

int holt_fp_secondtenant_crosscheck(holt_filter_engine *eng,
                                    const char *primary_slug,
                                    const char *second_slug,
                                    const char *canonical_url,
                                    const char *host,
                                    holt_fp_crosscheck_result *out) {
	if (!eng || !primary_slug || !primary_slug[0] || !second_slug || !second_slug[0] ||
	    !host || !host[0] || !out || !st_is_safe_host(host)) {
		return -1;
	}
	if (!holt_fp_secondtenant_find(second_slug)) {
		return -1;
	}
	if (st_is_tautological_pair(primary_slug, second_slug)) {
		return -1;
	}

	char url_buf[512];
	if (canonical_url && canonical_url[0]) {
		int un = snprintf(url_buf, sizeof(url_buf), "%s", canonical_url);
		if (un <= 0 || (size_t)un >= sizeof(url_buf)) return -1;
	} else {
		int un = snprintf(url_buf, sizeof(url_buf), "https://%s/", host);
		if (un <= 0 || (size_t)un >= sizeof(url_buf)) return -1;
	}

	memset(out, 0, sizeof(*out));
	snprintf(out->vendor_slug, sizeof(out->vendor_slug), "%s", primary_slug);
	snprintf(out->second_slug, sizeof(out->second_slug), "%s", second_slug);
	snprintf(out->host, sizeof(out->host), "%s", host);

	/* Run primary tenant probe through the filter engine with nocache=1. */
	holt_filter_req req;
	memset(&req, 0, sizeof(req));
	req.url = url_buf;
	req.vendor_slug = primary_slug;
	req.nocache = 1;

	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	int prc = holt_filter_check(eng, &req, &rep);
	if (prc == 0 && rep.result_count >= 1u) {
		out->primary = rep.results[0];
		if (!out->primary.source[0]) {
			snprintf(out->primary.source, sizeof(out->primary.source), "%s", primary_slug);
		}
		out->primary_rc = (out->primary.verdict == HOLT_VERDICT_ERROR) ? -1 : 0;
	} else {
		out->primary_rc = -1;
		out->primary.verdict = HOLT_VERDICT_ERROR;
		snprintf(out->primary.slug, sizeof(out->primary.slug), "%s", primary_slug);
		snprintf(out->primary.source, sizeof(out->primary.source), "%s", primary_slug);
		snprintf(out->primary.category, sizeof(out->primary.category),
		         "Probe error: primary tenant check failed");
	}

	/* Run second-tenant probe through the shared second-tenant registry. */
	int src = holt_fp_secondtenant_check(second_slug, url_buf, host, &out->second);
	if (!out->second.source[0]) {
		snprintf(out->second.source, sizeof(out->second.source), "%s", second_slug);
	}
	out->second_rc = (src == 0 && out->second.verdict != HOLT_VERDICT_ERROR) ? 0 : -1;

	st_crosscheck_finalize(out);
	return 0;
}

int holt_fp_contentkeeper_crosscheck(holt_filter_engine *eng,
                                     const char *canonical_url,
                                     const char *host,
                                     holt_fp_crosscheck_result *out) {
	return holt_fp_secondtenant_crosscheck(eng, "contentkeeper",
	                                       HOLT_CONTENTKEEPER3_SLUG,
	                                       canonical_url, host, out);
}

int holt_fp_netsweeper_crosscheck(holt_filter_engine *eng,
                                  const char *canonical_url,
                                  const char *host,
                                  holt_fp_crosscheck_result *out) {
	return holt_fp_secondtenant_crosscheck(eng, "lanschool",
	                                       "lanschool_b",
	                                       canonical_url, host, out);
}
