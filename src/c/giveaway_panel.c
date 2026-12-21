/*
 * src/c/giveaway_panel.c - Holt Roblox Giveaway Management Panel UI, upstream proxy routes
 * for roblox.in.net, Discord announcement embed poster, and cached guild membership check.
 *
 * Security notes:
 *   - Admin secret lookup: HOLT_ROBLOX_GIVEAWAY_SECRET -> HOLT_BYOD_TOKEN -> h->cfg.byod_token.
 *   - Constant-time secret compare via SHA-256 + holt_ct_equal (no length leak).
 *   - Never log secrets or Discord bot tokens.
 *   - UI stores the admin token in sessionStorage only (no cookies).
 */
#include "holt/giveaway_panel.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define GW_DEFAULT_BASE_URL "https://roblox.in.net"
#define GW_DISCORD_API_BASE "https://discord.com/api/v10"
#define GW_GUILD_CACHE_TTL_MS 60000u
#define GW_MAX_ID_LEN 64
#define GW_MAX_SNOWFLAKE_LEN 22
#define GW_MIN_SNOWFLAKE_LEN 15
#define GW_MAX_REQ_BODY 65536

static pthread_mutex_t g_http_mu = PTHREAD_MUTEX_INITIALIZER;
static holt_giveaway_http_fn g_http_fn = NULL;

void holt_giveaway_set_http_fn(holt_giveaway_http_fn fn) {
	pthread_mutex_lock(&g_http_mu);
	g_http_fn = fn;
	pthread_mutex_unlock(&g_http_mu);
}

void holt_giveaway_http_resp_free(holt_giveaway_http_resp *resp) {
	if (!resp) return;
	free(resp->body);
	resp->body = NULL;
	resp->body_len = 0;
	resp->status = 0;
}

// ---- Dynamic string buffer -------------------------------------------------------------------

typedef struct gw_buf {
	char *data;
	size_t len;
	size_t cap;
	int err;
} gw_buf;

static void gw_buf_init(gw_buf *b) {
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
	b->err = 0;
}

static void gw_buf_free(gw_buf *b) {
	free(b->data);
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
	b->err = 0;
}

static int gw_buf_reserve(gw_buf *b, size_t add) {
	if (b->err) return -1;
	if (b->len + add + 1u <= b->cap) return 0;
	size_t ncap = b->cap ? b->cap * 2u : 512u;
	while (ncap < b->len + add + 1u) {
		if (ncap > (size_t)16 * 1024 * 1024) {
			b->err = 1;
			return -1;
		}
		ncap *= 2u;
	}
	char *nd = realloc(b->data, ncap);
	if (!nd) {
		b->err = 1;
		return -1;
	}
	b->data = nd;
	b->cap = ncap;
	return 0;
}

static int gw_buf_append_len(gw_buf *b, const char *s, size_t len) {
	if (gw_buf_reserve(b, len) != 0) return -1;
	if (len > 0) memcpy(b->data + b->len, s, len);
	b->len += len;
	b->data[b->len] = '\0';
	return 0;
}

static int gw_buf_append(gw_buf *b, const char *s) {
	return gw_buf_append_len(b, s, strlen(s));
}

static int gw_buf_append_json_str(gw_buf *b, const char *s) {
	if (gw_buf_append_len(b, "\"", 1) != 0) return -1;
	if (s) {
		for (const char *p = s; *p; p++) {
			unsigned char c = (unsigned char)*p;
			if (c == '"') {
				gw_buf_append_len(b, "\\\"", 2);
			} else if (c == '\\') {
				gw_buf_append_len(b, "\\\\", 2);
			} else if (c == '\n') {
				gw_buf_append_len(b, "\\n", 2);
			} else if (c == '\r') {
				gw_buf_append_len(b, "\\r", 2);
			} else if (c == '\t') {
				gw_buf_append_len(b, "\\t", 2);
			} else if (c < 0x20u) {
				char esc[8];
				snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
				gw_buf_append(b, esc);
			} else {
				gw_buf_append_len(b, p, 1);
			}
		}
	}
	return gw_buf_append_len(b, "\"", 1);
}

// ---- Default libcurl transport ---------------------------------------------------------------

#ifdef HOLT_HAVE_CURL
static size_t gw_curl_write_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
	gw_buf *b = (gw_buf *)ud;
	size_t n = size * nmemb;
	if (n == 0) return 0;
	if (b->len + n > (size_t)4 * 1024 * 1024) return 0;
	if (gw_buf_append_len(b, (const char *)ptr, n) != 0) return 0;
	return n;
}

static int gw_curl_request(const char *method,
                           const char *url,
                           const char *const *headers,
                           size_t header_count,
                           const char *body,
                           size_t body_len,
                           holt_giveaway_http_resp *out) {
	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	gw_buf resp_buf;
	gw_buf_init(&resp_buf);
	struct curl_slist *slist = NULL;

	for (size_t i = 0; i < header_count; i++) {
		if (headers[i] && headers[i][0]) {
			slist = curl_slist_append(slist, headers[i]);
		}
	}

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
	if (slist) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist);
	if (body && body_len > 0) {
		curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
		curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)body_len);
	}
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, gw_curl_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp_buf);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	if (slist) curl_slist_free_all(slist);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || resp_buf.err) {
		gw_buf_free(&resp_buf);
		return -1;
	}

	out->status = status;
	if (resp_buf.data) {
		out->body = resp_buf.data;
		out->body_len = resp_buf.len;
	} else {
		out->body = calloc(1, 1);
		out->body_len = 0;
	}
	return 0;
}
#endif

static int gw_http_call(const char *method,
                        const char *url,
                        const char *const *headers,
                        size_t header_count,
                        const char *body,
                        size_t body_len,
                        holt_giveaway_http_resp *out) {
	memset(out, 0, sizeof(*out));
	pthread_mutex_lock(&g_http_mu);
	holt_giveaway_http_fn fn = g_http_fn;
	pthread_mutex_unlock(&g_http_mu);

	if (fn) {
		return fn(method, url, headers, header_count, body, body_len, out);
	}
#ifdef HOLT_HAVE_CURL
	return gw_curl_request(method, url, headers, header_count, body, body_len, out);
#else
	(void)method;
	(void)url;
	(void)headers;
	(void)header_count;
	(void)body;
	(void)body_len;
	return -1;
#endif
}

// ---- Config, auth & validation helpers -------------------------------------------------------

static void gw_get_base_url(char *out, size_t out_cap) {
	const char *env = getenv("HOLT_ROBLOX_BASE_URL");
	const char *src = (env && *env) ? env : GW_DEFAULT_BASE_URL;
	size_t len = strlen(src);
	while (len > 0 && src[len - 1] == '/') len--;
	if (len >= out_cap) len = out_cap - 1u;
	memcpy(out, src, len);
	out[len] = '\0';
}

static const char *gw_get_admin_secret(const holt_ctx *h) {
	const char *s = getenv("HOLT_ROBLOX_GIVEAWAY_SECRET");
	if (s && *s) return s;
	s = getenv("HOLT_BYOD_TOKEN");
	if (s && *s) return s;
	if (h && h->cfg.byod_token[0]) return h->cfg.byod_token;
	return NULL;
}

static const char *gw_get_discord_bot_token(void) {
	const char *t = getenv("COMMUNITY_DISCORD_BOT_TOKEN");
	if (t && *t) return t;
	t = getenv("DISCORD_BOT_TOKEN");
	if (t && *t) return t;
	return NULL;
}

static int gw_ct_secret_equal(const char *expected, const char *provided) {
	if (!expected || !*expected || !provided || !*provided) return 0;
	uint8_t ha[HOLT_SHA256_LEN];
	uint8_t hb[HOLT_SHA256_LEN];
	holt_sha256((const uint8_t *)expected, strlen(expected), ha);
	holt_sha256((const uint8_t *)provided, strlen(provided), hb);
	int eq = holt_ct_equal(ha, hb, HOLT_SHA256_LEN);
	holt_secure_zero(ha, sizeof(ha));
	holt_secure_zero(hb, sizeof(hb));
	return eq;
}

static const char *gw_extract_bearer(const holt_http_req *req) {
	const char *auth = holt_http_req_header(req, "Authorization");
	if (!auth) return NULL;
	if (strncmp(auth, "Bearer", 6) != 0) return NULL;
	const char *p = auth + 6;
	if (*p != ' ' && *p != '\t') return NULL;
	while (*p == ' ' || *p == '\t') p++;
	if (!*p) return NULL;
	for (const char *q = p; *q; q++) {
		if (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') return NULL;
	}
	return p;
}

static int gw_check_admin(holt_ctx *h, const holt_http_req *req) {
	const char *expected = gw_get_admin_secret(h);
	const char *hdr = NULL;

	if (expected) {
		hdr = holt_http_req_header(req, "X-Holt-Giveaway-Secret");
		if (hdr && gw_ct_secret_equal(expected, hdr)) return 1;

		hdr = holt_http_req_header(req, "X-BYOD-Token");
		if (hdr && gw_ct_secret_equal(expected, hdr)) return 1;
	}

	hdr = gw_extract_bearer(req);
	if (hdr) {
		if (expected && gw_ct_secret_equal(expected, hdr)) return 1;
		holt_principal p;
		if (holt_verify_session(h, hdr, &p) == 0 && p.admin == 1) return 1;
	}

	return 0;
}

static void gw_set_cors(holt_http_resp *resp) {
	(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", "*");
	(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
	(void)holt_http_resp_set_header(
		resp, "Access-Control-Allow-Headers",
		"Content-Type, Authorization, X-Holt-Giveaway-Secret, X-BYOD-Token, X-Holt-License");
}

static int gw_valid_id(const char *s) {
	if (!s || !*s) return 0;
	size_t len = strlen(s);
	if (len == 0 || len > GW_MAX_ID_LEN) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static int gw_valid_snowflake(const char *s) {
	if (!s || !*s) return 0;
	size_t len = strlen(s);
	if (len < GW_MIN_SNOWFLAKE_LEN || len > GW_MAX_SNOWFLAKE_LEN) return 0;
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}

static int gw_valid_reward_type(const char *s) {
	if (!s) return 0;
	return strcmp(s, "robux") == 0 || strcmp(s, "tix") == 0 || strcmp(s, "item") == 0;
}

static int gw_hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int gw_query_param(const char *query, const char *key, char *out, size_t out_cap) {
	if (!query || !*query || !key || !*key || !out || out_cap == 0) return 0;
	out[0] = '\0';
	size_t klen = strlen(key);
	const char *p = query;
	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
		if (seg_len > klen && memcmp(p, key, klen) == 0 && p[klen] == '=') {
			const char *v = p + klen + 1u;
			size_t vlen = seg_len - klen - 1u;
			size_t o = 0;
			for (size_t i = 0; i < vlen; i++) {
				char ch = v[i];
				if (ch == '%' && i + 2u < vlen) {
					int hi = gw_hex_val(v[i + 1]);
					int lo = gw_hex_val(v[i + 2]);
					if (hi >= 0 && lo >= 0) {
						ch = (char)((hi << 4) | lo);
						if (ch == '\0') return -1;
						i += 2u;
					}
				} else if (ch == '+') {
					ch = ' ';
				}
				if (o + 1u >= out_cap) return -1;
				out[o++] = ch;
			}
			out[o] = '\0';
			return 1;
		}
		if (!amp) break;
		p = amp + 1;
	}
	return 0;
}

static int gw_extract_body_str(const holt_http_req *req, char **out) {
	*out = NULL;
	if (req->body_len > GW_MAX_REQ_BODY) return -1;
	char *buf = malloc(req->body_len + 1u);
	if (!buf) return -1;
	if (req->body && req->body_len > 0) memcpy(buf, req->body, req->body_len);
	buf[req->body_len] = '\0';
	*out = buf;
	return 0;
}

/* Extract a top-level object value for key into out (must be freed by caller). */
static char *gw_json_find_subobject(const char *json, const char *key) {
	if (!json || !key) return NULL;
	char pat[80];
	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = json;
	int depth = 0;
	int in_str = 0;
	while (*p) {
		if (*p == '\\' && in_str && p[1]) {
			p += 2;
			continue;
		}
		if (*p == '"') {
			if (!in_str && depth == 1 && strncmp(p, pat, strlen(pat)) == 0) {
				const char *q = p + strlen(pat);
				while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
				if (*q == ':') {
					q++;
					while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
					if (*q == '{') {
						const char *start = q;
						int od = 0;
						int os = 0;
						while (*q) {
							if (*q == '\\' && os && q[1]) {
								q += 2;
								continue;
							}
							if (*q == '"') os = !os;
							else if (!os) {
								if (*q == '{') od++;
								else if (*q == '}') {
									od--;
									if (od == 0) {
										size_t slen = (size_t)(q - start + 1);
										char *res = malloc(slen + 1u);
										if (!res) return NULL;
										memcpy(res, start, slen);
										res[slen] = '\0';
										return res;
									}
								}
							}
							q++;
						}
						return NULL;
					}
				}
			}
			in_str = !in_str;
		} else if (!in_str) {
			if (*p == '{' || *p == '[') depth++;
			else if (*p == '}' || *p == ']') depth--;
		}
		p++;
	}
	return NULL;
}

static int gw_json_get_id_any(const char *json, char *out, size_t out_cap) {
	out[0] = '\0';
	if (!json || !out_cap) return -1;
	if (holt_json_get_string(json, "id", out, out_cap) == 0 && out[0]) return 0;
	int64_t nid = 0;
	if (holt_json_get_int64(json, "id", &nid) == 0) {
		snprintf(out, out_cap, "%lld", (long long)nid);
		return 0;
	}
	char *sub = gw_json_find_subobject(json, "giveaway");
	if (sub) {
		int rc = -1;
		if (holt_json_get_string(sub, "id", out, out_cap) == 0 && out[0]) {
			rc = 0;
		} else if (holt_json_get_int64(sub, "id", &nid) == 0) {
			snprintf(out, out_cap, "%lld", (long long)nid);
			rc = 0;
		}
		free(sub);
		return rc;
	}
	return -1;
}

/* Inject "advertUrl":"..." into a JSON object string (top-level). */
static char *gw_inject_advert_url(const char *upstream_json, const char *advert_url) {
	if (!upstream_json || !advert_url) return NULL;
	const char *p = upstream_json;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != '{') return NULL;
	size_t len = strlen(upstream_json);
	while (len > 0 && (upstream_json[len - 1] == ' ' || upstream_json[len - 1] == '\t' ||
	                   upstream_json[len - 1] == '\r' || upstream_json[len - 1] == '\n')) {
		len--;
	}
	if (len < 2 || upstream_json[len - 1] != '}') return NULL;

	/* Skip if already has top-level advertUrl. */
	if (holt_json_has_key(upstream_json, "advertUrl")) {
		char *copy = malloc(len + 1u);
		if (!copy) return NULL;
		memcpy(copy, upstream_json, len);
		copy[len] = '\0';
		return copy;
	}

	const char *inner = p + 1;
	while (*inner == ' ' || *inner == '\t' || *inner == '\r' || *inner == '\n') inner++;
	int is_empty = (*inner == '}');

	gw_buf b;
	gw_buf_init(&b);
	gw_buf_append_len(&b, upstream_json, len - 1u);
	if (!is_empty) gw_buf_append(&b, ",");
	gw_buf_append(&b, "\"advertUrl\":");
	gw_buf_append_json_str(&b, advert_url);
	gw_buf_append(&b, "}");
	if (b.err) {
		gw_buf_free(&b);
		return NULL;
	}
	return b.data;
}

static void gw_build_advert_url(const char *id, char *out, size_t out_cap) {
	snprintf(out, out_cap, "https://roblox.in.net/giveaways?id=%s&ref=discord", id ? id : "");
}

// ---- Self-contained dark-slate admin panel HTML (chunked < 4095 bytes per literal) -----------

static const char *const GW_PANEL_HTML[] = {
	"<!DOCTYPE html>\n"
	"<html lang=\"en\">\n"
	"<head>\n"
	"<meta charset=\"utf-8\">\n"
	"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
	"<title>Holt Giveaway Panel</title>\n"
	"<style>\n"
	":root{color-scheme:dark;--bg:#0f172a;--card:#1e293b;--line:#334155;"
	"--txt:#e2e8f0;--mut:#94a3b8;--acc:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;}\n"
	"*{box-sizing:border-box}body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;"
	"background:var(--bg);color:var(--txt);line-height:1.45}\n"
	"main{max-width:1080px;margin:0 auto;display:grid;gap:18px}\n"
	"header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}\n"
	"h1{margin:0;font-size:20px;font-weight:700}h2{margin:0 0 10px;font-size:15px}\n"
	".card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}\n"
	".row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}\n"
	"input,select,textarea,button{font:inherit;border-radius:6px;border:1px solid var(--line);"
	"background:#0f172a;color:var(--txt);padding:7px 10px}\n"
	"button{cursor:pointer;background:#0284c7;border-color:#0284c7;font-weight:600}\n"
	"button.sec{background:#334155;border-color:#475569}button.warn{background:#b45309;border-color:#d97706}\n"
	"button:hover{filter:brightness(1.1)}table{width:100%;border-collapse:collapse;font-size:13px}\n"
	"th,td{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}\n"
	"th{color:var(--mut);font-weight:600}.badge{display:inline-block;padding:2px 8px;border-radius:99px;"
	"font-size:11px;font-weight:600;background:#334155}.badge.active{background:#14532d;color:#86efac}\n"
	".badge.drawn{background:#312e81;color:#c7d2fe}.mut{color:var(--mut);font-size:12px}\n"
	".status{min-height:20px;font-size:13px;color:var(--acc)}.status.err{color:var(--err)}\n"
	".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}\n"
	"label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--mut)}\n"
	"label.chk{flex-direction:row;align-items:center;gap:8px;padding-top:18px;color:var(--txt)}\n"
	"</style>\n"
	"</head>\n"
	"<body>\n"
	"<main>\n"
	"<header>\n"
	"<div><h1>Holt Giveaway Panel</h1><div class=\"mut\">Manage roblox.in.net giveaways and Discord embeds</div></div>\n"
	"<div class=\"row\">\n"
	"<input id=\"tok\" type=\"password\" placeholder=\"Admin token (sessionStorage)\" autocomplete=\"off\">\n"
	"<button id=\"saveTok\" type=\"button\">Save Token</button>\n"
	"<button id=\"refresh\" class=\"sec\" type=\"button\">Refresh</button>\n"
	"</div>\n"
	"</header>\n"
	"<div id=\"status\" class=\"status\">Enter an admin token to unlock.</div>\n"
	"<div id=\"app\" style=\"display:none;gap:18px\">\n"
	"<section class=\"card\">\n"
	"<h2>Signup Bonus Tiers</h2>\n"
	"<div id=\"bonus\" class=\"mut\">Locked</div>\n"
	"</section>\n",

	"<section class=\"card\">\n"
	"<h2>Create Giveaway</h2>\n"
	"<form id=\"createForm\" class=\"grid\">\n"
	"<label>Title<input id=\"fTitle\" required placeholder=\"1000 Robux Drop\"></label>\n"
	"<label>Reward Type<select id=\"fType\"><option value=\"robux\">robux</option>"
	"<option value=\"tix\">tix</option><option value=\"item\">item</option></select></label>\n"
	"<label>Reward Amount<input id=\"fAmount\" type=\"number\" min=\"0\" placeholder=\"1000\"></label>\n"
	"<label>Item ID (optional)<input id=\"fItemId\" placeholder=\"123456\"></label>\n"
	"<label>Item Name (optional)<input id=\"fItemName\" placeholder=\"Dominus\"></label>\n"
	"<label>Ends At (ISO, optional)<input id=\"fEnds\" placeholder=\"2026-12-31T23:59:00Z\"></label>\n"
	"<label>Description<input id=\"fDesc\" placeholder=\"Enter on roblox.in.net\"></label>\n"
	"<label class=\"chk\"><input id=\"fGuild\" type=\"checkbox\">Require Fracital Discord guild</label>\n"
	"<div style=\"display:flex;align-items:flex-end\"><button type=\"submit\">Create Giveaway</button></div>\n"
	"</form>\n"
	"</section>\n"
	"<section class=\"card\">\n"
	"<h2>Giveaways</h2>\n"
	"<div class=\"row\" style=\"margin-bottom:10px\">\n"
	"<input id=\"chanId\" placeholder=\"Discord Channel ID for announcements\" style=\"min-width:260px\">\n"
	"<input id=\"annNote\" placeholder=\"Optional announcement note\" style=\"min-width:220px\">\n"
	"</div>\n"
	"<div style=\"overflow-x:auto\"><table>\n"
	"<thead><tr><th>ID</th><th>Title</th><th>Reward</th><th>Status</th><th>Entries</th><th>Winner</th><th>Actions</th></tr></thead>\n"
	"<tbody id=\"rows\"><tr><td colspan=\"7\" class=\"mut\">Locked</td></tr></tbody>\n"
	"</table></div>\n"
	"</section>\n"
	"</div>\n"
	"</main>\n",

	"<script>\n"
	"(function(){\n"
	"var KEY='holt_giveaway_token';\n"
	"var tokEl=document.getElementById('tok');\n"
	"var appEl=document.getElementById('app');\n"
	"var statusEl=document.getElementById('status');\n"
	"var rowsEl=document.getElementById('rows');\n"
	"var bonusEl=document.getElementById('bonus');\n"
	"tokEl.value=sessionStorage.getItem(KEY)||'';\n"
	"function setStatus(msg,isErr){statusEl.textContent=msg||'';statusEl.className=isErr?'status err':'status';}\n"
	"function setLocked(locked){appEl.style.display=locked?'none':'grid';}\n"
	"function authHeaders(){var h={'Content-Type':'application/json'};var t=sessionStorage.getItem(KEY)||'';"
	"if(t){h['X-Holt-Giveaway-Secret']=t;h['Authorization']='Bearer '+t;}return h;}\n"
	"function advertUrl(id){return 'https://roblox.in.net/giveaways?id='+encodeURIComponent(id)+'&ref=discord';}\n"
	"function esc(s){return String(s==null?'':s).replace(/[&<>\"']/g,function(c){"
	"return {'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c];});}\n"
	"function fmtReward(g){var t=g.rewardType||g.reward_type||'';"
	"if(t==='item'){return (g.rewardItemName||g.reward_item_name||'Item')+' (item)';}"
	"return (g.rewardAmount!=null?g.rewardAmount:(g.reward_amount!=null?g.reward_amount:''))+' '+t;}\n"
	"function loadBonus(){if(!sessionStorage.getItem(KEY))return;"
	"fetch('/_holt/api/giveaways/signup-bonus',{headers:authHeaders()}).then(function(r){"
	"if(!r.ok)throw new Error('HTTP '+r.status);return r.json();})"
	".then(function(d){var tiers=d.tiers||d.bonuses||d.data||d;"
	"if(Array.isArray(tiers)){bonusEl.innerHTML=tiers.map(function(x){"
	"return '<span class=\"badge\" style=\"margin-right:6px\">'+esc(x.label||x.name||x.tier||'Tier')+': '+esc(x.amount||x.tix||x.reward||JSON.stringify(x))+'</span>';"
	"}).join('')||'None';}else{bonusEl.textContent=JSON.stringify(d);}})"
	".catch(function(e){bonusEl.textContent='Failed to load signup bonus: '+e.message;});}\n"
	"function loadList(){if(!sessionStorage.getItem(KEY)){setLocked(true);setStatus('Enter an admin token to unlock.');return;}"
	"fetch('/_holt/api/giveaways',{headers:authHeaders()}).then(function(r){"
	"if(r.status===401||r.status===403){setLocked(true);throw new Error('Unauthorized (admin token required)');}"
	"if(!r.ok)throw new Error('HTTP '+r.status);return r.json();})"
	".then(function(d){setLocked(false);setStatus('Unlocked.');var list=Array.isArray(d)?d:(d.giveaways||d.items||d.data||[]);"
	"if(!list.length){rowsEl.innerHTML='<tr><td colspan=\"7\" class=\"mut\">No giveaways found.</td></tr>';return;}"
	"rowsEl.innerHTML=list.map(function(g){var id=String(g.id||'');"
	"var st=String(g.status||(g.winner||g.winnerUsername?'drawn':'active')).toLowerCase();"
	"var bcls=st==='drawn'?'badge drawn':'badge active';"
	"var entries=g.entryCount!=null?g.entryCount:(g.entries!=null?g.entries:0);"
	"var winner=g.winnerUsername||g.winner_name||g.winner||'-';"
	"return '<tr><td>'+esc(id)+'</td><td>'+esc(g.title||'')+'</td><td>'+esc(fmtReward(g))+'</td>'"
	"+'<td><span class=\"'+bcls+'\">'+esc(st)+'</span></td><td>'+esc(entries)+'</td><td>'+esc(winner)+'</td>'"
	"+'<td class=\"row\">'"
	"+'<button type=\"button\" class=\"sec\" data-copy=\"'+esc(id)+'\">Copy Link</button>'"
	"+'<button type=\"button\" class=\"warn\" data-draw=\"'+esc(id)+'\">Draw</button>'"
	"+'<button type=\"button\" data-ann=\"'+esc(id)+'\">Announce</button>'"
	"+'</td></tr>';}).join('');})"
	".catch(function(e){setStatus('Load failed: '+e.message,true);});}\n",

	"document.getElementById('saveTok').addEventListener('click',function(){"
	"var v=tokEl.value.trim();if(v){sessionStorage.setItem(KEY,v);loadBonus();loadList();}"
	"else{sessionStorage.removeItem(KEY);setLocked(true);setStatus('Token cleared.');}});\n"
	"document.getElementById('refresh').addEventListener('click',function(){loadBonus();loadList();});\n"
	"document.getElementById('createForm').addEventListener('submit',function(ev){ev.preventDefault();"
	"var body={title:document.getElementById('fTitle').value.trim(),rewardType:document.getElementById('fType').value,"
	"rewardAmount:Number(document.getElementById('fAmount').value||0),"
	"rewardItemId:document.getElementById('fItemId').value.trim()||undefined,"
	"rewardItemName:document.getElementById('fItemName').value.trim()||undefined,"
	"description:document.getElementById('fDesc').value.trim()||undefined,"
	"requireDiscordGuild:document.getElementById('fGuild').checked,"
	"endsAt:document.getElementById('fEnds').value.trim()||undefined};"
	"fetch('/_holt/api/giveaways',{method:'POST',headers:authHeaders(),body:JSON.stringify(body)})"
	".then(function(r){return r.json().then(function(j){return {ok:r.ok,s:r.status,j:j};});})"
	".then(function(res){if(!res.ok){setStatus('Create failed ('+res.s+'): '+JSON.stringify(res.j),true);return;}"
	"setStatus('Created giveaway. Advert: '+(res.j.advertUrl||''));loadList();})"
	".catch(function(e){setStatus('Create error: '+e.message,true);});});\n"
	"rowsEl.addEventListener('click',function(ev){var b=ev.target.closest('button');if(!b)return;"
	"var copyId=b.getAttribute('data-copy');if(copyId){var u=advertUrl(copyId);"
	"if(navigator.clipboard){navigator.clipboard.writeText(u).then(function(){setStatus('Copied: '+u);});}"
	"else{setStatus(u);}return;}"
	"var drawId=b.getAttribute('data-draw');if(drawId){"
	"fetch('/_holt/api/giveaways/'+encodeURIComponent(drawId)+'/draw',{method:'POST',headers:authHeaders()})"
	".then(function(r){return r.json().then(function(j){return {ok:r.ok,s:r.status,j:j};});})"
	".then(function(res){if(!res.ok){setStatus('Draw failed ('+res.s+'): '+JSON.stringify(res.j),true);return;}"
	"setStatus('Drawn giveaway '+drawId);loadList();});return;}"
	"var annId=b.getAttribute('data-ann');if(annId){var cid=document.getElementById('chanId').value.trim();"
	"if(!cid){setStatus('Enter a Discord Channel ID first.',true);return;}"
	"fetch('/_holt/api/giveaways/'+encodeURIComponent(annId)+'/announce',{method:'POST',headers:authHeaders(),"
	"body:JSON.stringify({channelId:cid,note:document.getElementById('annNote').value.trim()||undefined})})"
	".then(function(r){return r.json().then(function(j){return {ok:r.ok,s:r.status,j:j};});})"
	".then(function(res){if(!res.ok){setStatus('Announce failed ('+res.s+'): '+JSON.stringify(res.j),true);return;}"
	"setStatus('Announcement posted for '+annId);});}});\n"
	"loadBonus();loadList();\n"
	"})();\n"
	"</script>\n"
	"</body>\n"
	"</html>\n",
	NULL
};

static int gw_serve_panel(holt_http_resp *resp) {
	gw_buf html;
	gw_buf_init(&html);
	for (size_t i = 0; GW_PANEL_HTML[i] != NULL; i++) {
		gw_buf_append(&html, GW_PANEL_HTML[i]);
	}
	if (html.err) {
		gw_buf_free(&html);
		holt_http_resp_set_json(resp, 500, "{\"ok\":false,\"error\":\"panel render failed\"}");
		return 1;
	}
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
	(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");
	(void)holt_http_resp_set_header(resp, "X-Robots-Tag", "noindex, nofollow");
	(void)holt_http_resp_set_body(resp, html.data, html.len);
	gw_buf_free(&html);
	return 1;
}

// ---- Route handlers --------------------------------------------------------------------------

static int gw_handle_list(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	char base[256];
	gw_get_base_url(base, sizeof(base));
	char url[512];
	char id[GW_MAX_ID_LEN + 1];

	int qrc = req->query ? gw_query_param(req->query, "id", id, sizeof(id)) : 0;
	if (qrc < 0 || (qrc == 1 && !gw_valid_id(id))) {
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid id\"}");
		return 1;
	}
	if (qrc == 1) {
		snprintf(url, sizeof(url), "%s/roblox/giveaways?id=%s", base, id);
	} else {
		snprintf(url, sizeof(url), "%s/roblox/giveaways", base);
	}

	holt_giveaway_http_resp up;
	if (gw_http_call("GET", url, NULL, 0, NULL, 0, &up) != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"upstream unavailable\"}");
		return 1;
	}
	int status = (up.status >= 100 && up.status <= 599) ? (int)up.status : 502;
	holt_http_resp_set_json(resp, status, (up.body && up.body[0]) ? up.body : "{}");
	holt_giveaway_http_resp_free(&up);
	return 1;
}

static int gw_handle_signup_bonus(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	char base[256];
	gw_get_base_url(base, sizeof(base));
	char url[384];
	snprintf(url, sizeof(url), "%s/roblox/rewards/signup-bonus", base);

	holt_giveaway_http_resp up;
	if (gw_http_call("GET", url, NULL, 0, NULL, 0, &up) != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"upstream unavailable\"}");
		return 1;
	}
	int status = (up.status >= 100 && up.status <= 599) ? (int)up.status : 502;
	holt_http_resp_set_json(resp, status, (up.body && up.body[0]) ? up.body : "{}");
	holt_giveaway_http_resp_free(&up);
	return 1;
}

static int gw_handle_create(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	char *body = NULL;
	if (gw_extract_body_str(req, &body) != 0 || !body || !body[0]) {
		free(body);
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid request body\"}");
		return 1;
	}

	char title[256];
	char reward_type[32];
	if (holt_json_get_string(body, "title", title, sizeof(title)) != 0 || !title[0]) {
		free(body);
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"title is required\"}");
		return 1;
	}
	if (holt_json_get_string(body, "rewardType", reward_type, sizeof(reward_type)) != 0 ||
	    !gw_valid_reward_type(reward_type)) {
		free(body);
		holt_http_resp_set_json(resp, 400,
		                        "{\"ok\":false,\"error\":\"rewardType must be robux, tix, or item\"}");
		return 1;
	}

	const char *secret = gw_get_admin_secret(h);
	char secret_hdr[320];
	snprintf(secret_hdr, sizeof(secret_hdr), "X-Holt-Giveaway-Secret: %s", secret);
	const char *hdrs[2] = { "Content-Type: application/json", secret_hdr };

	char base[256];
	gw_get_base_url(base, sizeof(base));
	char url[384];
	snprintf(url, sizeof(url), "%s/roblox/giveaways", base);

	holt_giveaway_http_resp up;
	int rc = gw_http_call("POST", url, hdrs, 2, body, strlen(body), &up);
	holt_secure_zero(secret_hdr, sizeof(secret_hdr));
	free(body);

	if (rc != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"upstream unavailable\"}");
		return 1;
	}

	int status = (up.status >= 100 && up.status <= 599) ? (int)up.status : 502;
	if (status >= 200 && status < 300 && up.body && up.body[0]) {
		char gid[GW_MAX_ID_LEN + 1];
		if (gw_json_get_id_any(up.body, gid, sizeof(gid)) == 0 && gid[0]) {
			char advert[256];
			gw_build_advert_url(gid, advert, sizeof(advert));
			char *aug = gw_inject_advert_url(up.body, advert);
			if (aug) {
				holt_http_resp_set_json(resp, status, aug);
				free(aug);
				holt_giveaway_http_resp_free(&up);
				return 1;
			}
		}
	}
	holt_http_resp_set_json(resp, status, (up.body && up.body[0]) ? up.body : "{}");
	holt_giveaway_http_resp_free(&up);
	return 1;
}

static int gw_handle_draw(holt_ctx *h, const holt_http_req *req,
                          const char *id, holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	if (!gw_valid_id(id)) {
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid id\"}");
		return 1;
	}

	const char *secret = gw_get_admin_secret(h);
	char secret_hdr[320];
	snprintf(secret_hdr, sizeof(secret_hdr), "X-Holt-Giveaway-Secret: %s", secret);
	const char *hdrs[2] = { "Content-Type: application/json", secret_hdr };

	char base[256];
	gw_get_base_url(base, sizeof(base));
	char url[512];
	snprintf(url, sizeof(url), "%s/roblox/giveaways/%s/draw", base, id);

	holt_giveaway_http_resp up;
	int rc = gw_http_call("POST", url, hdrs, 2, "{}", 2, &up);
	holt_secure_zero(secret_hdr, sizeof(secret_hdr));

	if (rc != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"upstream unavailable\"}");
		return 1;
	}
	int status = (up.status >= 100 && up.status <= 599) ? (int)up.status : 502;
	holt_http_resp_set_json(resp, status, (up.body && up.body[0]) ? up.body : "{}");
	holt_giveaway_http_resp_free(&up);
	return 1;
}

static void gw_fill_meta_from_json(const char *json, char *title, size_t title_cap,
                                    char *reward_type, size_t rt_cap,
                                    int64_t *reward_amount, int *has_amount,
                                    char *item_name, size_t item_cap,
                                    char *ends_at, size_t ends_cap) {
	if (!json) return;
	if (!title[0]) (void)holt_json_get_string(json, "title", title, title_cap);
	if (!reward_type[0]) (void)holt_json_get_string(json, "rewardType", reward_type, rt_cap);
	if (!*has_amount) {
		int64_t v = 0;
		if (holt_json_get_int64(json, "rewardAmount", &v) == 0) {
			*reward_amount = v;
			*has_amount = 1;
		}
	}
	if (!item_name[0]) (void)holt_json_get_string(json, "rewardItemName", item_name, item_cap);
	if (!ends_at[0]) (void)holt_json_get_string(json, "endsAt", ends_at, ends_cap);
}

static int gw_handle_announce(holt_ctx *h, const holt_http_req *req,
                              const char *id, holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	if (!gw_valid_id(id)) {
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid id\"}");
		return 1;
	}
	char *body = NULL;
	if (gw_extract_body_str(req, &body) != 0 || !body || !body[0]) {
		free(body);
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid request body\"}");
		return 1;
	}

	char channel_id[GW_MAX_SNOWFLAKE_LEN + 1];
	channel_id[0] = '\0';
	if (holt_json_get_string(body, "channelId", channel_id, sizeof(channel_id)) != 0 ||
	    !gw_valid_snowflake(channel_id)) {
		free(body);
		holt_http_resp_set_json(resp, 400, "{\"ok\":false,\"error\":\"invalid channelId\"}");
		return 1;
	}

	char title[256] = {0};
	char reward_type[32] = {0};
	int64_t reward_amount = 0;
	int has_amount = 0;
	char item_name[160] = {0};
	char ends_at[96] = {0};
	char note[512] = {0};

	gw_fill_meta_from_json(body, title, sizeof(title), reward_type, sizeof(reward_type),
	                       &reward_amount, &has_amount, item_name, sizeof(item_name),
	                       ends_at, sizeof(ends_at));
	(void)holt_json_get_string(body, "note", note, sizeof(note));
	free(body);

	const char *bot_token = gw_get_discord_bot_token();
	if (!bot_token) {
		holt_http_resp_set_json(resp, 500,
		                        "{\"ok\":false,\"error\":\"discord bot token not configured\"}");
		return 1;
	}

	/* Fetch details from upstream if title or rewardType was omitted. */
	if (!title[0] || !reward_type[0]) {
		char base[256];
		gw_get_base_url(base, sizeof(base));
		char fetch_url[512];
		snprintf(fetch_url, sizeof(fetch_url), "%s/roblox/giveaways?id=%s", base, id);

		holt_giveaway_http_resp up;
		if (gw_http_call("GET", fetch_url, NULL, 0, NULL, 0, &up) == 0) {
			if (up.status >= 200 && up.status < 300 && up.body && up.body[0]) {
				gw_fill_meta_from_json(up.body, title, sizeof(title), reward_type, sizeof(reward_type),
				                       &reward_amount, &has_amount, item_name, sizeof(item_name),
				                       ends_at, sizeof(ends_at));
				char *sub = gw_json_find_subobject(up.body, "giveaway");
				if (sub) {
					gw_fill_meta_from_json(sub, title, sizeof(title), reward_type, sizeof(reward_type),
					                       &reward_amount, &has_amount, item_name, sizeof(item_name),
					                       ends_at, sizeof(ends_at));
					free(sub);
				}
			}
			holt_giveaway_http_resp_free(&up);
		}
	}

	if (!title[0]) snprintf(title, sizeof(title), "Roblox Giveaway");

	char advert[256];
	gw_build_advert_url(id, advert, sizeof(advert));

	char reward_text[256];
	if (strcmp(reward_type, "item") == 0) {
		snprintf(reward_text, sizeof(reward_text), "%s (item)",
		         item_name[0] ? item_name : "Exclusive Item");
	} else if (reward_type[0] && has_amount) {
		snprintf(reward_text, sizeof(reward_text), "%lld %s",
		         (long long)reward_amount, reward_type);
	} else if (reward_type[0]) {
		snprintf(reward_text, sizeof(reward_text), "%s", reward_type);
	} else {
		snprintf(reward_text, sizeof(reward_text), "Prize drop on roblox.in.net");
	}

	gw_buf desc;
	gw_buf_init(&desc);
	gw_buf_append(&desc, "Enter now: ");
	gw_buf_append(&desc, advert);
	gw_buf_append(&desc, "\nNew players receive a **100 Tix signup bonus** on roblox.in.net.");
	if (note[0]) {
		gw_buf_append(&desc, "\n\n");
		gw_buf_append(&desc, note);
	}

	gw_buf payload;
	gw_buf_init(&payload);
	gw_buf_append(&payload, "{\"embeds\":[{\"title\":");
	gw_buf_append_json_str(&payload, title);
	gw_buf_append(&payload, ",\"url\":");
	gw_buf_append_json_str(&payload, advert);
	gw_buf_append(&payload, ",\"description\":");
	gw_buf_append_json_str(&payload, desc.data ? desc.data : "");
	gw_buf_append(&payload, ",\"color\":5793266,\"fields\":[{\"name\":\"Reward\",\"value\":");
	gw_buf_append_json_str(&payload, reward_text);
	gw_buf_append(&payload, ",\"inline\":true},{\"name\":\"Signup Bonus\",\"value\":\"100 Tix\","
	                        "\"inline\":true}");
	if (ends_at[0]) {
		gw_buf_append(&payload, ",{\"name\":\"Ends At\",\"value\":");
		gw_buf_append_json_str(&payload, ends_at);
		gw_buf_append(&payload, ",\"inline\":false}");
	}
	gw_buf_append(&payload, ",{\"name\":\"Entry Link\",\"value\":");
	gw_buf_append_json_str(&payload, advert);
	gw_buf_append(&payload, ",\"inline\":false}]}]}");
	gw_buf_free(&desc);

	if (payload.err) {
		gw_buf_free(&payload);
		holt_http_resp_set_json(resp, 500, "{\"ok\":false,\"error\":\"payload build failed\"}");
		return 1;
	}

	char auth_hdr[320];
	snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bot %s", bot_token);
	const char *hdrs[2] = { "Content-Type: application/json", auth_hdr };

	char durl[256];
	snprintf(durl, sizeof(durl), "%s/channels/%s/messages", GW_DISCORD_API_BASE, channel_id);

	holt_giveaway_http_resp dup;
	int rc = gw_http_call("POST", durl, hdrs, 2, payload.data, payload.len, &dup);
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));
	gw_buf_free(&payload);

	if (rc != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"discord unavailable\"}");
		return 1;
	}

	int status = (dup.status >= 100 && dup.status <= 599) ? (int)dup.status : 502;
	if (status >= 200 && status < 300) {
		gw_buf out;
		gw_buf_init(&out);
		gw_buf_append(&out, "{\"ok\":true,\"id\":");
		gw_buf_append_json_str(&out, id);
		gw_buf_append(&out, ",\"channelId\":");
		gw_buf_append_json_str(&out, channel_id);
		gw_buf_append(&out, ",\"advertUrl\":");
		gw_buf_append_json_str(&out, advert);
		gw_buf_append(&out, ",\"discord\":");
		if (dup.body && (dup.body[0] == '{' || dup.body[0] == '[')) {
			gw_buf_append(&out, dup.body);
		} else {
			gw_buf_append(&out, "null");
		}
		gw_buf_append(&out, "}");
		holt_http_resp_set_json(resp, status, out.err ? "{\"ok\":true}" : out.data);
		gw_buf_free(&out);
	} else {
		holt_http_resp_set_json(resp, status, (dup.body && dup.body[0]) ? dup.body : "{}");
	}
	holt_giveaway_http_resp_free(&dup);
	return 1;
}

static int gw_handle_guild_member(holt_ctx *h, const holt_http_req *req,
                                  const char *guild_id, const char *user_id,
                                  holt_http_resp *resp) {
	if (!gw_check_admin(h, req)) {
		holt_http_resp_set_json(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}");
		return 1;
	}
	if (!gw_valid_snowflake(guild_id) || !gw_valid_snowflake(user_id)) {
		holt_http_resp_set_json(resp, 400,
		                        "{\"ok\":false,\"error\":\"invalid guildId or userId\"}");
		return 1;
	}

	char cache_key[128];
	snprintf(cache_key, sizeof(cache_key), "holt:dguild:v1:%s:%s", guild_id, user_id);

	hw_redis_client *rc = (h && h->app) ? h->app->redis : NULL;
	if (rc && rc->ops && rc->ops->get) {
		char *val = NULL;
		size_t vlen = 0;
		if (rc->ops->get(rc->impl, cache_key, &val, &vlen) == 1 && val) {
			int in_guild = (val[0] == '1');
			free(val);
			char json[256];
			snprintf(json, sizeof(json),
			         "{\"ok\":true,\"inGuild\":%s,\"guildId\":\"%s\",\"userId\":\"%s\"}",
			         in_guild ? "true" : "false", guild_id, user_id);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}
		free(val);
	}

	const char *bot_token = gw_get_discord_bot_token();
	if (!bot_token) {
		holt_http_resp_set_json(resp, 500,
		                        "{\"ok\":false,\"error\":\"discord bot token not configured\"}");
		return 1;
	}

	char auth_hdr[320];
	snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bot %s", bot_token);
	const char *hdrs[1] = { auth_hdr };

	char durl[256];
	snprintf(durl, sizeof(durl), "%s/guilds/%s/members/%s", GW_DISCORD_API_BASE, guild_id, user_id);

	holt_giveaway_http_resp dup;
	int call_rc = gw_http_call("GET", durl, hdrs, 1, NULL, 0, &dup);
	holt_secure_zero(auth_hdr, sizeof(auth_hdr));

	if (call_rc != 0) {
		holt_http_resp_set_json(resp, 502, "{\"ok\":false,\"error\":\"discord unavailable\"}");
		return 1;
	}

	long status = dup.status;
	holt_giveaway_http_resp_free(&dup);

	if (status != 200 && status != 404) {
		holt_http_resp_set_json(resp, 502,
		                        "{\"ok\":false,\"error\":\"discord guild check failed\"}");
		return 1;
	}

	int in_guild = (status == 200);
	if (rc && rc->ops && rc->ops->set) {
		const char *cv = in_guild ? "1" : "0";
		(void)rc->ops->set(rc->impl, cache_key, cv, 1, GW_GUILD_CACHE_TTL_MS);
	}

	char json[256];
	snprintf(json, sizeof(json),
	         "{\"ok\":true,\"inGuild\":%s,\"guildId\":\"%s\",\"userId\":\"%s\"}",
	         in_guild ? "true" : "false", guild_id, user_id);
	holt_http_resp_set_json(resp, 200, json);
	return 1;
}

// ---- Main router -----------------------------------------------------------------------------

int holt_giveaway_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	if (!h || !req || !req->path || !req->method || !resp) return 0;

	const char *path = req->path;
	const char *method = req->method;

	int is_panel = (strcmp(path, "/_holt/giveaways") == 0 ||
	                strcmp(path, "/_holt/giveaways/") == 0);
	int is_api_base = (strcmp(path, "/_holt/api/giveaways") == 0);
	int is_api_sub = (strncmp(path, "/_holt/api/giveaways/", 21) == 0);
	int is_guild_check = (strncmp(path, "/_holt/api/discord/guild/", 25) == 0);

	if (!is_panel && !is_api_base && !is_api_sub && !is_guild_check) return 0;

	gw_set_cors(resp);

	if (strcmp(method, "OPTIONS") == 0) {
		resp->status = 204;
		holt_http_resp_set_body(resp, "", 0);
		return 1;
	}

	/* 1. Admin panel UI */
	if (is_panel) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"ok\":false,\"error\":\"method not allowed\"}");
			return 1;
		}
		return gw_serve_panel(resp);
	}

	/* 2 & 4. /_holt/api/giveaways */
	if (is_api_base) {
		if (strcmp(method, "GET") == 0) return gw_handle_list(h, req, resp);
		if (strcmp(method, "POST") == 0) return gw_handle_create(h, req, resp);
		holt_http_resp_set_json(resp, 405, "{\"ok\":false,\"error\":\"method not allowed\"}");
		return 1;
	}

	// 3, 5, 6. /_holt/api/giveaways/*
	if (is_api_sub) {
		const char *rest = path + 21;
		if (strcmp(rest, "signup-bonus") == 0) {
			if (strcmp(method, "GET") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"ok\":false,\"error\":\"method not allowed\"}");
				return 1;
			}
			return gw_handle_signup_bonus(h, req, resp);
		}
		const char *slash = strchr(rest, '/');
		if (slash && slash > rest) {
			size_t id_len = (size_t)(slash - rest);
			if (id_len <= GW_MAX_ID_LEN) {
				char id[GW_MAX_ID_LEN + 1];
				memcpy(id, rest, id_len);
				id[id_len] = '\0';
				const char *action = slash + 1;
				if (strcmp(action, "draw") == 0) {
					if (strcmp(method, "POST") != 0) {
						holt_http_resp_set_json(resp, 405,
						                        "{\"ok\":false,\"error\":\"method not allowed\"}");
						return 1;
					}
					return gw_handle_draw(h, req, id, resp);
				}
				if (strcmp(action, "announce") == 0) {
					if (strcmp(method, "POST") != 0) {
						holt_http_resp_set_json(resp, 405,
						                        "{\"ok\":false,\"error\":\"method not allowed\"}");
						return 1;
					}
					return gw_handle_announce(h, req, id, resp);
				}
			}
		}
		holt_http_resp_set_json(resp, 404, "{\"ok\":false,\"error\":\"not found\"}");
		return 1;
	}

	/* 7. /_holt/api/discord/guild/<guild_id>/member/<user_id> */
	if (is_guild_check) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"ok\":false,\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *rest = path + 25;
		const char *mid = strstr(rest, "/member/");
		if (mid && mid > rest) {
			size_t g_len = (size_t)(mid - rest);
			const char *uid = mid + 8;
			if (g_len <= GW_MAX_SNOWFLAKE_LEN && !strchr(uid, '/')) {
				char guild_id[GW_MAX_SNOWFLAKE_LEN + 1];
				memcpy(guild_id, rest, g_len);
				guild_id[g_len] = '\0';
				return gw_handle_guild_member(h, req, guild_id, uid, resp);
			}
		}
		holt_http_resp_set_json(resp, 404, "{\"ok\":false,\"error\":\"not found\"}");
		return 1;
	}

	return 0;
}
