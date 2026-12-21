/*
 * src/c/holt.c - Holt C11 module lifecycle, HTTP/WebSocket worker dispatch, and ACME/BYOD/platform
 * endpoints (/healthz, /.well-known/acme-challenge/, /ask, /internal/ask, /room/, /<platform>/).
 */
#include "holt/giveaway_panel.h"
#include "holt/guard_ip_allow.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// ---- Clock helpers (strictly separated monotonic vs wall-clock epoch) ------------------------

uint64_t holt_now_ms(const holt_ctx *h) {
	if (h && h->app && h->app->now_ms) {
		return h->app->now_ms(h->app->clock_ud);
	}
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

int64_t holt_wall_sec(const holt_ctx *h) {
	if (h && h->app && h->app->wall_sec) {
		return h->app->wall_sec(h->app->clock_ud);
	}
	return (int64_t)time(NULL);
}

// ---- HTTP response helpers -------------------------------------------------------------------

void holt_http_resp_init(holt_http_resp *resp) {
	if (!resp) return;
	memset(resp, 0, sizeof(*resp));
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
}

void holt_http_resp_free(holt_http_resp *resp) {
	if (!resp) return;
	free(resp->body);
	resp->body = NULL;
	resp->body_len = 0;
	resp->body_cap = 0;
}

static int valid_header_name(const char *s) {
	if (!s || !*s) return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '-' || c == '_' || c == '.' || c == '!' || c == '#' ||
		      c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
		      c == '^' || c == '`' || c == '|' || c == '~')) {
			return 0;
		}
	}
	return 1;
}

static int valid_header_value(const char *s) {
	if (!s) return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '\r' || c == '\n' || c == 0x7fu || (c < 0x20u && c != '\t')) return 0;
	}
	return 1;
}

int holt_http_resp_set_header(holt_http_resp *resp, const char *name, const char *value) {
	if (!resp || !valid_header_name(name) || !valid_header_value(value) ||
	    resp->extra_header_count >= HOLT_MAX_HEADERS) {
		return -1;
	}
	int n = snprintf(resp->extra_headers[resp->extra_header_count],
	                 sizeof(resp->extra_headers[0]), "%s: %s", name, value);
	if (n < 0 || (size_t)n >= sizeof(resp->extra_headers[0])) return -1;
	resp->extra_header_count++;
	return 0;
}

int holt_http_resp_set_body(holt_http_resp *resp, const void *data, size_t len) {
	if (!resp) return -1;
	if (len + 1u > resp->body_cap) {
		uint8_t *nb = realloc(resp->body, len + 1u);
		if (!nb) return -1;
		resp->body = nb;
		resp->body_cap = len + 1u;
	}
	if (len > 0 && data) memcpy(resp->body, data, len);
	resp->body[len] = '\0';
	resp->body_len = len;
	return 0;
}

int holt_http_resp_set_json(holt_http_resp *resp, int status, const char *json) {
	if (!resp || !json) return -1;
	resp->status = status;
	snprintf(resp->content_type, sizeof(resp->content_type), "application/json; charset=utf-8");
	(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");
	// X-Content-Type-Options: nosniff is emitted by holyWisp's response layer; setting it here
	// produced a duplicate header on every JSON response on the live edge.
	return holt_http_resp_set_body(resp, json, strlen(json));
}

static int ascii_strcasecmp(const char *a, const char *b) {
	while (*a && *b) {
		int ca = tolower((unsigned char)*a++);
		int cb = tolower((unsigned char)*b++);
		if (ca != cb) return ca - cb;
	}
	return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

const char *holt_http_req_header(const holt_http_req *req, const char *name) {
	if (!req || !name || !req->headers) return NULL;
	for (size_t i = 0; i < req->header_count; i++) {
		if (req->headers[i].name && ascii_strcasecmp(req->headers[i].name, name) == 0) {
			return req->headers[i].value;
		}
	}
	return NULL;
}

// ---- Config & lifecycle ----------------------------------------------------------------------

void holt_config_defaults(holt_config *cfg) {
	if (!cfg) return;
	memset(cfg, 0, sizeof(*cfg));
	cfg->licensing_enabled = 1;

	cfg->byod.fresh_ttl_s = 30;
	cfg->byod.stale_ttl_s = 86400;
	cfg->byod.retry_ttl_s = 5;
	cfg->byod.down_ttl_s = 2;
	cfg->byod.max_entries = 4096;
	cfg->byod.sites_mask = HOLT_SITE_MASK_ALL;
	cfg->byod.default_site = HOLT_SITE_HOLYWISP;
	cfg->byod.unavailable_site = HOLT_SITE_ABSTRACT;
	snprintf(cfg->byod.redis_hash, sizeof(cfg->byod.redis_hash), "linkroute:v1");
	snprintf(cfg->byod.invalidation_channel, sizeof(cfg->byod.invalidation_channel),
	         "linkroute:invalidate");

	cfg->gate.positive_ttl_s = 300;
	cfg->gate.negative_ttl_s = 30;
	cfg->gate.max_entries = 4096;
	snprintf(cfg->gate.cert_key_pattern, sizeof(cfg->gate.cert_key_pattern), "auto-ssl:%%s:latest");
	snprintf(cfg->gate.acme_key_pattern, sizeof(cfg->gate.acme_key_pattern), "holywisp:acme:%%s");
}

const holt_platform_config *holt_find_platform(const holt_ctx *h, const char *id) {
	if (!h || !id || !*id) return NULL;
	for (size_t i = 0; i < h->cfg.platform_count; i++) {
		if (strcmp(h->cfg.platforms[i].id, id) == 0) return &h->cfg.platforms[i];
	}
	return NULL;
}

holt_ctx *holt_new(const holt_config *cfg, hw_app_ctx *app) {
	if (!cfg || !app || app->abi_version != HOLT_ABI_VERSION) return NULL;
	holt_ctx *h = calloc(1, sizeof(*h));
	if (!h) return NULL;
	h->cfg = *cfg;
	h->app = app;

	// Precompute X-Holt-Principal derived key once at init (avoids per-request HMAC derivation).
	if (h->cfg.session_secret[0]) {
		static const char LABEL[] = "holt-chat principal v1";
		uint8_t dk[HOLT_SHA256_LEN];
		holt_hmac_sha256((const uint8_t *)h->cfg.session_secret, strlen(h->cfg.session_secret),
		                 (const uint8_t *)LABEL, sizeof(LABEL) - 1u, dk);
		(void)holt_b64url_encode(dk, sizeof(dk), h->principal_dk_b64, sizeof(h->principal_dk_b64));
		holt_secure_zero(dk, sizeof(dk));
	}

	h->byod = holt_byod_router_new(&h->cfg.byod, h);
	h->gate = holt_domain_gate_new(&h->cfg.gate, h);
	h->rooms = holt_room_mgr_new();
	h->filters = holt_filter_engine_new(h);
	h->guard = holt_guard_state_new();
	if (!h->byod || !h->gate || !h->rooms || !h->filters || !h->guard) {
		holt_free(h);
		return NULL;
	}
	/* The allowlist is read once, so a malformed entry cannot widen it later. */
	(void)holt_guard_ip_allow_load();
	return h;
}

void holt_free(holt_ctx *h) {
	if (!h) return;
	holt_guard_state_free(h->guard);
	holt_filter_engine_free(h->filters);
	holt_room_mgr_free(h->rooms);
	holt_domain_gate_free(h->gate);
	holt_byod_router_free(h->byod);
	// Never destroy h->app->redis or h->app->pg: those are shared pools owned by the host.
	free(h);
}

void holt_bind_app(holt_ctx *h, hw_app_ctx *app) {
	if (!h || !app) return;
	app->on_http = holt_on_http;
	app->on_ws = holt_on_ws;
	app->module_state = h;
}

// ---- Direct hot-path wrappers ----------------------------------------------------------------

enum holt_byod_site holt_byod_resolve(holt_ctx *h, const char *host) {
	if (!h || !h->byod) return HOLT_SITE_ABSTRACT;
	return holt_byod_router_resolve(h->byod, host);
}

void holt_byod_invalidate(holt_ctx *h, const char *domain) {
	if (!h || !h->byod) return;
	holt_byod_router_invalidate(h->byod, domain);
}

enum holt_domain_decision holt_allow_domain(holt_ctx *h, const char *sni) {
	if (!h || !h->gate) return HOLT_DOMAIN_DENY;
	return holt_domain_gate_allow(h->gate, sni);
}

void holt_domain_gate_invalidate(holt_ctx *h, const char *sni) {
	if (!h || !h->gate) return;
	holt_domain_gate_invalidate_entry(h->gate, sni);
}

// Strict RFC 8555 ACME HTTP-01 token validation ([A-Za-z0-9_-]{1,128}, matches redis_cert.c:1203).
static int valid_acme_token(const char *s) {
	if (!s || !*s) return 0;
	size_t len = 0;
	for (; s[len]; len++) {
		unsigned char c = (unsigned char)s[len];
		if (!(isalnum(c) || c == '_' || c == '-')) return 0;
		if (len >= 128) return 0;
	}
	return len > 0;
}

int holt_acme_get_token(holt_ctx *h, const char *token, char *out, size_t out_cap) {
	if (!h || !valid_acme_token(token) || !out || out_cap == 0) return -1;
	if (!h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->get) return -1;

	const char *pat = h->cfg.gate.acme_key_pattern[0] ? h->cfg.gate.acme_key_pattern
	                                                  : "holywisp:acme:%s";
	char key[256];
	if (holt_format_key_pattern(pat, token, key, sizeof(key)) != 0) return -1;

	char *val = NULL;
	size_t vlen = 0;
	int rc = h->app->redis->ops->get(h->app->redis->impl, key, &val, &vlen);
	if (rc != 1) {
		free(val);
		return rc;
	}
	if (vlen + 1u > out_cap) {
		free(val);
		return -1;
	}
	memcpy(out, val, vlen + 1u);
	free(val);
	return 1;
}

int holt_acme_set_token(holt_ctx *h, const char *token, const char *key_auth, uint64_t ttl_ms) {
	if (!h || !valid_acme_token(token) || !key_auth) return -1;
	if (!h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->set) return -1;

	const char *pat = h->cfg.gate.acme_key_pattern[0] ? h->cfg.gate.acme_key_pattern
	                                                  : "holywisp:acme:%s";
	char key[256];
	if (holt_format_key_pattern(pat, token, key, sizeof(key)) != 0) return -1;

	if (ttl_ms == 0) ttl_ms = 300000u;
	return h->app->redis->ops->set(h->app->redis->impl, key, key_auth, strlen(key_auth), ttl_ms);
}

// ---- Query, header & path parsing helpers ----------------------------------------------------

static int hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int query_param(const char *query, const char *key, char *out, size_t out_cap) {
	if (!query || !*query || !key || !*key || !out || out_cap == 0) return -1;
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
					int hi = hex_val(v[i + 1]);
					int lo = hex_val(v[i + 2]);
					if (hi >= 0 && lo >= 0) {
						ch = (char)((hi << 4) | lo);
						if (ch == '\0') return -1; // Reject embedded NUL byte injection
						i += 2u;
					}
				} else if (ch == '+') {
					ch = ' ';
				}
				if (o + 1u >= out_cap) return -1;
				out[o++] = ch;
			}
			out[o] = '\0';
			return 0;
		}
		if (!amp) break;
		p = amp + 1;
	}
	return -1;
}

// Strict Authorization: Bearer <single-non-ws-token> (matches holt-service.ts:199-204).
static const char *extract_bearer(const holt_http_req *req) {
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

static int valid_room_id(const char *s) {
	size_t len = strlen(s);
	if (len == 0 || len > 63) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '-' || c == '_')) return 0;
	}
	return 1;
}

// Extract `/<platform-id><rest>` matching PROXY_PATH in holt-service.ts:57.
static int split_platform_path(const char *path, char plat_out[33], const char **rest_out) {
	if (!path || path[0] != '/') return 0;
	const char *p = path + 1;
	if (!(p[0] >= 'a' && p[0] <= 'z')) return 0;
	size_t len = 0;
	while (p[len] && p[len] != '/') {
		char c = p[len];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return 0;
		if (len >= 32) return 0;
		plat_out[len] = c;
		len++;
	}
	if (len == 0) return 0;
	plat_out[len] = '\0';
	*rest_out = p + len; // "" or "/..."
	return 1;
}

static int require_x_holt(const holt_http_req *req, holt_http_resp *resp) {
	const char *xh = holt_http_req_header(req, "X-Holt");
	if (!xh || strcmp(xh, "1") != 0) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
		return 0;
	}
	return 1;
}

// ---- HTTP worker dispatch --------------------------------------------------------------------

int holt_on_http(void *module_state, const holt_http_req *req, holt_http_resp *resp) {
	holt_ctx *h = (holt_ctx *)module_state;
	if (!h || !req || !req->path || !req->method || !resp) return -1;

	const char *path = req->path;
	const char *method = req->method;

	// 1. Health check (matches holt-service.ts:314: text/plain "ok").
	if (strcmp(path, "/healthz") == 0) {
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
		holt_http_resp_set_body(resp, "ok", 2);
		return 1;
	}

	// 2. ACME HTTP-01 challenge endpoint backed by shared Redis.
	const char *acme_prefix = "/.well-known/acme-challenge/";
	size_t acme_plen = strlen(acme_prefix);
	if (strncmp(path, acme_prefix, acme_plen) == 0 && strcmp(method, "GET") == 0) {
		const char *token = path + acme_plen;
		if (!valid_acme_token(token)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid token\"}");
			return 1;
		}
		char key_auth[512];
		int rc = holt_acme_get_token(h, token, key_auth, sizeof(key_auth));
		if (rc == 1) {
			resp->status = 200;
			snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
			holt_http_resp_set_body(resp, key_auth, strlen(key_auth));
			return 1;
		}
		// Pass through to holyWisp's native ACME HTTP-01 handler when Holt does not hold this token.
		return 0;
	}

	// 3. On-demand TLS approval gate (/ask or /internal/ask; fail-closed on X-BYOD-Token).
	if ((strcmp(path, "/ask") == 0 || strcmp(path, "/internal/ask") == 0) &&
	    strcmp(method, "GET") == 0) {
		const char *tok = holt_http_req_header(req, "X-BYOD-Token");
		if (!holt_verify_byod_token(h, tok)) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"invalid byod token\"}");
			return 1;
		}
		char domain[HOLT_MAX_DOMAIN_LEN + 1];
		if (query_param(req->query, "domain", domain, sizeof(domain)) != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing domain\"}");
			return 1;
		}
		enum holt_domain_decision dec = holt_allow_domain(h, domain);
		if (dec == HOLT_DOMAIN_ALLOW) {
			if (strcmp(path, "/ask") == 0) {
				resp->status = 204;
				holt_http_resp_set_body(resp, "", 0);
			} else {
				holt_http_resp_set_json(resp, 200, "{\"allow\":true}");
			}
		} else if (dec == HOLT_DOMAIN_DENY) {
			holt_http_resp_set_json(resp, 403, "{\"allow\":false}");
		} else {
			holt_http_resp_set_json(resp, 503, "{\"error\":\"gate unavailable\"}");
		}
		return 1;
	}

	// 4. /room/ session and room state endpoints.
	if (strncmp(path, "/room/", 6) == 0) {
		if (holt_is_ip_banned(h, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}

		if (strcmp(path, "/room/session") == 0 && strcmp(method, "POST") == 0) {
			const char *tok = holt_http_req_header(req, "X-BYOD-Token");
			if (!holt_verify_byod_token(h, tok)) {
				holt_http_resp_set_json(resp, 403, "{\"error\":\"invalid byod token\"}");
				return 1;
			}
			holt_principal p;
			memset(&p, 0, sizeof(p));
			snprintf(p.platform_id, sizeof(p.platform_id), "room");
			snprintf(p.key, sizeof(p.key), "room:%s",
			         (req->client_ip && *req->client_ip) ? req->client_ip : "anon");
			snprintf(p.name, sizeof(p.name), "guest");
			if (req->body && req->body_len > 0) {
				char body_str[512];
				size_t copy = req->body_len < sizeof(body_str) - 1u ? req->body_len
				                                                    : sizeof(body_str) - 1u;
				memcpy(body_str, req->body, copy);
				body_str[copy] = '\0';
				char name_buf[84];
				if (holt_json_get_string(body_str, "name", name_buf, sizeof(name_buf)) == 0 &&
				    name_buf[0]) {
					snprintf(p.name, sizeof(p.name), "%s", name_buf);
				}
			}
			char token[2048];
			if (holt_issue_session(h, &p, 900, token, sizeof(token)) != 0) {
				holt_http_resp_set_json(resp, 500, "{\"error\":\"session issue failed\"}");
				return 1;
			}
			char key_esc[340];
			char ip_esc[128];
			holt_json_escape(p.key, key_esc, sizeof(key_esc));
			holt_json_escape(req->client_ip ? req->client_ip : "", ip_esc, sizeof(ip_esc));
			char json[2600];
			snprintf(json, sizeof(json),
			         "{\"session\":\"%s\",\"key\":\"%s\",\"client_ip\":\"%s\"}",
			         token, key_esc, ip_esc);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}

		if (strcmp(method, "GET") == 0) {
			const char *rest = path + 6;
			const char *slash = strchr(rest, '/');
			if (slash && strcmp(slash, "/state") == 0) {
				char room_id[64];
				size_t rlen = (size_t)(slash - rest);
				if (rlen == 0 || rlen >= sizeof(room_id)) {
					holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid room\"}");
					return 1;
				}
				memcpy(room_id, rest, rlen);
				room_id[rlen] = '\0';
				if (!valid_room_id(room_id)) {
					holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid room\"}");
					return 1;
				}
				holt_room_http_state(h->rooms, room_id, resp);
				return 1;
			}
		}
		holt_http_resp_set_json(resp, 404, "{\"error\":\"not found\"}");
		return 1;
	}

	// 5. Direct /_holt/* mount (enforces licensing whenever licensing_enabled is on).
	if (strncmp(path, "/_holt/", 7) == 0) {
		if (strcmp(path, "/_holt/health") == 0) {
			if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
				return 1;
			}
			holt_http_resp_set_json(resp, 200, "{\"ok\":true,\"service\":\"holt\"}");
			return 1;
		}
		if (holt_is_ip_banned(h, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		if (strncmp(path, "/_holt/api/filter/", 18) == 0 ||
		    strncmp(path, "/_holt/api/t/", 13) == 0) {
			if (holt_filter_handle_http(h, req, resp)) return 1;
		}
		if (holt_giveaway_handle_http(h, req, resp)) return 1;
		const char *lic = holt_http_req_header(req, "X-Holt-License");
		if (holt_check_license(h, "holt", lic, NULL) != HOLT_LIC_OK) {
			holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
			return 1;
		}
		if (strcmp(path, "/_holt/me") == 0) {
			if (strcmp(method, "GET") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
				return 1;
			}
			if (!require_x_holt(req, resp)) return 1;
			holt_http_resp_set_header(resp, "Vary", "Cookie, Authorization");
			const char *tok = extract_bearer(req);
			holt_principal p;
			if (!tok || holt_verify_session(h, tok, &p) != 0) {
				holt_http_resp_set_json(resp, 200, "{\"principal\":null,\"links\":{}}");
				return 1;
			}
			char key_esc[340];
			char plat_esc[72];
			char name_esc[180];
			holt_json_escape(p.key, key_esc, sizeof(key_esc));
			holt_json_escape(p.platform_id, plat_esc, sizeof(plat_esc));
			holt_json_escape(p.name, name_esc, sizeof(name_esc));
			char json[1024];
			snprintf(json, sizeof(json),
			         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
			         "\"emailVerified\":%s,\"admin\":%s},\"links\":{}}",
			         key_esc, plat_esc, name_esc,
			         p.email_verified ? "true" : "false", p.admin ? "true" : "false");
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}
		holt_http_resp_set_json(resp, 404, "{\"error\":\"not found\"}");
		return 1;
	}

	// 6. Dynamic platform proxy-embedding routes: /<platform-id>/* (always enforces X-Holt-License).
	char plat_id[33];
	const char *rest = NULL;
	if (split_platform_path(path, plat_id, &rest)) {
		const holt_platform_config *pconf = holt_find_platform(h, plat_id);
		// Always support configured platforms plus built-in "systemya" route.
		if (!pconf && strcmp(plat_id, "systemya") != 0) {
			return 0; // Not a Holt platform; fall through to holyWisp.
		}

		// Edge IP ban check covers both /<id> and /<id>/...
		if (holt_is_ip_banned(h, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}

		const char *lic = holt_http_req_header(req, "X-Holt-License");
		enum holt_license_status lstat = holt_check_license(h, plat_id, lic, NULL);
		if (lstat != HOLT_LIC_OK) {
			if (strcmp(rest, "/_holt/me") == 0 || strcmp(rest, "/_holt/session") == 0) {
				holt_http_resp_set_json(resp, 403,
				                        "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
			} else {
				resp->status = 403;
				snprintf(resp->content_type, sizeof(resp->content_type),
				         "text/plain; charset=utf-8");
				static const char UNLIC[] =
					"This site is not licensed to embed this chat, or its license has expired or been revoked.";
				holt_http_resp_set_body(resp, UNLIC, sizeof(UNLIC) - 1u);
			}
			return 1;
		}

		// GET /<id> -> 308 redirect to /<id>/ (matches holt-service.ts:418-423).
		if (rest[0] == '\0') {
			char loc[64];
			snprintf(loc, sizeof(loc), "/%s/", plat_id);
			resp->status = 308;
			holt_http_resp_set_header(resp, "Location", loc);
			holt_http_resp_set_body(resp, "", 0);
			return 1;
		}

		if (strcmp(rest, "/_holt/session") == 0) {
			if (strcmp(method, "POST") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
				return 1;
			}
			if (!require_x_holt(req, resp)) return 1;
			holt_http_resp_set_header(resp, "Vary", "Cookie, Authorization");

			const char *ns = (pconf && pconf->identity_namespace[0]) ? pconf->identity_namespace
			                                                         : plat_id;
			holt_principal p;
			memset(&p, 0, sizeof(p));
			snprintf(p.platform_id, sizeof(p.platform_id), "%s", plat_id);
			snprintf(p.key, sizeof(p.key), "%s:%s", ns,
			         (req->client_ip && *req->client_ip) ? req->client_ip : "anon");
			snprintf(p.name, sizeof(p.name), "%s-user", plat_id);

			char token[2048];
			if (holt_issue_session(h, &p, 900, token, sizeof(token)) != 0) {
				holt_http_resp_set_json(resp, 500, "{\"error\":\"session issue failed\"}");
				return 1;
			}
			char key_esc[340];
			char name_esc[180];
			holt_json_escape(p.key, key_esc, sizeof(key_esc));
			holt_json_escape(p.name, name_esc, sizeof(name_esc));
			int64_t exp_ms = (holt_wall_sec(h) + 900) * 1000LL;
			char json[2800];
			snprintf(json, sizeof(json),
			         "{\"session\":\"%s\",\"expiresAt\":%lld,"
			         "\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
			         "\"emailVerified\":false,\"avatar\":null,\"tier\":null,\"admin\":false},"
			         "\"links\":{}}",
			         token, (long long)exp_ms, key_esc, plat_id, name_esc);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}

		if (strcmp(rest, "/_holt/me") == 0 || strcmp(rest, "/_holt/api/auth/me") == 0) {
			if (strcmp(method, "GET") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
				return 1;
			}
			if (strcmp(rest, "/_holt/me") == 0 && !require_x_holt(req, resp)) return 1;
			holt_http_resp_set_header(resp, "Vary", "Cookie, Authorization");

			const char *tok = extract_bearer(req);
			holt_principal p;
			if (!tok || holt_verify_session(h, tok, &p) != 0 ||
			    strcmp(p.platform_id, plat_id) != 0) {
				holt_http_resp_set_json(resp, 200, "{\"principal\":null,\"links\":{}}");
				return 1;
			}
			char key_esc[340];
			char plat_esc[72];
			char name_esc[180];
			holt_json_escape(p.key, key_esc, sizeof(key_esc));
			holt_json_escape(p.platform_id, plat_esc, sizeof(plat_esc));
			holt_json_escape(p.name, name_esc, sizeof(name_esc));
			char json[1024];
			snprintf(json, sizeof(json),
			         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
			         "\"emailVerified\":%s,\"admin\":%s},\"links\":{}}",
			         key_esc, plat_esc, name_esc,
			         p.email_verified ? "true" : "false", p.admin ? "true" : "false");
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}

		if (strcmp(rest, "/state") == 0 && strcmp(method, "GET") == 0) {
			holt_room_http_state(h->rooms, plat_id, resp);
			return 1;
		}

		holt_http_resp_set_json(resp, 404, "{\"error\":\"not found\"}");
		return 1;
	}

	return 0; // Not a Holt route; let holyWisp handle it.
}

// ---- WebSocket worker dispatch ---------------------------------------------------------------

int holt_on_ws(void *module_state, holt_ws_conn *conn, const holt_ws_frame *frame) {
	holt_ctx *h = (holt_ctx *)module_state;
	if (!h || !conn || !conn->path || !frame) return -1;

	if (strncmp(conn->path, "/room/", 6) == 0) {
		const char *room_id = conn->path + 6;
		if (!valid_room_id(room_id)) {
			if (conn->close) conn->close(conn, 1008, "invalid room");
			return 1;
		}
		return holt_room_on_ws(h, h->rooms, room_id, "room", 0, conn, frame);
	}

	if (strcmp(conn->path, "/_holt/api/rt") == 0) {
		if (frame->opcode == HOLT_WS_OPEN) {
			if (holt_check_license(h, "holt", conn->license_hdr, NULL) != HOLT_LIC_OK) {
				if (conn->close) conn->close(conn, 4003, "unlicensed");
				return 1;
			}
		}
		return holt_room_on_ws(h, h->rooms, "holt", "holt", 1, conn, frame);
	}

	char plat_id[33];
	const char *rest = NULL;
	if (split_platform_path(conn->path, plat_id, &rest) &&
	    strcmp(rest, "/_holt/api/rt") == 0) {
		const holt_platform_config *pconf = holt_find_platform(h, plat_id);
		if (!pconf && strcmp(plat_id, "systemya") != 0) return 0;

		if (frame->opcode == HOLT_WS_OPEN) {
			enum holt_license_status lstat = holt_check_license(h, plat_id, conn->license_hdr, NULL);
			if (lstat != HOLT_LIC_OK) {
				if (conn->close) conn->close(conn, 4003, "unlicensed");
				return 1;
			}
		}
		return holt_room_on_ws(h, h->rooms, plat_id, plat_id, 1, conn, frame);
	}

	return 0;
}
