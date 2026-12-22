/*
 * src/c/c_backend_v2.c - Feature-flagged C11 backend own-accounts slice.
 */
#include "holt/c_backend_v2.h"
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int holt_c_backend_v2_env_enabled(void) {
	const char *v = getenv("HOLT_C_BACKEND_V2");
	return (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)) ? 1 : 0;
}

static int is_valid_presence(const char *s) {
	if (!s) return 0;
	return strcmp(s, "online") == 0 || strcmp(s, "idle") == 0 ||
	       strcmp(s, "dnd") == 0 || strcmp(s, "invisible") == 0 ||
	       strcmp(s, "offline") == 0;
}

static const char *bearer_from_req(const holt_http_req *req) {
	const char *auth = holt_http_req_header(req, "Authorization");
	if (!auth) return NULL;
	if (strncmp(auth, "Bearer ", 7u) != 0) return NULL;
	const char *tok = auth + 7u;
	return tok[0] ? tok : NULL;
}

static int parse_platform_rest(const char *path, char plat_out[33], const char **rest_out) {
	if (!path || path[0] != '/') return 0;
	const char *s = path + 1;
	const char *slash = strchr(s, '/');
	if (!slash) return 0;
	size_t plen = (size_t)(slash - s);
	if (plen == 0 || plen > 32u) return 0;
	if (!islower((unsigned char)s[0])) return 0;
	for (size_t i = 0; i < plen; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(islower(c) || isdigit(c) || c == '-')) return 0;
	}
	memcpy(plat_out, s, plen);
	plat_out[plen] = '\0';
	*rest_out = slash;
	return 1;
}

static int valid_subject_id(const char *s) {
	if (!s || !s[0]) return 0;
	size_t n = 0;
	for (const char *p = s; *p; p++, n++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
	}
	return n >= 1u && n <= 128u;
}

size_t holt_c_backend_v2_forwarded_cookies(const char *cookie_hdr,
                                           const char *const *allow_names,
                                           size_t allow_count,
                                           char *out, size_t out_cap) {
	if (!out || out_cap == 0) return 0;
	out[0] = '\0';
	if (!cookie_hdr || !cookie_hdr[0]) return 0;

	size_t pos = 0;
	const char *p = cookie_hdr;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ';') p++;
		if (!*p) break;
		const char *semi = strchr(p, ';');
		const char *end = semi ? semi : (p + strlen(p));
		while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
		const char *eq = memchr(p, '=', (size_t)(end - p));
		if (eq && eq > p) {
			const char *nend = eq;
			while (nend > p && (nend[-1] == ' ' || nend[-1] == '\t')) nend--;
			size_t nlen = (size_t)(nend - p);
			int keep = (allow_names == NULL || allow_count == 0);
			for (size_t i = 0; !keep && i < allow_count; i++) {
				if (allow_names[i] && strlen(allow_names[i]) == nlen &&
				    memcmp(p, allow_names[i], nlen) == 0) {
					keep = 1;
				}
			}
			if (keep) {
				size_t plen = (size_t)(end - p);
				size_t sep = (pos > 0) ? 2u : 0u;
				if (pos + sep + plen < out_cap) {
					if (sep) {
						out[pos++] = ';';
						out[pos++] = ' ';
					}
					memcpy(out + pos, p, plen);
					pos += plen;
					out[pos] = '\0';
				}
			}
		}
		if (!semi) break;
		p = semi + 1;
	}
	return pos;
}

int holt_c_backend_v2_principal_from_user_state(const char *platform_id,
                                                const char *identity_namespace,
                                                int trusted,
                                                const char *json, size_t json_len,
                                                holt_principal *out) {
	if (!platform_id || !platform_id[0] || !identity_namespace || !identity_namespace[0] ||
	    !json || json_len == 0 || !out) {
		return -1;
	}
	memset(out, 0, sizeof(*out));
	char buf[4096];
	size_t cp = json_len < sizeof(buf) - 1u ? json_len : sizeof(buf) - 1u;
	memcpy(buf, json, cp);
	buf[cp] = '\0';

	char id[140] = { 0 };
	if (holt_json_get_string(buf, "id", id, sizeof(id)) != 0 || !id[0]) {
		return 0; /* Signed out: no user id */
	}
	if (!valid_subject_id(id)) return -1;

	char name[84] = { 0 };
	if (trusted) {
		(void)holt_json_get_string(buf, "displayName", name, sizeof(name));
	}
	if (!name[0]) {
		(void)holt_json_get_string(buf, "username", name, sizeof(name));
	}
	if (!name[0]) {
		(void)holt_json_get_string(buf, "name", name, sizeof(name));
	}
	if (!name[0]) {
		snprintf(name, sizeof(name), "%s", id);
	}

	snprintf(out->key, sizeof(out->key), "%s:%s", identity_namespace, id);
	snprintf(out->platform_id, sizeof(out->platform_id), "%s", platform_id);
	snprintf(out->name, sizeof(out->name), "%s", name);
	out->email_verified = (strstr(buf, "\"emailVerified\":true") != NULL) ? 1 : 0;
	out->admin = (trusted && strstr(buf, "\"admin\":true") != NULL) ? 1 : 0;
	return 1;
}

int holt_c_backend_v2_handle_http(const holt_c_backend_v2_cfg *cfg,
                                  const holt_http_req *req,
                                  holt_http_resp *resp) {
	if (!cfg || !cfg->enabled || !cfg->holt || !req || !req->path || !req->method || !resp) {
		return 0;
	}

	const char *path = req->path;
	const char *method = req->method;

	if (strcmp(path, "/_holt/api/c-backend/status") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		holt_shm_stats st;
		memset(&st, 0, sizeof(st));
		int has_shm = (cfg->shm && holt_shm_get_stats(cfg->shm, &st) == 0) ? 1 : 0;
		const char *shm_mode = holt_shm_backend_name(cfg->shm);
		char json[512];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"c_backend_v2\":true,\"shm_mapped\":%s,\"shm_mode\":\"%s\","
		         "\"shm_size\":%zu,\"shm_generation\":%llu,"
		         "\"wasm_cache_entries\":%zu,\"filter_list_entries\":%zu,\"account_entries\":%zu}",
		         has_shm ? "true" : "false", shm_mode,
		         st.total_bytes, (unsigned long long)st.generation,
		         st.wasm_used, st.filter_list_used, st.account_used);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/health") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char json[256];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"service\":\"holt\",\"c_backend_v2\":true,"
		         "\"vendors\":%d,\"shm_mode\":\"%s\"}",
		         HOLT_FILTER_VENDOR_COUNT, holt_shm_backend_name(cfg->shm));
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* Guard routes: /_holt/api/t/..., /_holt/api/filter/detect, /_holt/api/filter/extensions/catalog. */
	if (strncmp(path, "/_holt/api/t/", 13u) == 0 ||
	    strcmp(path, "/_holt/api/filter/detect") == 0 ||
	    strcmp(path, "/_holt/api/filter/detect.js") == 0 ||
	    strcmp(path, "/_holt/api/filter/extensions/catalog") == 0) {
		if (req->body_len > 64u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_guard_handle_http(cfg->holt, req, resp);
	}

	/* Endpoint 1: GET /_holt/api/filter/vendors (migrated filter catalog route). */
	if (strcmp(path, "/_holt/api/filter/vendors") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_filter_handle_http(cfg->holt, req, resp);
	}

	/* Endpoint 2: GET /_holt/api/filter/check and POST /_holt/api/filter/bulkcheck. */
	if (strcmp(path, "/_holt/api/filter/check") == 0 ||
	    strcmp(path, "/_holt/api/filter/bulkcheck") == 0) {
		int is_bulk = (strcmp(path, "/_holt/api/filter/bulkcheck") == 0);
		if ((!is_bulk && strcmp(method, "GET") != 0) ||
		    (is_bulk && strcmp(method, "POST") != 0)) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (is_bulk && req->body_len > 64u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_filter_handle_http(cfg->holt, req, resp);
	}

	/* POST /api/platform/<id>/(identities|forget) (migrated from holt-service.ts:349-350, 554-585). */
	if (strncmp(path, "/api/platform/", 14u) == 0) {
		const char *pstart = path + 14u;
		const char *slash = strchr(pstart, '/');
		if (!slash || slash == pstart || (size_t)(slash - pstart) > 32u) return 0;
		const char *action = slash + 1;
		if (strcmp(action, "identities") != 0 && strcmp(action, "forget") != 0) return 0;
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char pid[33];
		size_t plen = (size_t)(slash - pstart);
		memcpy(pid, pstart, plen);
		pid[plen] = '\0';
		const char *lic_hdr = holt_http_req_header(req, "X-Holt-License");
		if (holt_check_license(cfg->holt, pid, lic_hdr, NULL) != HOLT_LIC_OK) {
			holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"bad request\"}");
			return 1;
		}
		if (req->body_len > 256u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		char prefix[40];
		snprintf(prefix, sizeof(prefix), "\"%s:", pid);
		size_t count = 0;
		const char *scan = (const char *)req->body;
		const char *end = scan + req->body_len;
		while (scan < end) {
			const char *hit = strstr(scan, prefix);
			if (!hit || hit >= end) break;
			count++;
			scan = hit + strlen(prefix);
		}
		char json[128];
		if (strcmp(action, "identities") == 0) {
			snprintf(json, sizeof(json), "{\"updated\":%zu}", count);
		} else {
			snprintf(json, sizeof(json), "{\"forgotten\":%zu}", count);
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	char plat_id[33];
	const char *rest = NULL;
	if (!parse_platform_rest(path, plat_id, &rest)) return 0;

	int is_me_route = (strcmp(rest, "/_holt/me") == 0);
	int is_session_route = (strcmp(rest, "/_holt/session") == 0);
	int is_byod_status_route = (strcmp(rest, "/_holt/api/byod/status") == 0);
	int is_byod_resolve_route = (strcmp(rest, "/_holt/api/byod/resolve") == 0);
	int is_byod_invalidate_route = (strcmp(rest, "/_holt/api/byod/invalidate") == 0);
	int is_own_route = (is_me_route ||
	                    is_session_route ||
	                    is_byod_status_route ||
	                    is_byod_resolve_route ||
	                    is_byod_invalidate_route ||
	                    strcmp(rest, "/_holt/api/auth/me") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/presence") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/logout") == 0 ||
	                    strcmp(rest, "/_holt/api/account/profile") == 0 ||
	                    strcmp(rest, "/_holt/api/account/guild-folders") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/resend-verification") == 0 ||
	                    strcmp(rest, "/_holt/api/avatars/me") == 0);
	if (!is_own_route) return 0;

	/* Licensing gate always runs first. */
	const char *lic = holt_http_req_header(req, "X-Holt-License");
	if (holt_check_license(cfg->holt, plat_id, lic, NULL) != HOLT_LIC_OK) {
		holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
		return 1;
	}
	(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");

	/* Endpoint 3: GET /<platform>/_holt/api/byod/status (licensed, X-Holt: 1 gated). */
	if (is_byod_status_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		holt_shm_stats st;
		memset(&st, 0, sizeof(st));
		int has_shm = (cfg->shm && holt_shm_get_stats(cfg->shm, &st) == 0) ? 1 : 0;
		char plat_esc[72];
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[384];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"platform\":\"%s\",\"filterVendors\":%d,"
		         "\"shmMapped\":%s,\"shmMode\":\"%s\",\"filterListSlots\":%zu,\"wasmSlots\":%zu}",
		         plat_esc, HOLT_FILTER_VENDOR_COUNT,
		         has_shm ? "true" : "false", holt_shm_backend_name(cfg->shm),
		         st.filter_list_used, st.wasm_used);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET /<platform>/_holt/api/byod/resolve?host=<domain> */
	if (is_byod_resolve_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		char qhost[300] = { 0 };
		if (!req->query || holt_query_get_param(req->query, "host", qhost, sizeof(qhost)) != 1 ||
		    !qhost[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"host is required\"}");
			return 1;
		}
		char norm[HOLT_MAX_DOMAIN_LEN + 1] = { 0 };
		if (holt_normalize_host(qhost, norm, sizeof(norm)) != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid host\"}");
			return 1;
		}
		enum holt_byod_site site = holt_byod_resolve(cfg->holt, norm);
		char norm_esc[520];
		holt_json_escape(norm, norm_esc, sizeof(norm_esc));
		char json[768];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"host\":\"%s\",\"site\":\"%s\"}",
		         norm_esc, holt_byod_site_name(site));
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* POST /<platform>/_holt/api/byod/invalidate (X-Holt: 1 + X-BYOD-Token gated) */
	if (is_byod_invalidate_route) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		const char *bt = holt_http_req_header(req, "X-BYOD-Token");
		if (!bt || !bt[0] || holt_verify_byod_token(cfg->holt, bt) != 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"forbidden\"}");
			return 1;
		}
		if (req->body_len > 4096u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		char body[4097] = { 0 };
		if (req->body && req->body_len > 0) {
			memcpy(body, req->body, req->body_len);
			body[req->body_len] = '\0';
		}
		char dom[HOLT_MAX_DOMAIN_LEN + 1] = { 0 };
		(void)holt_json_get_string(body, "domain", dom, sizeof(dom));
		holt_byod_invalidate(cfg->holt, dom[0] ? dom : NULL);
		char dom_esc[520];
		holt_json_escape(dom[0] ? dom : "*", dom_esc, sizeof(dom_esc));
		char json[700];
		snprintf(json, sizeof(json), "{\"ok\":true,\"invalidated\":\"%s\"}", dom_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET /<platform>/_holt/me (migrated from holt-service.ts:444-456). */
	if (is_me_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		(void)holt_http_resp_set_header(resp, "Vary", "Cookie, Authorization");
		const char *btok = bearer_from_req(req);
		holt_principal mp;
		memset(&mp, 0, sizeof(mp));
		if (!btok || holt_verify_session(cfg->holt, btok, &mp) != 0 ||
		    strcmp(mp.platform_id, plat_id) != 0) {
			holt_http_resp_set_json(resp, 200, "{\"principal\":null,\"links\":{}}");
			return 1;
		}
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(mp.key, key_esc, sizeof(key_esc));
		holt_json_escape(mp.platform_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(mp.name, name_esc, sizeof(name_esc));
		char json[1024];
		snprintf(json, sizeof(json),
		         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},\"links\":{}}",
		         key_esc, plat_esc, name_esc,
		         mp.email_verified ? "true" : "false",
		         mp.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* POST /<platform>/_holt/session (migrated from holt-service.ts:485-505). */
	if (is_session_route) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		const char *cookie_hdr = holt_http_req_header(req, "Cookie");
		const char *auth_hdr = holt_http_req_header(req, "Authorization");
		char fwd_cookies[512];
		size_t fwd_len = holt_c_backend_v2_forwarded_cookies(cookie_hdr, NULL, 0,
		                                                     fwd_cookies, sizeof(fwd_cookies));
		if (fwd_len == 0 && (!auth_hdr || !auth_hdr[0])) {
			holt_http_resp_set_json(resp, 200, "{\"session\":null,\"links\":{}}");
			return 1;
		}
		holt_principal sp;
		memset(&sp, 0, sizeof(sp));
		int have_sp = 0;
		if (req->body && req->body_len > 0) {
			have_sp = (holt_c_backend_v2_principal_from_user_state(
				plat_id, plat_id, 0, (const char *)req->body, req->body_len, &sp) == 1);
		}
		if (!have_sp) {
			snprintf(sp.platform_id, sizeof(sp.platform_id), "%s", plat_id);
			snprintf(sp.key, sizeof(sp.key), "%s:%s", plat_id,
			         (req->client_ip && req->client_ip[0]) ? req->client_ip : "proxy");
			snprintf(sp.name, sizeof(sp.name), "%s-user", plat_id);
		}
		char stoken[2048];
		if (holt_issue_session(cfg->holt, &sp, 900, stoken, sizeof(stoken)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"session issue failed\"}");
			return 1;
		}
		int64_t exp_ms = (holt_wall_sec(cfg->holt) + 900) * 1000LL;
		char key_esc[340], name_esc[180], plat_esc[72];
		holt_json_escape(sp.key, key_esc, sizeof(key_esc));
		holt_json_escape(sp.name, name_esc, sizeof(name_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[3072];
		snprintf(json, sizeof(json),
		         "{\"session\":\"%s\",\"expiresAt\":%lld,"
		         "\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},"
		         "\"links\":{}}",
		         stoken, (long long)exp_ms, key_esc, plat_esc, name_esc,
		         sp.email_verified ? "true" : "false",
		         sp.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to continue.\"}");
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/me") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char presence[16] = "online";
		int has_pres = (cfg->shm && holt_shm_presence_get(cfg->shm, p.key, presence, sizeof(presence)) == 1);
		char name_esc[180], key_esc[340], plat_esc[72];
		holt_json_escape(p.name, name_esc, sizeof(name_esc));
		holt_json_escape(p.key, key_esc, sizeof(key_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[1200];
		snprintf(json, sizeof(json),
		         "{\"user\":{\"id\":0,\"username\":\"%s\",\"email\":null,"
		         "\"emailVerified\":%s,\"admin\":%s,\"createdAt\":\"1970-01-01T00:00:00.000Z\","
		         "\"chatDisplayName\":null,\"presenceStatus\":%s%s%s,"
		         "\"discord\":null,\"key\":\"%s\",\"platform\":\"%s\"}}",
		         name_esc,
		         p.email_verified ? "true" : "false",
		         p.admin ? "true" : "false",
		         has_pres ? "\"" : "", has_pres ? presence : "null", has_pres ? "\"" : "",
		         key_esc, plat_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/presence") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body[512] = { 0 };
		if (req->body && req->body_len > 0) {
			size_t cp = req->body_len < sizeof(body) - 1u ? req->body_len : sizeof(body) - 1u;
			memcpy(body, req->body, cp);
			body[cp] = '\0';
		}
		char status[32] = { 0 };
		if (holt_json_get_string(body, "status", status, sizeof(status)) != 0 ||
		    !is_valid_presence(status)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Unknown status.\"}");
			return 1;
		}
		if (cfg->shm) {
			(void)holt_shm_presence_set(cfg->shm, p.key, status, holt_now_ms(cfg->holt));
		}
		const char *shown = (strcmp(status, "invisible") == 0) ? "offline" : status;
		char json[160];
		snprintf(json, sizeof(json), "{\"status\":\"%s\",\"shown\":\"%s\"}", status, shown);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/account/guild-folders") == 0) {
		if (strcmp(method, "GET") == 0) {
			char folders[HOLT_SHM_FOLDERS_MAX];
			if (!cfg->shm || holt_shm_guild_folders_get(cfg->shm, p.key, folders, sizeof(folders)) != 1) {
				snprintf(folders, sizeof(folders), "[]");
			}
			char json[HOLT_SHM_FOLDERS_MAX + 64];
			snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0 || req->body_len >= HOLT_SHM_FOLDERS_MAX) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Invalid guildFolders payload.\"}");
			return 1;
		}
		char body[HOLT_SHM_FOLDERS_MAX];
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
		const char *gf = strstr(body, "\"guildFolders\"");
		const char *arr = gf ? strchr(gf, '[') : NULL;
		const char *arr_end = arr ? strrchr(arr, ']') : NULL;
		if (!arr || !arr_end || arr_end < arr) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders must be an array.\"}");
			return 1;
		}
		size_t alen = (size_t)(arr_end - arr + 1);
		char folders[HOLT_SHM_FOLDERS_MAX];
		if (alen >= sizeof(folders)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders too large.\"}");
			return 1;
		}
		memcpy(folders, arr, alen);
		folders[alen] = '\0';
		if (cfg->shm) {
			(void)holt_shm_guild_folders_set(cfg->shm, p.key, folders);
		}
		char json[HOLT_SHM_FOLDERS_MAX + 64];
		snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/resend-verification") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char plat_esc[72];
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[256];
		snprintf(json, sizeof(json),
		         "{\"error\":\"Verify your email on %s.\",\"verifyEmail\":null}", plat_esc);
		holt_http_resp_set_json(resp, 400, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/logout") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (cfg->shm) {
			(void)holt_shm_presence_set(cfg->shm, p.key, "offline", holt_now_ms(cfg->holt));
		}
		holt_http_resp_set_json(resp, 200, "{\"ok\":true,\"signedOut\":true}");
		return 1;
	}

	if (strcmp(rest, "/_holt/api/account/profile") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		char presence[16] = "online";
		int has_pres = (cfg->shm && holt_shm_presence_get(cfg->shm, p.key, presence, sizeof(presence)) == 1);
		char folders[HOLT_SHM_FOLDERS_MAX];
		if (!cfg->shm || holt_shm_guild_folders_get(cfg->shm, p.key, folders, sizeof(folders)) != 1) {
			snprintf(folders, sizeof(folders), "[]");
		}
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(p.key, key_esc, sizeof(key_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(p.name, name_esc, sizeof(name_esc));
		char json[HOLT_SHM_FOLDERS_MAX + 960];
		snprintf(json, sizeof(json),
		         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"admin\":%s},"
		         "\"presenceStatus\":%s%s%s,\"guildFolders\":%s}",
		         key_esc, plat_esc, name_esc,
		         p.email_verified ? "true" : "false",
		         p.admin ? "true" : "false",
		         has_pres ? "\"" : "", has_pres ? presence : "null", has_pres ? "\"" : "",
		         folders);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/avatars/me") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, "{\"active\":null,\"latest\":null}");
		return 1;
	}

	return 0;
}
