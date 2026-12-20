/*
 * src/c/guard_routes.c - HTTP routes for Holt's client guard: browser runtime script,
 * extension catalog and list endpoint, detection evaluation, sticky educational cover,
 * forward-auth gate, iframe host page, signed challenge start and finish, Wisp ticket
 * minting and verification, wisp-gate forward auth, crawler verification, stats, sources,
 * and admin reset.
 */
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "holt/guard_ip_allow.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static int ci_eq(const char *a, const char *b) {
	if (!a || !b) return a == b;
	while (*a && *b) {
		char ca = *a, cb = *b;
		if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
		if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
		if (ca != cb) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static int hdr_has_token(const char *hdr, const char *needle) {
	if (!hdr || !needle || !*needle) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hdr; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i]) {
			char a = p[i], b = needle[i];
			if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
			if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
			if (a != b) break;
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

static int req_wants_wire(const holt_http_req *req) {
	const char *ct = holt_http_req_header(req, "Content-Type");
	const char *acc = holt_http_req_header(req, "Accept");
	if (hdr_has_token(ct, "protobuf") || hdr_has_token(ct, "octet-stream")) return 1;
	if (hdr_has_token(acc, "protobuf") || hdr_has_token(acc, "octet-stream")) return 1;
	return 0;
}

static int req_body_is_wire(const holt_http_req *req) {
	const char *ct = holt_http_req_header(req, "Content-Type");
	return (hdr_has_token(ct, "protobuf") || hdr_has_token(ct, "octet-stream")) &&
	       req->body && req->body_len > 0;
}

static const char *guard_secret(holt_ctx *h) {
	const char *env = getenv("HOLT_GUARD_SECRET");
	if (env && *env) return env;
	if (h && h->cfg.session_secret[0]) return h->cfg.session_secret;
	return "holt-guard-dev-secret";
}

static const char *guard_secret_prev(void) {
	const char *env = getenv("HOLT_GUARD_SECRET_PREV");
	return (env && *env) ? env : NULL;
}

static int64_t guard_time_ms(holt_ctx *h) {
	if (h && h->app && h->app->now_ms) {
		return (int64_t)h->app->now_ms(h->app->clock_ud);
	}
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void sync_guard_backends(holt_ctx *h) {
	if (h && h->guard && h->app) {
		holt_guard_state_set_backends(h->guard, h->app->redis, h->app->pg);
	}
}

static void set_wire_resp(holt_http_resp *resp, const uint8_t *buf, int len) {
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "application/x-protobuf");
	(void)holt_http_resp_set_header(resp, "Cache-Control", "no-store");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	holt_http_resp_set_body(resp, buf, (size_t)len);
}

static int check_admin_token(holt_ctx *h, const holt_http_req *req) {
	const char *tok = holt_http_req_header(req, "X-BYOD-Token");
	return (tok && *tok && holt_verify_byod_token(h, tok) == 1) ? 1 : 0;
}

static void extract_nested_json_obj(const char *json, const char *key, char *out, size_t out_cap) {
	out[0] = '\0';
	if (!json || !key || !out_cap) return;
	char pat[64];
	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);
	if (!p) return;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != ':') return;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != '{') return;
	int depth = 0;
	const char *start = p;
	int in_str = 0;
	while (*p) {
		if (*p == '\\' && in_str && p[1]) { p += 2; continue; }
		if (*p == '"') in_str = !in_str;
		else if (!in_str) {
			if (*p == '{') depth++;
			else if (*p == '}') {
				depth--;
				if (depth == 0) {
					size_t len = (size_t)(p - start + 1);
					if (len < out_cap) {
						memcpy(out, start, len);
						out[len] = '\0';
					}
					return;
				}
			}
		}
		p++;
	}
}

int holt_guard_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	const char *path = req->path;
	const char *method = req->method;
	sync_guard_backends(h);

	if (strcmp(path, "/_holt/api/filter/detect.js") == 0 ||
	    strcmp(path, "/_holt/api/t/rt.js") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char *js = malloc(65536);
		if (!js) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int n = holt_guard_build_detect_js(js, 65536);
		if (n < 0) {
			free(js);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"build failed\"}");
			return 1;
		}
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type),
		         "application/javascript; charset=utf-8");
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
		holt_http_resp_set_body(resp, js, (size_t)n);
		free(js);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/p") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char html[4096];
		int n = holt_guard_render_iframe_html("/_holt/api/t", html, sizeof(html));
		if (n < 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"render failed\"}");
			return 1;
		}
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
		(void)holt_http_resp_set_header(resp, "Cache-Control", "no-store");
		(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
		holt_http_resp_set_body(resp, html, (size_t)n);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/m") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *ver = holt_guard_ext_catalog_version();
		char qv[32] = {0}, qp[16] = {0}, qb[8] = {0};
		if (req->query) {
			(void)holt_query_get_param(req->query, "v", qv, sizeof(qv));
			(void)holt_query_get_param(req->query, "p", qp, sizeof(qp));
			(void)holt_query_get_param(req->query, "b", qb, sizeof(qb));
		}
		int deep = ci_eq(qp, "deep");
		int wire_mode = 0;
		int legacy = 0;
		if (strcmp(qb, "1") == 0) { wire_mode = 1; legacy = 1; }
		else if (strcmp(qb, "2") == 0) { wire_mode = 1; legacy = 0; }
		else if (req_wants_wire(req)) { wire_mode = 1; legacy = 0; }

		const char *cc = (qv[0] && strcmp(qv, ver) == 0)
		                     ? "public, max-age=31536000, immutable"
		                     : "no-cache";
		const holt_guard_ext_pair *primary = NULL, *timed = NULL;
		size_t pcount = 0, tcount = 0;
		(void)holt_guard_ext_list_parts(deep, &primary, &pcount, &timed, &tcount);

		if (wire_mode) {
			size_t cap = (pcount + tcount) * 192 + 512;
			uint8_t *buf = malloc(cap);
			if (!buf) {
				holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
				return 1;
			}
			int n = holt_guard_wire_encode_ext_list(primary, pcount, timed, tcount,
			                                        deep, legacy, (uint64_t)guard_time_ms(h),
			                                        buf, cap);
			if (n < 0) {
				free(buf);
				holt_http_resp_set_json(resp, 500, "{\"error\":\"encode failed\"}");
				return 1;
			}
			resp->status = 200;
			snprintf(resp->content_type, sizeof(resp->content_type), "application/x-protobuf");
			(void)holt_http_resp_set_header(resp, "Cache-Control", cc);
			(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
			holt_http_resp_set_body(resp, buf, (size_t)n);
			free(buf);
			return 1;
		}

		size_t jcap = (pcount + tcount) * 180 + 256;
		char *json = malloc(jcap);
		if (!json) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		size_t pos = (size_t)snprintf(json, jcap, "{\"version\":\"%s\",\"part\":\"%s\",\"primary\":[",
		                              ver, deep ? "deep" : "core");
		for (size_t i = 0; i < pcount && pos < jcap - 180; i++) {
			pos += (size_t)snprintf(json + pos, jcap - pos, "%s[\"%s\",\"%s\"]",
			                        i == 0 ? "" : ",", primary[i].id, primary[i].path);
		}
		pos += (size_t)snprintf(json + pos, jcap - pos, "],\"timed\":[");
		for (size_t i = 0; i < tcount && pos < jcap - 180; i++) {
			pos += (size_t)snprintf(json + pos, jcap - pos, "%s[\"%s\",\"%s\"]",
			                        i == 0 ? "" : ",", timed[i].id, timed[i].path);
		}
		(void)snprintf(json + pos, jcap - pos, "]}");
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "application/json; charset=utf-8");
		(void)holt_http_resp_set_header(resp, "Cache-Control", cc);
		(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
		holt_http_resp_set_body(resp, json, strlen(json));
		free(json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/extensions/catalog") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char *json = malloc(32768);
		if (!json) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		if (holt_guard_catalog_to_json(json, 32768) < 0) {
			free(json);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		free(json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/detect") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[8192] = {0};
		if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}
		char (*ext_buf)[512] = calloc(32, sizeof(*ext_buf));
		if (!ext_buf) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int ext_n = holt_json_get_str_array(body_str, "extensions", ext_buf, 32);
		const char *ext_ptrs[32];
		for (int i = 0; i < ext_n; i++) ext_ptrs[i] = ext_buf[i];

		int64_t bot_flags = 0;
		(void)holt_json_get_int64(body_str, "botFlags", &bot_flags);
		char referer[512] = {0};
		char ua[512] = {0};
		if (holt_json_get_string(body_str, "referer", referer, sizeof(referer)) != 0) {
			const char *rh = holt_http_req_header(req, "Referer");
			if (rh) snprintf(referer, sizeof(referer), "%s", rh);
		}
		if (holt_json_get_string(body_str, "userAgent", ua, sizeof(ua)) != 0) {
			const char *uh = holt_http_req_header(req, "User-Agent");
			if (uh) snprintf(ua, sizeof(ua), "%s", uh);
		}
		const char *accept_lang = holt_http_req_header(req, "Accept-Language");
		const char *sec_mode = holt_http_req_header(req, "Sec-Fetch-Mode");

		holt_guard_detect_result det;
		holt_guard_evaluate_detection(ext_ptrs, (size_t)ext_n, (uint32_t)bot_flags,
		                              referer, ua, accept_lang, sec_mode, &det);
		free(ext_buf);
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_DETECT_CALLS);

		const char *flag_names[16];
		size_t fn = holt_guard_bot_flag_names(det.bot_flags, flag_names, 16);

		char out[8192];
		size_t pos = 0;
		int n = snprintf(out, sizeof(out), "{\"vendors\":[");
		if (n > 0) pos = (size_t)n;
		for (size_t i = 0; i < det.vendor_count && pos < sizeof(out) - 64; i++) {
			pos += (size_t)snprintf(out + pos, sizeof(out) - pos, "%s\"%s\"",
			                        i == 0 ? "" : ",", det.vendors[i]);
		}
		pos += (size_t)snprintf(out + pos, sizeof(out) - pos, "],\"detectedExtensions\":[");
		for (size_t i = 0; i < det.detected_ext_count && pos < sizeof(out) - 64; i++) {
			pos += (size_t)snprintf(out + pos, sizeof(out) - pos, "%s\"%s\"",
			                        i == 0 ? "" : ",", det.detected_exts[i]);
		}
		pos += (size_t)snprintf(out + pos, sizeof(out) - pos, "],\"botFlags\":[");
		for (size_t i = 0; i < fn && pos < sizeof(out) - 64; i++) {
			pos += (size_t)snprintf(out + pos, sizeof(out) - pos, "%s\"%s\"",
			                        i == 0 ? "" : ",", flag_names[i]);
		}
		snprintf(out + pos, sizeof(out) - pos,
		         "],\"teacherDetected\":%s,\"filterVendorReferer\":%s,"
		         "\"permanentDecoyReferer\":%s,\"scraperUa\":%s,"
		         "\"headerAnomaly\":%s,\"decoyRecommended\":%s,"
		         "\"botScore\":%d,\"riskLevel\":\"%s\",\"recommendedAction\":\"%s\"}",
		         det.teacher_detected ? "true" : "false",
		         det.filter_vendor_referer ? "true" : "false",
		         det.permanent_decoy_referer ? "true" : "false",
		         det.scraper_ua ? "true" : "false",
		         det.header_anomaly ? "true" : "false",
		         det.decoy_recommended ? "true" : "false",
		         det.bot_score,
		         det.risk_level,
		         det.recommended_action);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/cover") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *host = holt_http_req_header(req, "Host");
		char html[8192];
		int n = holt_guard_render_decoy_html(host ? host : "default", NULL, html, sizeof(html));
		if (n < 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"render failed\"}");
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=3600");
		holt_http_resp_set_body(resp, html, (size_t)n);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/gate") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *ref = holt_http_req_header(req, "Referer");
		const char *cookie = holt_http_req_header(req, "Cookie");
		const char *host = holt_http_req_header(req, "Host");
		const char *accept = holt_http_req_header(req, "Accept");
		int64_t now_sec = holt_wall_sec(h);
		const char *sec = guard_secret(h);

		char cv_val[256] = {0};
		uint8_t kind = 0;
		uint32_t exp_sec = 0;
		int cv_present = (holt_guard_read_cv_cookie(cookie, cv_val, sizeof(cv_val)) == 0);
		int cv_ok = (cv_present &&
		             holt_guard_open_cv_cookie(sec, cv_val, ua, now_sec, &kind, &exp_sec) == 0);
		uint8_t insp_kind = 0;
		int cv_decoy = (!cv_ok && cv_present &&
		                holt_guard_inspect_cv_cookie(sec, cv_val, now_sec, &insp_kind, NULL) == 0 &&
		                insp_kind != HOLT_GUARD_COOKIE_KIND_PASS);

		int held = holt_guard_is_ip_held(h->guard, req->client_ip, now_sec);
		int pinned = holt_guard_is_pinned(h->guard, req->client_ip, now_sec);
		/* Our own infrastructure should not be handed a challenge it cannot
		 * answer. The allowlist bypasses the challenge only; a held or pinned
		 * client stays held. */
		int ip_allowed = holt_guard_ip_allow_match(req->client_ip);
		int perm_ref = holt_guard_is_permanent_decoy_referer(ref);
		int vendor_ref = holt_guard_is_filter_vendor_referer(ref);
		int scraper = holt_guard_is_obvious_scraper_ua(ua);

		int crawler_ok = 0;
		int crawler_spoof = 0;
		if (!perm_ref && !pinned && !vendor_ref && !held && ua && *ua && req->client_ip && *req->client_ip) {
			holt_guard_crawler_result cr;
			holt_guard_verify_crawler_cached(h->guard, ua, req->client_ip, NULL, now_sec, &cr);
			if (cr.verified) {
				crawler_ok = 1;
				holt_guard_stat_inc(h->guard, HOLT_GSTAT_CRAWLER_VERIFIED);
			} else if (cr.matched_ua) {
				crawler_spoof = 1;
			}
		}

		const char *decision = "challenge";
		if (perm_ref || pinned || vendor_ref || held || cv_decoy || crawler_spoof ||
		    (cv_ok && kind != HOLT_GUARD_COOKIE_KIND_PASS) ||
		    (scraper && !crawler_ok)) {
			decision = "cover";
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
		} else if ((cv_ok && kind == HOLT_GUARD_COOKIE_KIND_PASS) || crawler_ok ||
		           ip_allowed) {
			decision = "allow";
		}

		char fmt[16] = {0}, mode[16] = {0};
		if (req->query) {
			(void)holt_query_get_param(req->query, "format", fmt, sizeof(fmt));
			(void)holt_query_get_param(req->query, "mode", mode, sizeof(mode));
		}

		int auth_mode = ci_eq(mode, "auth") ||
		                (!mode[0] && !ci_eq(fmt, "html") && !ci_eq(fmt, "json") && !accept);
		if (auth_mode) {
			if (strcmp(decision, "allow") == 0) {
				resp->status = 204;
				return 1;
			}
			char html[8192];
			int n = strcmp(decision, "cover") == 0
			            ? holt_guard_render_decoy_html(host ? host : "default", NULL, html, sizeof(html))
			            : holt_guard_render_gate_html(host ? host : "default", NULL, "/_holt/api/t", html, sizeof(html));
			if (n < 0) {
				holt_http_resp_set_json(resp, 500, "{\"error\":\"render failed\"}");
				return 1;
			}
			resp->status = 401;
			snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
			(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");
			if (strcmp(decision, "cover") == 0) {
				char set_cookie[256] = {0};
				int perm = (perm_ref || pinned == 2 || insp_kind == HOLT_GUARD_COOKIE_KIND_DPERM);
				if (holt_guard_format_decoy_cookie(sec, ua, perm, now_sec,
				                                   set_cookie, sizeof(set_cookie)) == 0) {
					(void)holt_http_resp_set_header(resp, "Set-Cookie", set_cookie);
				}
			}
			holt_http_resp_set_body(resp, html, (size_t)n);
			return 1;
		}

		if (ci_eq(fmt, "html")) {
			char html[8192];
			int n = strcmp(decision, "cover") == 0
			            ? holt_guard_render_decoy_html(host ? host : "default", NULL, html, sizeof(html))
			            : holt_guard_render_gate_html(host ? host : "default", NULL, "/_holt/api/t", html, sizeof(html));
			if (n < 0) {
				holt_http_resp_set_json(resp, 500, "{\"error\":\"render failed\"}");
				return 1;
			}
			resp->status = 200;
			snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
			holt_http_resp_set_body(resp, html, (size_t)n);
			return 1;
		}
		char out[640];
		snprintf(out, sizeof(out),
		         "{\"decision\":\"%s\",\"action\":\"%s\",\"status\":\"%s\",\"decoy\":%s,"
		         "\"held\":%s,\"pinned\":%d,"
		         "\"filterVendorReferer\":%s,\"scraperUa\":%s,\"hasPass\":%s,\"crawlerVerified\":%s}",
		         decision, decision, decision,
		         strcmp(decision, "cover") == 0 ? "true" : "false",
		         held ? "true" : "false", pinned,
		         vendor_ref ? "true" : "false", scraper ? "true" : "false",
		         (cv_ok && kind == HOLT_GUARD_COOKIE_KIND_PASS) ? "true" : "false",
		         crawler_ok ? "true" : "false");
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/s") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_GATE_STARTS);
		int64_t now_sec = holt_wall_sec(h);
		int64_t now_ms = guard_time_ms(h);
		const char *ref = holt_http_req_header(req, "Referer");
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *sec = guard_secret(h);

		int wants_wire = req_wants_wire(req);
		int legacy_wire = 0;
		char body_str[4096] = {0};
		if (req_body_is_wire(req)) {
			if (holt_guard_wire_decode_json(req->body, req->body_len, HOLT_GUARD_DOM_START_REQ,
			                                body_str, sizeof(body_str), &legacy_wire) < 0) {
				body_str[0] = '\0';
			}
			wants_wire = 1;
		} else if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}

		(void)holt_guard_velocity_record(h->guard, req->client_ip, path, now_ms, NULL, NULL);

		if (holt_guard_is_ip_held(h->guard, req->client_ip, now_sec) ||
		    holt_guard_is_pinned(h->guard, req->client_ip, now_sec) ||
		    holt_guard_is_filter_vendor_referer(ref) ||
		    holt_guard_is_obvious_scraper_ua(ua)) {
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
			const char *cov_json = "{\"status\":\"cover\"}";
			if (wants_wire) {
				uint8_t wbuf[512];
				int wlen = holt_guard_wire_encode_json(cov_json, HOLT_GUARD_DOM_START_RES,
				                                       legacy_wire, 140, 210, (uint64_t)now_ms,
				                                       wbuf, sizeof(wbuf));
				if (wlen > 0) {
					set_wire_resp(resp, wbuf, wlen);
					return 1;
				}
			}
			holt_http_resp_set_json(resp, 200, cov_json);
			return 1;
		}

		char purp_str[32] = {0};
		enum holt_guard_purpose purp = HOLT_GPURP_GATE;
		if (holt_json_get_string(body_str, "purpose", purp_str, sizeof(purp_str)) == 0) {
			(void)holt_guard_purpose_parse(purp_str, &purp);
		}
		const char *purp_name = holt_guard_purpose_name(purp);

		uint8_t raw_n[16], raw_s[12];
		if (holt_rand_bytes(raw_n, sizeof(raw_n)) != 0 || holt_rand_bytes(raw_s, sizeof(raw_s)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"rng failed\"}");
			return 1;
		}
		char nonce[40], salt[32];
		holt_b64url_encode(raw_n, sizeof(raw_n), nonce, sizeof(nonce));
		holt_b64url_encode(raw_s, sizeof(raw_s), salt, sizeof(salt));
		int intensity = 0;
		const char *ienv = getenv("HOLT_GUARD_INTENSITY");
		if (ienv && ienv[0]) {
			if (ci_eq(ienv, "medium")) intensity = 1;
			else if (ci_eq(ienv, "high")) intensity = 2;
			else if (ci_eq(ienv, "under_attack")) intensity = 3;
			else if (ci_eq(ienv, "adaptive")) {
				if (holt_guard_is_ip_held(h->guard, req->client_ip, now_sec)) intensity = 2;
				else if (holt_guard_is_obvious_scraper_ua(ua)) intensity = 1;
			}
		}
		uint32_t rounds = holt_guard_challenge_rounds(intensity);

		char ua_fam[32], net[64];
		holt_guard_ua_family(ua, ua_fam, sizeof(ua_fam));
		if (holt_guard_normalize_wisp_net(req->client_ip, net, sizeof(net)) != 0) {
			snprintf(net, sizeof(net), "*");
		}
		int64_t exp_sec = now_sec + HOLT_GUARD_CHALLENGE_TTL_SEC;
		char payload[384];
		snprintf(payload, sizeof(payload),
		         "{\"n\":\"%s\",\"s\":\"%s\",\"r\":%u,\"purp\":\"%s\",\"ua\":\"%s\","
		         "\"net\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
		         nonce, salt, rounds, purp_name, ua_fam, net,
		         (long long)now_ms, (long long)exp_sec);

		char token[1024];
		if (holt_guard_seal_token(sec, "holt-ch-v2", payload, token, sizeof(token)) < 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"seal failed\"}");
			return 1;
		}

		const char *ver = holt_guard_ext_catalog_version();
		char out[1536];
		snprintf(out, sizeof(out),
		         "{\"status\":\"challenge\",\"nonce\":\"%s\",\"salt\":\"%s\",\"rounds\":%u,"
		         "\"token\":\"%s\",\"ext\":\"%s\"}",
		         nonce, salt, rounds, token, ver);
		if (wants_wire) {
			uint8_t wbuf[2048];
			int wlen = holt_guard_wire_encode_json(out, HOLT_GUARD_DOM_START_RES,
			                                       legacy_wire, 24, 72, (uint64_t)now_ms,
			                                       wbuf, sizeof(wbuf));
			if (wlen > 0) {
				set_wire_resp(resp, wbuf, wlen);
				return 1;
			}
		}
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/f") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		int64_t now_sec = holt_wall_sec(h);
		int64_t now_ms = guard_time_ms(h);
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *ref = holt_http_req_header(req, "Referer");
		const char *sec = guard_secret(h);

		int wants_wire = req_wants_wire(req);
		int legacy_wire = 0;
		char body_str[4096] = {0};
		if (req_body_is_wire(req)) {
			if (holt_guard_wire_decode_json(req->body, req->body_len, HOLT_GUARD_DOM_FINISH_REQ,
			                                body_str, sizeof(body_str), &legacy_wire) < 0) {
				body_str[0] = '\0';
			}
			wants_wire = 1;
		} else if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}

		// Support nested {"token":"...","r":{...}} as well as flat {"token":"...","proof":"..."}.
		char nested_r[2048];
		extract_nested_json_obj(body_str, "r", nested_r, sizeof(nested_r));
		const char *src = nested_r[0] ? nested_r : body_str;

		char token[1536] = {0}, proof[64] = {0}, tm[64] = {0}, gpu[128] = {0};
		int64_t bot_flags = 0;
		(void)holt_json_get_string(body_str, "token", token, sizeof(token));
		if (holt_json_get_string(src, "proof", proof, sizeof(proof)) != 0) {
			(void)holt_json_get_string(src, "pr", proof, sizeof(proof));
		}
		(void)holt_json_get_string(src, "tm", tm, sizeof(tm));
		(void)holt_json_get_string(src, "gpu", gpu, sizeof(gpu));
		if (holt_json_get_int64(src, "botFlags", &bot_flags) != 0) {
			(void)holt_json_get_int64(src, "bot", &bot_flags);
		}

		char (*ext_buf)[512] = calloc(32, sizeof(*ext_buf));
		if (!ext_buf) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int ext_n = holt_json_get_str_array(src, "extensions", ext_buf, 32);
		if (ext_n == 0 && src != body_str) {
			ext_n = holt_json_get_str_array(src, "ext", ext_buf, 32);
		}
		const char *ext_ptrs[32];
		for (int i = 0; i < ext_n; i++) ext_ptrs[i] = ext_buf[i];

		int teacher = 0;
		char v_tmp[24][32];
		(void)holt_guard_map_extensions(ext_ptrs, (size_t)ext_n, 0, v_tmp, 24, &teacher);
		free(ext_buf);

		char set_cookie[256] = {0};
		if (teacher || holt_guard_is_permanent_decoy_referer(ref) ||
		    holt_guard_is_filter_vendor_referer(ref)) {
			int perm = holt_guard_is_permanent_decoy_referer(ref);
			holt_guard_pin_decoy(h->guard, req->client_ip, perm, now_sec);
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
			if (holt_guard_format_decoy_cookie(sec, ua, perm, now_sec,
			                                   set_cookie, sizeof(set_cookie)) == 0) {
				(void)holt_http_resp_set_header(resp, "Set-Cookie", set_cookie);
			}
			const char *cov_json = "{\"status\":\"cover\",\"pinned\":true}";
			if (wants_wire) {
				uint8_t wbuf[512];
				int wlen = holt_guard_wire_encode_json(cov_json, HOLT_GUARD_DOM_FINISH_RES,
				                                       legacy_wire, 120, 190, (uint64_t)now_ms,
				                                       wbuf, sizeof(wbuf));
				if (wlen > 0) { set_wire_resp(resp, wbuf, wlen); return 1; }
			}
			holt_http_resp_set_json(resp, 200, cov_json);
			return 1;
		}

		// Open and validate the server-minted challenge token; ignore client nonce/salt/rounds.
		char ch_payload[512];
		char ch_nonce[48] = {0}, ch_salt[48] = {0}, ch_purp[32] = {0}, ch_ua[32] = {0}, ch_net[64] = {0};
		int64_t ch_rounds = 0, ch_iat = 0, ch_exp = 0;
		int tok_ok = (token[0] &&
		              holt_guard_open_token(sec, "holt-ch-v2", token, ch_payload, sizeof(ch_payload)) >= 0 &&
		              holt_json_get_string(ch_payload, "n", ch_nonce, sizeof(ch_nonce)) == 0 &&
		              holt_json_get_string(ch_payload, "s", ch_salt, sizeof(ch_salt)) == 0 &&
		              holt_json_get_string(ch_payload, "purp", ch_purp, sizeof(ch_purp)) == 0 &&
		              holt_json_get_string(ch_payload, "ua", ch_ua, sizeof(ch_ua)) == 0 &&
		              holt_json_get_int64(ch_payload, "r", &ch_rounds) == 0 &&
		              holt_json_get_int64(ch_payload, "iat", &ch_iat) == 0 &&
		              holt_json_get_int64(ch_payload, "exp", &ch_exp) == 0);
		(void)holt_json_get_string(ch_payload, "net", ch_net, sizeof(ch_net));

		enum holt_guard_purpose purp = HOLT_GPURP_GATE;
		if (tok_ok && holt_guard_purpose_parse(ch_purp, &purp) != 0) tok_ok = 0;

		char req_ua_fam[32];
		holt_guard_ua_family(ua, req_ua_fam, sizeof(req_ua_fam));

		int timing_ok = (tok_ok && ch_exp > now_sec && (now_ms - ch_iat) >= HOLT_GUARD_MIN_GATE_MS);
		int ua_ok = (tok_ok && strcmp(ch_ua, req_ua_fam) == 0);
		int bot_ok = (bot_flags == 0 || purp == HOLT_GPURP_SYNC);

		int proof_ok = 0;
		if (tok_ok && timing_ok && ua_ok && bot_ok && tm[0] && strlen(proof) == 32 &&
		    holt_guard_nonce_consume(h->guard, ch_nonce, now_sec, HOLT_GUARD_CHALLENGE_TTL_SEC)) {
			char want_active[33] = {0}, want_legacy[33] = {0};
			if (holt_guard_compute_proof(ch_nonce, ch_salt, (uint32_t)ch_rounds, tm,
			                             (uint32_t)bot_flags, "hg-proof-v2-active", want_active) == 0 &&
			    holt_ct_equal(proof, want_active, 32)) {
				proof_ok = 1;
			} else if (holt_guard_compute_proof(ch_nonce, ch_salt, (uint32_t)ch_rounds, tm,
			                                    (uint32_t)bot_flags, "hg-proof-v1-legacy", want_legacy) == 0 &&
			           holt_ct_equal(proof, want_legacy, 32)) {
				proof_ok = 1;
			}
		}

		char prof_k[33] = {0}, dev_k[33] = {0};
		(void)holt_guard_profile_key(sec, tm, gpu, prof_k);
		(void)holt_guard_device_key(sec, ch_net, req_ua_fam, tm, dev_k);

		if (!proof_ok) {
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_GATE_FAILS);
			int held = holt_guard_record_failure(h->guard, req->client_ip, 0, now_sec);
			(void)holt_guard_record_check(h->guard, "", ch_net, req_ua_fam, ch_purp, "fail",
			                              "gate", prof_k, dev_k, (uint32_t)bot_flags, now_sec);
			char out[128];
			snprintf(out, sizeof(out), "{\"status\":\"fail\",\"held\":%s}", held ? "true" : "false");
			if (wants_wire) {
				uint8_t wbuf[512];
				int wlen = holt_guard_wire_encode_json(out, HOLT_GUARD_DOM_FINISH_RES,
				                                       legacy_wire, 120, 190, (uint64_t)now_ms,
				                                       wbuf, sizeof(wbuf));
				if (wlen > 0) { set_wire_resp(resp, wbuf, wlen); return 1; }
			}
			holt_http_resp_set_json(resp, 200, out);
			return 1;
		}

		holt_guard_stat_inc(h->guard, HOLT_GSTAT_GATE_PASSES);
		if (holt_guard_format_pass_cookie(sec, ua, 24, now_sec,
		                                  set_cookie, sizeof(set_cookie)) == 0) {
			(void)holt_http_resp_set_header(resp, "Set-Cookie", set_cookie);
		}
		char pass_payload[320], pass_tok[768];
		int64_t pass_exp = now_sec + HOLT_GUARD_PASS_TTL_SEC;
		snprintf(pass_payload, sizeof(pass_payload),
		         "{\"purp\":\"%s\",\"ua\":\"%s\",\"net\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
		         ch_purp, req_ua_fam, ch_net, (long long)now_sec, (long long)pass_exp);
		(void)holt_guard_seal_token(sec, "holt-pass-v2", pass_payload, pass_tok, sizeof(pass_tok));

		size_t distinct = 0;
		int crowded = holt_guard_crowd_record(h->guard, tm,
		                                      req->client_ip ? req->client_ip : "anon",
		                                      now_sec, &distinct);
		(void)holt_guard_record_check(h->guard, "", ch_net, req_ua_fam, ch_purp, "success",
		                              "gate", prof_k, dev_k, (uint32_t)bot_flags, now_sec);

		char out[1024];
		snprintf(out, sizeof(out),
		         "{\"status\":\"success\",\"pass\":\"%s\",\"crowded\":%s,\"distinct\":%zu}",
		         pass_tok, crowded ? "true" : "false", distinct);
		if (wants_wire) {
			uint8_t wbuf[1536];
			int wlen = holt_guard_wire_encode_json(out, HOLT_GUARD_DOM_FINISH_RES,
			                                       legacy_wire, 24, 72, (uint64_t)now_ms,
			                                       wbuf, sizeof(wbuf));
			if (wlen > 0) { set_wire_resp(resp, wbuf, wlen); return 1; }
		}
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/w") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		int64_t now_sec = holt_wall_sec(h);
		int64_t now_ms = guard_time_ms(h);
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *cookie = holt_http_req_header(req, "Cookie");
		const char *sec = guard_secret(h);
		int wants_wire = req_wants_wire(req);

		char pass_tok[1024] = {0}, d_str[128] = {0};
		int64_t ttl = HOLT_GUARD_WISP_DEFAULT_TTL;
		if (req_body_is_wire(req)) {
			(void)holt_guard_wire_decode_wisp_req(req->body, req->body_len,
			                                      pass_tok, sizeof(pass_tok),
			                                      d_str, sizeof(d_str));
			wants_wire = 1;
		} else if (req->body && req->body_len > 0) {
			char body_str[2048] = {0};
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
			(void)holt_json_get_int64(body_str, "ttlSec", &ttl);
			if (holt_json_get_string(body_str, "pass", pass_tok, sizeof(pass_tok)) != 0) {
				(void)holt_json_get_string(body_str, "passToken", pass_tok, sizeof(pass_tok));
			}
		}
		if (!pass_tok[0]) {
			const char *hdr_pass = holt_http_req_header(req, "X-Holt-Pass");
			if (hdr_pass) snprintf(pass_tok, sizeof(pass_tok), "%s", hdr_pass);
		}

		const char *ref = holt_http_req_header(req, "Referer");
		int denied_ip = (holt_guard_is_ip_held(h->guard, req->client_ip, now_sec) ||
		                 holt_guard_is_pinned(h->guard, req->client_ip, now_sec) ||
		                 holt_guard_is_filter_vendor_referer(ref) ||
		                 holt_guard_is_obvious_scraper_ua(ua));
		int authorized = 0;
		if (!denied_ip) {
			char cv_val[256] = {0};
			uint8_t kind = 0;
			uint32_t exp_sec = 0;
			if (holt_guard_read_cv_cookie(cookie, cv_val, sizeof(cv_val)) == 0 &&
			    holt_guard_open_cv_cookie(sec, cv_val, ua, now_sec, &kind, &exp_sec) == 0 &&
			    kind == HOLT_GUARD_COOKIE_KIND_PASS) {
				authorized = 1;
			} else if (pass_tok[0]) {
				enum holt_guard_purpose purp = HOLT_GPURP_SYNC;
				if (holt_guard_verify_pass(sec, pass_tok, ua, now_sec, &purp, NULL) == 0 &&
				    (purp == HOLT_GPURP_WISP || purp == HOLT_GPURP_GATE)) {
					authorized = 1;
				}
			}
		}

		if (!authorized) {
			if (wants_wire) {
				uint8_t wbuf[512];
				int wlen = holt_guard_wire_encode_wisp_res(3, NULL, 0, (uint64_t)now_ms,
				                                           wbuf, sizeof(wbuf));
				if (wlen > 0) { set_wire_resp(resp, wbuf, wlen); return 1; }
			}
			holt_http_resp_set_json(resp, 401, "{\"status\":\"check\"}");
			return 1;
		}

		char token[256], nonce[16];
		int64_t exp_ms = 0;
		if (holt_guard_mint_wisp_ticket(sec, ua, req->client_ip,
		                                (uint32_t)(ttl > 0 ? ttl : HOLT_GUARD_WISP_DEFAULT_TTL),
		                                0, token, sizeof(token), &exp_ms, nonce, sizeof(nonce)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"ticket mint failed\"}");
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_WISP_MINTED);
		if (wants_wire) {
			uint8_t wbuf[512];
			int wlen = holt_guard_wire_encode_wisp_res(1, token, (uint64_t)exp_ms,
			                                           (uint64_t)now_ms, wbuf, sizeof(wbuf));
			if (wlen > 0) { set_wire_resp(resp, wbuf, wlen); return 1; }
		}
		char out[512];
		snprintf(out, sizeof(out),
		         "{\"status\":\"ok\",\"token\":\"%s\",\"exp\":%lld,\"nonce\":\"%s\"}",
		         token, (long long)exp_ms, nonce);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/wisp-gate") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		int64_t now_sec = holt_wall_sec(h);
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *cookie = holt_http_req_header(req, "Cookie");
		const char *fwd_uri = holt_http_req_header(req, "X-Forwarded-URI");
		const char *sec = guard_secret(h);
		const char *prev = guard_secret_prev();

		if (holt_guard_is_ip_held(h->guard, req->client_ip, now_sec) ||
		    holt_guard_is_pinned(h->guard, req->client_ip, now_sec)) {
			resp->status = 403;
			return 1;
		}

		char token[280] = {0};
		int has_tok = 0;
		if (fwd_uri && holt_guard_extract_wisp_ticket(fwd_uri, token, sizeof(token))) {
			has_tok = 1;
		} else if (path && holt_guard_extract_wisp_ticket(path, token, sizeof(token))) {
			has_tok = 1;
		}
		if (has_tok) {
			const char *secrets[2] = { sec, prev };
			size_t sc = prev ? 2u : 1u;
			holt_guard_wisp_verify_result vr;
			holt_guard_verify_wisp_ticket_multi(token, secrets, sc, ua, req->client_ip, 1, 0, &vr);
			if (vr.ok) {
				holt_guard_stat_inc(h->guard, HOLT_GSTAT_WISP_VERIFIED);
				resp->status = 204;
				(void)holt_http_resp_set_header(resp, "X-Wisp-Nonce", vr.nonce);
				return 1;
			}
			resp->status = 403;
			return 1;
		}

		char cv_val[256] = {0};
		uint8_t kind = 0;
		uint32_t exp_sec = 0;
		if (holt_guard_read_cv_cookie(cookie, cv_val, sizeof(cv_val)) == 0 &&
		    holt_guard_open_cv_cookie(sec, cv_val, ua, now_sec, &kind, &exp_sec) == 0 &&
		    kind == HOLT_GUARD_COOKIE_KIND_PASS) {
			resp->status = 204;
			return 1;
		}
		resp->status = 403;
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/w/verify") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[1024] = {0};
		if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}
		char token[280] = {0};
		char ip_override[64] = {0};
		int check_ip = 0;
		(void)holt_json_get_string(body_str, "token", token, sizeof(token));
		(void)holt_json_get_string(body_str, "ip", ip_override, sizeof(ip_override));
		(void)holt_json_get_bool(body_str, "checkIp", &check_ip);
		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *sec = guard_secret(h);
		const char *prev = guard_secret_prev();
		const char *secrets[2] = { sec, prev };
		size_t sc = prev ? 2u : 1u;
		holt_guard_wisp_verify_result vr;
		holt_guard_verify_wisp_ticket_multi(token, secrets, sc, ua,
		                                    ip_override[0] ? ip_override : req->client_ip,
		                                    check_ip, 0, &vr);
		if (vr.ok) holt_guard_stat_inc(h->guard, HOLT_GSTAT_WISP_VERIFIED);
		char out[256];
		snprintf(out, sizeof(out),
		         "{\"ok\":%s,\"reason\":\"%s\",\"nonce\":\"%s\",\"exp\":%lld,\"ipMatch\":%s}",
		         vr.ok ? "true" : "false", vr.reason, vr.nonce,
		         (long long)vr.exp_ms, vr.ip_match ? "true" : "false");
		holt_http_resp_set_json(resp, vr.ok ? 200 : 403, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/crawler") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char ip[64] = {0}, ua[256] = {0};
		if (req->query) {
			(void)holt_query_get_param(req->query, "ip", ip, sizeof(ip));
			(void)holt_query_get_param(req->query, "ua", ua, sizeof(ua));
		}
		if (!ip[0] && req->client_ip) snprintf(ip, sizeof(ip), "%s", req->client_ip);
		if (!ua[0]) {
			const char *uh = holt_http_req_header(req, "User-Agent");
			if (uh) snprintf(ua, sizeof(ua), "%s", uh);
		}
		holt_guard_crawler_result cr;
		holt_guard_verify_crawler_cached(h->guard, ua, ip, NULL, holt_wall_sec(h), &cr);
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_CRAWLER_CHECKS);
		if (cr.verified) holt_guard_stat_inc(h->guard, HOLT_GSTAT_CRAWLER_VERIFIED);
		char ptr_esc[520];
		holt_json_escape(cr.ptr_host, ptr_esc, sizeof(ptr_esc));
		char out[768];
		snprintf(out, sizeof(out),
		         "{\"matchedUa\":%s,\"verified\":%s,\"crawler\":\"%s\",\"ptr\":\"%s\",\"reason\":\"%s\"}",
		         cr.matched_ua ? "true" : "false",
		         cr.verified ? "true" : "false",
		         cr.crawler_name, ptr_esc, cr.reason);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/stats") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char json[1024];
		if (holt_guard_stats_to_json(h->guard, json, sizeof(json)) < 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/sources") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!check_admin_token(h, req)) {
			holt_http_resp_set_json(resp, 401, "{\"error\":\"unauthorized\"}");
			return 1;
		}
		char json[4096];
		if (holt_guard_gate_sources(h->guard, json, sizeof(json)) < 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"query failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/score") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[8192] = {0};
		if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}
		char (*ext_buf)[512] = calloc(32, sizeof(*ext_buf));
		if (!ext_buf) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int ext_n = holt_json_get_str_array(body_str, "extensions", ext_buf, 32);
		const char *ext_ptrs[32];
		for (int i = 0; i < ext_n; i++) ext_ptrs[i] = ext_buf[i];

		int64_t bot_flags = 0;
		(void)holt_json_get_int64(body_str, "botFlags", &bot_flags);
		char referer[512] = {0};
		char ua_buf[512] = {0};
		const char *ref = holt_http_req_header(req, "Referer");
		const char *ua = holt_http_req_header(req, "User-Agent");
		int64_t now_sec = (int64_t)(holt_now_ms(h) / 1000u);
		if (holt_json_get_string(body_str, "referer", referer, sizeof(referer)) != 0 && ref) {
			snprintf(referer, sizeof(referer), "%s", ref);
		}
		if (holt_json_get_string(body_str, "userAgent", ua_buf, sizeof(ua_buf)) != 0 && ua) {
			snprintf(ua_buf, sizeof(ua_buf), "%s", ua);
		}
		const char *accept_lang = holt_http_req_header(req, "Accept-Language");
		const char *sec_mode = holt_http_req_header(req, "Sec-Fetch-Mode");

		holt_guard_detect_result det;
		holt_guard_evaluate_detection(ext_ptrs, (size_t)ext_n, (uint32_t)bot_flags,
		                              referer, ua_buf, accept_lang, sec_mode, &det);
		free(ext_buf);

		int held = holt_guard_is_ip_held(h->guard, req->client_ip, now_sec);
		int pinned = holt_guard_is_pinned(h->guard, req->client_ip, now_sec);
		int score = det.bot_score;
		const char *risk = det.risk_level;
		const char *action = det.recommended_action;
		if (held || pinned) {
			if (score < 100) score = 100;
			risk = "high";
			action = "cover";
		}
		char out[512];
		snprintf(out, sizeof(out),
		         "{\"score\":%d,\"riskLevel\":\"%s\",\"recommendedAction\":\"%s\","
		         "\"teacherDetected\":%s,\"held\":%s,\"pinned\":%d,\"botFlags\":%u}",
		         score, risk, action,
		         det.teacher_detected ? "true" : "false",
		         held ? "true" : "false", pinned, det.bot_flags);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/siteverify") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[2048] = {0};
		if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}
		char pass_tok[1024] = {0};
		if (holt_json_get_string(body_str, "passToken", pass_tok, sizeof(pass_tok)) != 0) {
			(void)holt_json_get_string(body_str, "pass", pass_tok, sizeof(pass_tok));
		}
		const char *sec = guard_secret(h);
		const char *ua = holt_http_req_header(req, "User-Agent");
		int64_t now_sec = (int64_t)(holt_now_ms(h) / 1000u);
		enum holt_guard_purpose purp = HOLT_GPURP_GATE;
		if (!pass_tok[0] ||
		    holt_guard_verify_pass(sec, pass_tok, ua, now_sec, &purp, NULL) != 0) {
			holt_http_resp_set_json(resp, 200,
			                        "{\"success\":false,\"error\":\"invalid or expired token\"}");
			return 1;
		}
		char out[256];
		snprintf(out, sizeof(out), "{\"success\":true,\"purpose\":\"%s\"}",
		         holt_guard_purpose_name(purp));
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/related") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char tm[128] = {0};
		char gpu[128] = {0};
		if (req->query) {
			(void)holt_query_get_param(req->query, "tm", tm, sizeof(tm));
			(void)holt_query_get_param(req->query, "gpu", gpu, sizeof(gpu));
		}
		char out[2048];
		if (tm[0]) {
			const char *sec = guard_secret(h);
			const char *ua = holt_http_req_header(req, "User-Agent");
			char pk[33] = {0};
			char dk[33] = {0};
			char ua_fam[32] = {0};
			char net[64] = {0};
			holt_guard_ua_family(ua, ua_fam, sizeof(ua_fam));
			if (holt_guard_normalize_wisp_net(req->client_ip, net, sizeof(net)) != 0) {
				snprintf(net, sizeof(net), "*");
			}
			(void)holt_guard_profile_key(sec, tm, gpu, pk);
			(void)holt_guard_device_key(sec, net, ua_fam, tm, dk);
			if (holt_guard_related(h->guard, pk, dk, out, sizeof(out)) == 0) {
				holt_http_resp_set_json(resp, 200, out);
				return 1;
			}
		}
		char tm_esc[260];
		holt_json_escape(tm, tm_esc, sizeof(tm_esc));
		snprintf(out, sizeof(out),
		         "{\"tm\":\"%s\",\"crowded\":false,\"distinctPrincipals\":0,\"related\":[]}",
		         tm_esc);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/reset") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!check_admin_token(h, req)) {
			holt_http_resp_set_json(resp, 401, "{\"error\":\"unauthorized\"}");
			return 1;
		}
		holt_guard_reset(h->guard);
		holt_http_resp_set_json(resp, 200, "{\"ok\":true}");
		return 1;
	}

	return 0;
}
