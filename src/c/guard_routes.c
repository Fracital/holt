/*
 * src/c/guard_routes.c - HTTP routes for Holt's client guard: the browser runtime script, the
 * extension catalog, detection evaluation, the sticky educational cover, the forward-auth gate,
 * challenge start and finish, Wisp ticket minting and verification, crawler verification, and
 * guard statistics.
 *
 * These routes used to live inside filter_check.c. They are split out so the filter engine and the
 * guard can be worked on at the same time without two changes touching one file.
 */
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Case-insensitive ASCII compare; matches the helper of the same name in filter_check.c.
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

static const char *guard_secret(holt_ctx *h) {
	const char *env = getenv("HOLT_GUARD_SECRET");
	if (env && *env) return env;
	if (h && h->cfg.session_secret[0]) return h->cfg.session_secret;
	return "holt-guard-dev-secret";
}

int holt_guard_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	const char *path = req->path;
	const char *method = req->method;

	if (strcmp(path, "/_holt/api/filter/detect.js") == 0 ||
	    strcmp(path, "/_holt/api/t/rt.js") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char *js = malloc(16384);
		if (!js) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int n = holt_guard_build_detect_js(js, 16384);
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

	if (strcmp(path, "/_holt/api/filter/extensions/catalog") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char *json = malloc(8192);
		if (!json) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		if (holt_guard_catalog_to_json(json, 8192) < 0) {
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
		static char ext_buf[32][512];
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
		int64_t now_sec = holt_wall_sec(h);
		const char *sec = guard_secret(h);

		char cv_val[256] = {0};
		uint8_t kind = 0;
		uint32_t exp_sec = 0;
		int cv_ok = (holt_guard_read_cv_cookie(cookie, cv_val, sizeof(cv_val)) == 0 &&
		             holt_guard_open_cv_cookie(sec, cv_val, ua, now_sec, &kind, &exp_sec) == 0);
		int held = holt_guard_is_ip_held(h->guard, req->client_ip, now_sec);
		int pinned = holt_guard_is_pinned(h->guard, req->client_ip, now_sec);
		int perm_ref = holt_guard_is_permanent_decoy_referer(ref);
		int vendor_ref = holt_guard_is_filter_vendor_referer(ref);
		int scraper = holt_guard_is_obvious_scraper_ua(ua);

		const char *decision = "challenge";
		if (perm_ref || pinned || vendor_ref || scraper || held ||
		    (cv_ok && kind != HOLT_GUARD_COOKIE_KIND_PASS)) {
			decision = "cover";
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
		} else if (cv_ok && kind == HOLT_GUARD_COOKIE_KIND_PASS) {
			decision = "allow";
		}

		char fmt[16] = {0};
		if (req->query) (void)holt_query_get_param(req->query, "format", fmt, sizeof(fmt));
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
		char out[512];
		snprintf(out, sizeof(out),
		         "{\"decision\":\"%s\",\"held\":%s,\"pinned\":%d,"
		         "\"filterVendorReferer\":%s,\"scraperUa\":%s,\"hasPass\":%s}",
		         decision, held ? "true" : "false", pinned,
		         vendor_ref ? "true" : "false", scraper ? "true" : "false",
		         (cv_ok && kind == HOLT_GUARD_COOKIE_KIND_PASS) ? "true" : "false");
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
		const char *ref = holt_http_req_header(req, "Referer");
		const char *ua = holt_http_req_header(req, "User-Agent");
		if (holt_guard_is_ip_held(h->guard, req->client_ip, now_sec) ||
		    holt_guard_is_pinned(h->guard, req->client_ip, now_sec) ||
		    holt_guard_is_filter_vendor_referer(ref) ||
		    holt_guard_is_obvious_scraper_ua(ua)) {
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_DECOY_SERVES);
			holt_http_resp_set_json(resp, 200, "{\"status\":\"cover\"}");
			return 1;
		}
		uint8_t raw_n[16], raw_s[12];
		uint8_t digest[32];
		char seed[128];
		snprintf(seed, sizeof(seed), "%lld|%s|%llu",
		         (long long)holt_now_ms(h),
		         req->client_ip ? req->client_ip : "",
		         (unsigned long long)(uintptr_t)req);
		holt_sha256((const uint8_t *)seed, strlen(seed), digest);
		memcpy(raw_n, digest, 16);
		memcpy(raw_s, digest + 16, 12);
		char nonce[40], salt[32];
		holt_b64url_encode(raw_n, 16, nonce, sizeof(nonce));
		holt_b64url_encode(raw_s, 12, salt, sizeof(salt));
		char out[256];
		snprintf(out, sizeof(out),
		         "{\"status\":\"challenge\",\"nonce\":\"%s\",\"salt\":\"%s\",\"rounds\":64}",
		         nonce, salt);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/f") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[4096] = {0};
		if (req->body && req->body_len > 0) {
			size_t copy = req->body_len < sizeof(body_str) - 1 ? req->body_len : sizeof(body_str) - 1;
			memcpy(body_str, req->body, copy);
			body_str[copy] = '\0';
		}
		char nonce[64] = {0}, salt[64] = {0}, proof[64] = {0}, tm[64] = {0};
		int64_t rounds = 64, bot_flags = 0;
		(void)holt_json_get_string(body_str, "nonce", nonce, sizeof(nonce));
		(void)holt_json_get_string(body_str, "salt", salt, sizeof(salt));
		(void)holt_json_get_string(body_str, "proof", proof, sizeof(proof));
		(void)holt_json_get_string(body_str, "tm", tm, sizeof(tm));
		(void)holt_json_get_int64(body_str, "rounds", &rounds);
		(void)holt_json_get_int64(body_str, "botFlags", &bot_flags);

		static char ext_buf[32][512];
		int ext_n = holt_json_get_str_array(body_str, "extensions", ext_buf, 32);
		const char *ext_ptrs[32];
		for (int i = 0; i < ext_n; i++) ext_ptrs[i] = ext_buf[i];

		const char *ua = holt_http_req_header(req, "User-Agent");
		const char *ref = holt_http_req_header(req, "Referer");
		int64_t now_sec = holt_wall_sec(h);
		const char *sec = guard_secret(h);

		int teacher = 0;
		char v_tmp[24][32];
		(void)holt_guard_map_extensions(ext_ptrs, (size_t)ext_n, 0, v_tmp, 24, &teacher);
		int bot_score = holt_guard_bot_score((uint32_t)bot_flags);

		char want_proof[33] = {0};
		int proof_ok = (nonce[0] && salt[0] && tm[0] && proof[0] &&
		                holt_guard_nonce_consume(h->guard, nonce, now_sec, 300) &&
		                holt_guard_compute_proof(nonce, salt, (uint32_t)rounds, tm,
		                                         (uint32_t)bot_flags, NULL, want_proof) == 0 &&
		                strlen(proof) == 32 &&
		                holt_ct_equal(proof, want_proof, 32));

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
			holt_http_resp_set_json(resp, 200, "{\"status\":\"cover\",\"pinned\":true}");
			return 1;
		}
		if (!proof_ok || bot_score >= 40) {
			holt_guard_stat_inc(h->guard, HOLT_GSTAT_GATE_FAILS);
			int held = holt_guard_record_failure(h->guard, req->client_ip, 0, now_sec);
			char out[128];
			snprintf(out, sizeof(out), "{\"status\":\"fail\",\"held\":%s}",
			         held ? "true" : "false");
			holt_http_resp_set_json(resp, 200, out);
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_GATE_PASSES);
		if (holt_guard_format_pass_cookie(sec, ua, 24, now_sec,
		                                  set_cookie, sizeof(set_cookie)) == 0) {
			(void)holt_http_resp_set_header(resp, "Set-Cookie", set_cookie);
		}
		size_t distinct = 0;
		int crowded = holt_guard_crowd_record(h->guard, tm,
		                                      req->client_ip ? req->client_ip : "anon",
		                                      now_sec, &distinct);
		char out[160];
		snprintf(out, sizeof(out),
		         "{\"status\":\"success\",\"crowded\":%s,\"distinct\":%zu}",
		         crowded ? "true" : "false", distinct);
		holt_http_resp_set_json(resp, 200, out);
		return 1;
	}

	if (strcmp(path, "/_holt/api/t/w") == 0) {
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
		int64_t ttl = HOLT_GUARD_WISP_DEFAULT_TTL;
		(void)holt_json_get_int64(body_str, "ttlSec", &ttl);
		const char *ua = holt_http_req_header(req, "User-Agent");
		char token[256], nonce[16];
		int64_t exp_ms = 0;
		if (holt_guard_mint_wisp_ticket(guard_secret(h), ua, req->client_ip,
		                                (uint32_t)(ttl > 0 ? ttl : HOLT_GUARD_WISP_DEFAULT_TTL),
		                                0, token, sizeof(token), &exp_ms, nonce, sizeof(nonce)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"ticket mint failed\"}");
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_WISP_MINTED);
		char out[512];
		snprintf(out, sizeof(out),
		         "{\"status\":\"ok\",\"token\":\"%s\",\"exp\":%lld,\"nonce\":\"%s\"}",
		         token, (long long)exp_ms, nonce);
		holt_http_resp_set_json(resp, 200, out);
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
		holt_guard_wisp_verify_result vr;
		holt_guard_verify_wisp_ticket(token, guard_secret(h), ua,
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
		holt_guard_verify_crawler(ua, ip, NULL, &cr);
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

	return 0;
}
