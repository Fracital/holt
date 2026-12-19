/*
 * tests/c/test_client_guard.c - unit and HTTP route tests for Holt's client guard engine.
 */
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "holt/holt.h"
#include "internal.h"
#include "test.h"

#include <stdio.h>
#include <string.h>

#define ASSERT(cond) CHECK(cond, "assertion failed")

static int mock_ptr_ok(void *ud, const char *ip, char *host_out, size_t host_cap) {
	(void)ud;
	if (strcmp(ip, "66.249.66.1") == 0) {
		snprintf(host_out, host_cap, "crawl-66-249-66-1.googlebot.com");
		return 0;
	}
	if (strcmp(ip, "1.2.3.4") == 0) {
		snprintf(host_out, host_cap, "fake.example.com");
		return 0;
	}
	if (strcmp(ip, "5.6.7.8") == 0) {
		snprintf(host_out, host_cap, "spoof.googlebot.com");
		return 0;
	}
	return -1;
}

static int mock_fwd_ok(void *ud, const char *hostname, const char *expected_ip) {
	(void)ud;
	return (strcmp(hostname, "crawl-66-249-66-1.googlebot.com") == 0 &&
	        strcmp(expected_ip, "66.249.66.1") == 0) ? 1 : 0;
}

static int mock_vendor_allow_block(void *ud, const holt_filter_vendor_info *info,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)canonical_url;
	memset(out, 0, sizeof(*out));
	out->vendor = info->id;
	snprintf(out->slug, sizeof(out->slug), "%s", info->slug);
	snprintf(out->display_name, sizeof(out->display_name), "%s", info->display_name);
	snprintf(out->source, sizeof(out->source), "provider");
	if (strcmp(host, "blocked.example") == 0 && strcmp(info->slug, "goguardian") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Games");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Education");
	}
	return 0;
}

static void test_ext_catalog_and_mapping(void) {
	size_t count = 0;
	const holt_guard_ext_entry *cat = holt_guard_ext_catalog(&count);
	ASSERT(cat != NULL && count >= 27);

	const char *exts[] = {
		"haldlgldplgnggkjaafhelgiaglafanh", // GoGuardian Student
		"ifinpabiejbjobcphhaomiifjibpkjlf", // GoGuardian Teacher
		"iheobagjkfklnlikgihanlhcddjoihkg", // Securly (teacher)
		"gndmhdcefbhlchkhipcnnbkcmicncehk", // Bark (informational)
	};
	char vendors[24][32];
	int teacher = 0;
	size_t vn = holt_guard_map_extensions(exts, 4, 0, vendors, 24, &teacher);
	ASSERT(teacher == 1);
	CHECK_EQ(vn, 3);
	vn = holt_guard_map_extensions(exts, 4, 1, vendors, 24, &teacher);
	CHECK_EQ(vn, 2);
	CHECK_EQ(holt_guard_is_teacher_ext("ifinpabiejbjobcphhaomiifjibpkjlf"), 1);
	CHECK_EQ(holt_guard_is_teacher_ext("haldlgldplgnggkjaafhelgiaglafanh"), 0);
}

static void test_classifiers_and_ua_family(void) {
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://review.securly.com/ticket"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://portal.site.com/case"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://app.studentontask.com/check"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://classifier.talon-sec.com/v1"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://admin.imperosoftware.com/"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://portal.classroom.cloud/"), 1);
	CHECK_EQ(holt_guard_is_permanent_decoy_referer("https://portal.site.com/case"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://example.org/"), 0);
	CHECK_EQ(holt_guard_is_permanent_decoy_referer("https://review.securly.com/"), 0);

	CHECK_EQ(holt_guard_is_obvious_scraper_ua("curl/8.4.0"), 1);
	CHECK_EQ(holt_guard_is_obvious_scraper_ua("Mozilla/5.0 HeadlessChrome/120.0"), 1);
	CHECK_EQ(holt_guard_is_obvious_scraper_ua("Mozilla/5.0 (X11; CrOS x86_64) Chrome/120.0"), 0);

	char fam[32];
	CHECK_EQ(holt_guard_ua_family("Mozilla/5.0 (X11; CrOS x86_64) Chrome/120.0", fam, sizeof(fam)), 0);
	CHECK_STR(fam, "cr|cros");
	CHECK_EQ(holt_guard_ua_family("Mozilla/5.0 (Windows NT 10.0) Edg/120.0", fam, sizeof(fam)), 0);
	CHECK_STR(fam, "edge|win");
	CHECK_EQ(holt_guard_ua_family("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) CriOS/120.0", fam, sizeof(fam)), 0);
	CHECK_STR(fam, "cr|ios");

	holt_guard_detect_result det;
	holt_guard_evaluate_detection(NULL, 0, HOLT_GBOT_WEBDRIVER | HOLT_GBOT_SOFTWARE_WEBGL,
	                              "https://example.org/", "Mozilla/5.0 Chrome/120.0",
	                              "en-US", "navigate", &det);
	CHECK_EQ(det.bot_score, 55);
	CHECK_EQ(det.decoy_recommended, 1);
	CHECK_STR(det.risk_level, "high");
	CHECK_STR(det.recommended_action, "cover");
}

static void test_wire_codec_and_proof(void) {
	const uint8_t salt[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
	const uint8_t pad[12] = { 0xaa, 0xbb, 0xcc, 0xdd, 1,2,3,4,5,6,7,8 };
	const char *msg = "{\"status\":\"challenge\"}";
	uint8_t env[256], plain[256];

	int elen = holt_guard_wire_wrap((const uint8_t *)msg, strlen(msg),
	                                HOLT_GUARD_DOM_START_RES, 0,
	                                salt, pad, sizeof(pad), 1700000000000ULL,
	                                env, sizeof(env));
	ASSERT(elen > (int)strlen(msg));
	int plen = holt_guard_wire_unwrap(env, (size_t)elen, HOLT_GUARD_DOM_START_RES, 0,
	                                  plain, sizeof(plain));
	CHECK_EQ(plen, (int)strlen(msg));
	ASSERT(memcmp(plain, msg, strlen(msg)) == 0);

	CHECK_EQ(holt_guard_wire_unwrap(env, (size_t)elen, HOLT_GUARD_DOM_START_RES, 1,
	                                plain, sizeof(plain)), -1);
	env[elen - 1 - (int)sizeof(pad) - 1] ^= 0x01;
	CHECK_EQ(holt_guard_wire_unwrap(env, (size_t)elen, HOLT_GUARD_DOM_START_RES, 0,
	                                plain, sizeof(plain)), -1);

	char p1[33], p2[33];
	CHECK_EQ(holt_guard_compute_proof("n1", "s1", 16, "tm1", 0, NULL, p1), 0);
	CHECK_EQ(holt_guard_compute_proof("n1", "s1", 16, "tm1", 0, NULL, p2), 0);
	CHECK_STR(p1, p2);
	CHECK_EQ(holt_guard_compute_proof("n1", "s1", 16, "tm1", 1, NULL, p2), 0);
	ASSERT(strcmp(p1, p2) != 0);
}

static void test_cv_cookies(void) {
	// RFC 8439 Section 2.8.2 ChaCha20-Poly1305 golden vector (matches holywisp/aead.h).
	const uint8_t rfc_key[32] = {
		0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
		0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
	};
	const uint8_t rfc_nonce[12] = {
		0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
	};
	const uint8_t rfc_aad[12] = {
		0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
	};
	const char *rfc_pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	const uint8_t rfc_tag[16] = {
		0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
	};
	uint8_t sealed[140], opened[140];
	size_t pt_len = strlen(rfc_pt);
	holt_chacha20poly1305_seal(rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad),
	                           (const uint8_t *)rfc_pt, pt_len, sealed);
	ASSERT(memcmp(sealed + pt_len, rfc_tag, 16) == 0);
	CHECK_EQ(holt_chacha20poly1305_open(rfc_key, rfc_nonce, rfc_aad, sizeof(rfc_aad),
	                                    sealed, pt_len, opened), 0);
	ASSERT(memcmp(opened, rfc_pt, pt_len) == 0);

	const char *ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
	const char *ua_other = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0";
	char pass_val[128], dtemp_val[128], dperm_val[128];
	CHECK_EQ(holt_guard_seal_cv_cookie("sec", HOLT_GUARD_COOKIE_KIND_PASS, 2000, ua,
	                                   pass_val, sizeof(pass_val)), 0);
	CHECK_EQ(holt_guard_seal_cv_cookie("sec", HOLT_GUARD_COOKIE_KIND_DTEMP, 2000, ua,
	                                   dtemp_val, sizeof(dtemp_val)), 0);
	CHECK_EQ(holt_guard_seal_cv_cookie("sec", HOLT_GUARD_COOKIE_KIND_DPERM, 2000, ua,
	                                   dperm_val, sizeof(dperm_val)), 0);
	CHECK_EQ(strlen(pass_val), strlen(dtemp_val));
	CHECK_EQ(strlen(pass_val), strlen(dperm_val));

	uint8_t kind = 0;
	uint32_t exp_sec = 0;
	CHECK_EQ(holt_guard_open_cv_cookie("sec", pass_val, ua, 1000, &kind, &exp_sec), 0);
	CHECK_EQ(kind, HOLT_GUARD_COOKIE_KIND_PASS);
	CHECK_EQ(exp_sec, 2000);
	CHECK_EQ(holt_guard_open_cv_cookie("sec", pass_val, ua, 2000, &kind, &exp_sec), -1);
	CHECK_EQ(holt_guard_open_cv_cookie("sec", pass_val, ua_other, 1000, &kind, &exp_sec), -1);
	pass_val[10] = (pass_val[10] == 'a') ? 'b' : 'a';
	CHECK_EQ(holt_guard_open_cv_cookie("sec", pass_val, ua, 1000, &kind, &exp_sec), -1);

	char parsed[128];
	CHECK_EQ(holt_guard_read_cv_cookie("foo=bar; _cv=abc123; baz=1", parsed, sizeof(parsed)), 0);
	CHECK_STR(parsed, "abc123");
}

static void test_state_and_crawler(void) {
	holt_guard_state *st = holt_guard_state_new();
	ASSERT(st != NULL);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 100, 300), 1);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 150, 300), 0);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 450, 300), 1);

	for (int i = 0; i < 4; i++) {
		CHECK_EQ(holt_guard_record_failure(st, "10.0.0.5", 0, 1000 + i), 0);
	}
	CHECK_EQ(holt_guard_record_failure(st, "10.0.0.5", 0, 1010), 1);
	CHECK_EQ(holt_guard_is_ip_held(st, "10.0.0.5", 2000), 1);
	CHECK_EQ(holt_guard_is_ip_held(st, "10.0.0.5", 1010 + HOLT_GUARD_HOLD_DURATION_SEC + 1), 0);
	CHECK_EQ(holt_guard_record_failure(st, "10.0.0.6", 1, 1000), 0);

	holt_guard_pin_decoy(st, "10.0.0.9", 1, 1000);
	CHECK_EQ(holt_guard_is_pinned(st, "10.0.0.9", 2000), 2);

	size_t dist = 0;
	for (int i = 0; i < 10; i++) {
		char p[16];
		snprintf(p, sizeof(p), "u%d", i);
		CHECK_EQ(holt_guard_crowd_record(st, "tm-x", p, 1000, &dist), 0);
	}
	CHECK_EQ(holt_guard_crowd_record(st, "tm-x", "u10", 1000, &dist), 1);
	CHECK_EQ(dist, 11);

	holt_guard_dns_ops dns = { mock_ptr_ok, mock_fwd_ok, NULL };
	holt_guard_crawler_result cr;
	holt_guard_verify_crawler("Mozilla/5.0 Googlebot/2.1", "66.249.66.1", &dns, &cr);
	ASSERT(cr.matched_ua == 1 && cr.verified == 1);
	holt_guard_verify_crawler("Mozilla/5.0 Googlebot/2.1", "1.2.3.4", &dns, &cr);
	ASSERT(cr.matched_ua == 1 && cr.verified == 0);
	holt_guard_verify_crawler("Mozilla/5.0 Googlebot/2.1", "5.6.7.8", &dns, &cr);
	ASSERT(cr.matched_ua == 1 && cr.verified == 0);

	holt_guard_state_free(st);
}

static void test_wisp_tickets_and_covers(void) {
	char net[64];
	CHECK_EQ(holt_guard_normalize_wisp_net("192.168.10.42", net, sizeof(net)), 0);
	CHECK_STR(net, "192.168.10.0/24");
	CHECK_EQ(holt_guard_normalize_wisp_net("::ffff:10.2.3.4", net, sizeof(net)), 0);
	CHECK_STR(net, "10.2.3.0/24");
	CHECK_EQ(holt_guard_normalize_wisp_net("2001:db8:1::abcd", net, sizeof(net)), 0);
	CHECK_STR(net, "2001:0db8:0001:0000::/64");

	char tok[256], nonce[16], ext[256];
	int64_t exp_ms = 0;
	const char *ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
	CHECK_EQ(holt_guard_mint_wisp_ticket("wisp-sec", ua, "198.51.100.12", 1800, 1700000000000LL,
	                                     tok, sizeof(tok), &exp_ms, nonce, sizeof(nonce)), 0);
	char uri[320];
	snprintf(uri, sizeof(uri), "/s/%s/ws", tok);
	CHECK_EQ(holt_guard_extract_wisp_ticket(uri, ext, sizeof(ext)), 1);
	CHECK_STR(ext, tok);

	holt_guard_wisp_verify_result vr;
	holt_guard_verify_wisp_ticket(tok, "wisp-sec", ua, "198.51.100.99", 1, 1700000005000LL, &vr);
	ASSERT(vr.ok == 1 && vr.ip_match == 1);
	holt_guard_verify_wisp_ticket(tok, "wisp-sec", ua, "203.0.113.5", 1, 1700000005000LL, &vr);
	ASSERT(vr.ok == 0 && strcmp(vr.reason, "ip") == 0);
	holt_guard_verify_wisp_ticket(tok, "wisp-sec", "Firefox/120.0 Linux", "198.51.100.12", 1, 1700000005000LL, &vr);
	ASSERT(vr.ok == 0 && strcmp(vr.reason, "ua") == 0);
	holt_guard_verify_wisp_ticket(tok, "wisp-sec", ua, "198.51.100.12", 1, exp_ms + 1000, &vr);
	ASSERT(vr.ok == 0 && strcmp(vr.reason, "expired") == 0);

	const holt_guard_edu_cover *c1 = holt_guard_pick_sticky_cover("fracit.al", "2026-12-19");
	const holt_guard_edu_cover *c2 = holt_guard_pick_sticky_cover("fracit.al", "2026-12-19");
	ASSERT(c1 == c2);
	char html[8192];
	ASSERT(holt_guard_render_decoy_html("fracit.al", "2026-12-19", html, sizeof(html)) > 200);
	ASSERT(strstr(html, "<!doctype html>") != NULL);
}

static void test_http_routes(void) {
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret), "test-guard-secret");
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	holt_ctx *h = holt_new(&cfg, &app);
	ASSERT(h != NULL);

	holt_filter_provider_ops prov = { "mock", mock_vendor_allow_block, NULL };
	holt_filter_register_provider(h->filters, "goguardian", &prov, NULL);
	holt_filter_register_provider(h->filters, "securly", &prov, NULL);

	holt_http_req req;
	holt_http_resp resp;
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/filter/detect.js";
	req.client_ip = "127.0.0.1";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "HoltClient") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/filter/extensions/catalog";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "haldlgldplgnggkjaafhelgiaglafanh") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	const char *det_body = "{\"extensions\":[\"haldlgldplgnggkjaafhelgiaglafanh\",\"iheobagjkfklnlikgihanlhcddjoihkg\"]}";
	req.method = "POST";
	req.path = "/_holt/api/filter/detect";
	req.body = (const uint8_t *)det_body;
	req.body_len = strlen(det_body);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"goguardian\"") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"teacherDetected\":true") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	const char *ub_body = "{\"extensions\":[\"haldlgldplgnggkjaafhelgiaglafanh\"],\"urls\":[\"https://blocked.example\",\"https://good.example\"]}";
	req.path = "/_holt/api/filter/unblocked";
	req.body = (const uint8_t *)ub_body;
	req.body_len = strlen(ub_body);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"bestUrl\":\"https://good.example/\"") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"unblockedCount\":1") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/w";
	req.body = (const uint8_t *)"{}";
	req.body_len = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	char token[256] = {0};
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "token", token, sizeof(token)), 0);
	holt_http_resp_free(&resp);

	char vbody[320];
	snprintf(vbody, sizeof(vbody), "{\"token\":\"%s\"}", token);
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/w/verify";
	req.body = (const uint8_t *)vbody;
	req.body_len = strlen(vbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"ok\":true") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/t/stats";
	req.body = NULL;
	req.body_len = 0;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"wispTicketsVerified\":1") != NULL);
	holt_http_resp_free(&resp);

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_ext_catalog_and_mapping);
	RUN_CASE(test_classifiers_and_ua_family);
	RUN_CASE(test_wire_codec_and_proof);
	RUN_CASE(test_cv_cookies);
	RUN_CASE(test_state_and_crawler);
	RUN_CASE(test_wisp_tickets_and_covers);
	RUN_CASE(test_http_routes);
	printf("test_client_guard: %d checks passed\n", g_checks);
	return 0;
}
