/*
 * tests/c/test_client_guard.c - unit and HTTP route tests for Holt's client guard engine.
 */
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "holt/guard_ip_allow.h"
#include "holt/holt.h"
#include "internal.h"
#include "test.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT(cond) CHECK(cond, "assertion failed")

typedef struct mock_clock {
	uint64_t ms;
	int64_t sec;
} mock_clock;

static uint64_t clock_now_ms(void *ud) {
	return ((mock_clock *)ud)->ms;
}

static int64_t clock_wall_sec(void *ud) {
	return ((mock_clock *)ud)->sec;
}

static int contains_ci(const char *hay, const char *needle) {
	if (!hay || !needle) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

static int buf_contains_word_ci(const uint8_t *buf, size_t len, const char *needle) {
	size_t nlen = strlen(needle);
	if (len < nlen) return 0;
	for (size_t i = 0; i + nlen <= len; i++) {
		size_t j = 0;
		while (j < nlen && tolower((unsigned char)buf[i + j]) == tolower((unsigned char)needle[j])) {
			j++;
		}
		if (j == nlen) return 1;
	}
	return 0;
}

static void assert_name_hygiene(const char *text) {
	static const char *const FORBIDDEN[] = {
		"kaz" "ein", "ah" "ki", "k" "z-", "k" "z_", "che" "rri", "jit" "ter.one"
	};
	for (size_t i = 0; i < sizeof(FORBIDDEN) / sizeof(FORBIDDEN[0]); i++) {
		CHECK(!contains_ci(text, FORBIDDEN[i]), "forbidden legacy identifier found");
	}
}

static int g_mock_ptr_calls = 0;

static int mock_ptr_ok(void *ud, const char *ip, char *host_out, size_t host_cap) {
	(void)ud;
	g_mock_ptr_calls++;
	if (strcmp(ip, "66.249.66.1") == 0) {
		snprintf(host_out, host_cap, "crawl-66-249-66-1.googlebot.com.");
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

static const char *resp_header_val(const holt_http_resp *resp, const char *name) {
	size_t nlen = strlen(name);
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		const char *line = resp->extra_headers[i];
		if (strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
			const char *v = line + nlen + 1;
			while (*v == ' ' || *v == '\t') v++;
			return v;
		}
	}
	return NULL;
}

static void test_ext_catalog_and_mapping(void) {
	size_t count = 0;
	const holt_guard_ext_entry *cat = holt_guard_ext_catalog(&count);
	ASSERT(cat != NULL && count >= 50);

	// Corrected misattributions and verified WAR paths.
	const holt_guard_ext_entry *lw = holt_guard_ext_lookup("ifinpabiejbjobcphhaomiifjibpkjlf");
	ASSERT(lw != NULL);
	CHECK_STR(lw->vendor_slug, "linewizeFilter");
	CHECK_STR(lw->probe_path, "chat/assets/imgs/pendo.png");

	const holt_guard_ext_entry *sc = holt_guard_ext_lookup("jfbecfmiegcjddenjhlbhlikcbfmnafd");
	ASSERT(sc != NULL);
	CHECK_STR(sc->vendor_slug, "securlyClassroom");
	CHECK_STR(sc->probe_path, "disconnected.html");

	const holt_guard_ext_entry *ls = holt_guard_ext_lookup("ifeifkfohlobcbhmlfkenopaimbmnahb");
	ASSERT(ls != NULL);
	CHECK_STR(ls->label, "LanSchool Air");

	const holt_guard_ext_entry *ib = holt_guard_ext_lookup("jjpmjccpemllnmgiaojaocgnakpmfgjg");
	ASSERT(ib != NULL);
	CHECK_STR(ib->vendor_slug, "imperoBackdrop");
	CHECK_STR(ib->probe_path, "licenses.html");

	// Extensions with no web-accessible resource must not have a probe entry.
	ASSERT(holt_guard_ext_lookup("ehldjdeaoebgafllfobddbfbfpmammmc") == NULL);
	ASSERT(holt_guard_ext_lookup("becdplfalooflanipjoblcmpaekkbbhe") == NULL);
	ASSERT(holt_guard_ext_lookup("ihidolefpgnimlmgfljonacidpkmbhcl") == NULL);

	const char *exts[] = {
		"haldlgldplgnggkjaafhelgiaglafanh", // GoGuardian Student
		"ifinpabiejbjobcphhaomiifjibpkjlf", // linewizeFilter (teacher)
		"iheobagjkfklnlikgihanlhcddjoihkg", // Securly (teacher)
		"gndmhdcefbhlchkhipcnnbkcmicncehk", // Bark (informational)
	};
	char vendors[24][32];
	int teacher = 0;
	size_t vn = holt_guard_map_extensions(exts, 4, 0, vendors, 24, &teacher);
	ASSERT(teacher == 1);
	CHECK_EQ(vn, 4);
	vn = holt_guard_map_extensions(exts, 4, 1, vendors, 24, &teacher);
	CHECK_EQ(vn, 3);
	CHECK_EQ(holt_guard_is_teacher_ext("ifinpabiejbjobcphhaomiifjibpkjlf"), 1);
	CHECK_EQ(holt_guard_is_teacher_ext("haldlgldplgnggkjaafhelgiaglafanh"), 0);

	// Catalog version hash changes when an entry changes.
	const holt_guard_ext_entry e1[1] = { { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a.png", "v1", "One", 0, 1 } };
	const holt_guard_ext_entry e2[1] = { { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "b.png", "v1", "One", 0, 1 } };
	char h1[13], h2[13];
	CHECK_EQ(holt_guard_ext_hash_entries(e1, 1, h1), 0);
	CHECK_EQ(holt_guard_ext_hash_entries(e2, 1, h2), 0);
	CHECK_EQ(strlen(h1), 12);
	ASSERT(strcmp(h1, h2) != 0);
}

static void test_classifiers_and_ua_family(void) {
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://review.securly.com/ticket"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://portal.site.com/case"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://app.studentontask.com/check"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://classifier.talon-sec.com/v1"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://admin.imperosoftware.com/"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://portal.classroom.cloud/"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://filter.fortiguard.net/check"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://beta-analytics-events.apis.classlink.com/e"), 1);
	CHECK_EQ(holt_guard_is_filter_vendor_referer("https://analytics-log-beta.classlink.io/l"), 1);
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

static void test_tokens_and_cv_cookies(void) {
	const char *ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
	const char *ua_other = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0";

	char tok[512], out[512];
	int n = holt_guard_seal_token("sec", "holt-ch-v2", "{\"n\":\"abc\",\"r\":64}", tok, sizeof(tok));
	ASSERT(n > 0);
	ASSERT(strchr(tok, '.') == NULL);
	ASSERT(holt_guard_open_token("sec", "holt-ch-v2", tok, out, sizeof(out)) > 0);
	CHECK_STR(out, "{\"n\":\"abc\",\"r\":64}");

	// Reject wrong domain.
	CHECK_EQ(holt_guard_open_token("sec", "holt-pass-v2", tok, out, sizeof(out)), -1);
	// Reject dotted token.
	char dotted[520];
	snprintf(dotted, sizeof(dotted), "%s.x", tok);
	CHECK_EQ(holt_guard_open_token("sec", "holt-ch-v2", dotted, out, sizeof(out)), -1);
	// Reject tampered token.
	tok[5] = (tok[5] == 'a') ? 'b' : 'a';
	CHECK_EQ(holt_guard_open_token("sec", "holt-ch-v2", tok, out, sizeof(out)), -1);

	// Pass token round trip and expiry check.
	char ptok[512];
	ASSERT(holt_guard_seal_token("sec", "holt-pass-v2",
	                             "{\"purp\":\"wisp\",\"ua\":\"cr|win\",\"exp\":2000}",
	                             ptok, sizeof(ptok)) > 0);
	enum holt_guard_purpose purp = HOLT_GPURP_GATE;
	int64_t pexp = 0;
	CHECK_EQ(holt_guard_verify_pass("sec", ptok, ua, 1500, &purp, &pexp), 0);
	CHECK_EQ(purp, HOLT_GPURP_WISP);
	CHECK_EQ(pexp, 2000);
	CHECK_EQ(holt_guard_verify_pass("sec", ptok, ua, 2000, &purp, &pexp), -1);
	CHECK_EQ(holt_guard_verify_pass("sec", ptok, ua_other, 1500, &purp, &pexp), -1);

	// _cv cookie inspect without UA binding.
	char dtemp_val[128], pass_val[128];
	CHECK_EQ(holt_guard_seal_cv_cookie("sec", HOLT_GUARD_COOKIE_KIND_PASS, 2000, ua,
	                                   pass_val, sizeof(pass_val)), 0);
	CHECK_EQ(holt_guard_seal_cv_cookie("sec", HOLT_GUARD_COOKIE_KIND_DTEMP, 2000, ua,
	                                   dtemp_val, sizeof(dtemp_val)), 0);
	CHECK_EQ(strlen(pass_val), strlen(dtemp_val));
	uint8_t kind = 0;
	uint32_t exp_sec = 0;
	CHECK_EQ(holt_guard_open_cv_cookie("sec", dtemp_val, ua_other, 1000, &kind, &exp_sec), -1);
	CHECK_EQ(holt_guard_inspect_cv_cookie("sec", dtemp_val, 1000, &kind, &exp_sec), 0);
	CHECK_EQ(kind, HOLT_GUARD_COOKIE_KIND_DTEMP);
}

static void test_wire_domains_1_to_8(void) {
	uint8_t buf[2048];
	char jout[512];
	int leg = -1;

	// Domains 1 to 4 under both active and legacy keys.
	for (uint32_t dom = HOLT_GUARD_DOM_START_REQ; dom <= HOLT_GUARD_DOM_FINISH_RES; dom++) {
		for (int l = 0; l <= 1; l++) {
			const char *payload = "{\"status\":\"ok\",\"v\":2}";
			int wlen = holt_guard_wire_encode_json(payload, dom, l, 24, 64, 1700000000000ULL,
			                                       buf, sizeof(buf));
			ASSERT(wlen > (int)strlen(payload) + 24);
			ASSERT(!buf_contains_word_ci(buf, (size_t)wlen, "status"));
			leg = -1;
			CHECK_EQ(holt_guard_wire_decode_json(buf, (size_t)wlen, dom, jout, sizeof(jout), &leg),
			         (int)strlen(payload));
			CHECK_STR(jout, payload);
			CHECK_EQ(leg, l);
		}
	}

	// Domains 5 and 6 (ext list) under both active and legacy keys.
	holt_guard_ext_pair p_in[2] = { { "haldlgldplgnggkjaafhelgiaglafanh", "icons/enabled-light-128.png" },
	                                { "iheobagjkfklnlikgihanlhcddjoihkg", "fonts/Metropolis.css" } };
	holt_guard_ext_pair t_in[1] = { { "molgbfminhipdelmipmknlibjddljlne", "icon.png" } };
	for (int deep = 0; deep <= 1; deep++) {
		for (int l = 0; l <= 1; l++) {
			int wlen = holt_guard_wire_encode_ext_list(p_in, 2, t_in, 1, deep, l,
			                                           1700000000000ULL, buf, sizeof(buf));
			ASSERT(wlen > 60);
			holt_guard_ext_pair p_out[4], t_out[4];
			size_t pc = 0, tc = 0;
			CHECK_EQ(holt_guard_wire_decode_ext_list(buf, (size_t)wlen, deep, l,
			                                         p_out, 4, &pc, t_out, 4, &tc), 0);
			CHECK_EQ(pc, 2);
			CHECK_EQ(tc, 1);
			CHECK_STR(p_out[0].id, p_in[0].id);
			CHECK_STR(t_out[0].path, t_in[0].path);
		}
	}

	// Domains 7 and 8 (Wisp req/res, always legacy key).
	int wreq = holt_guard_wire_encode_wisp_req("my-pass", "example.org", 1700000000000ULL,
	                                           buf, sizeof(buf));
	ASSERT(wreq > 20);
	char rp[64], rd[64];
	CHECK_EQ(holt_guard_wire_decode_wisp_req(buf, (size_t)wreq, rp, sizeof(rp), rd, sizeof(rd)), 0);
	CHECK_STR(rp, "my-pass");
	CHECK_STR(rd, "example.org");

	int wres = holt_guard_wire_encode_wisp_res(1, "tok.sig", 1700001800000ULL,
	                                           1700000000000ULL, buf, sizeof(buf));
	ASSERT(wres > 20);
	int code = 0;
	char rtok[64];
	uint64_t rexp = 0;
	CHECK_EQ(holt_guard_wire_decode_wisp_res(buf, (size_t)wres, &code, rtok, sizeof(rtok), &rexp), 0);
	CHECK_EQ(code, 1);
	CHECK_STR(rtok, "tok.sig");
	CHECK_EQ(rexp, 1700001800000ULL);

	// Non-ok wisp response is padded and contains no plaintext status words.
	int wchk = holt_guard_wire_encode_wisp_res(3, NULL, 0, 1700000000000ULL, buf, sizeof(buf));
	ASSERT(wchk > 110);
	ASSERT(!buf_contains_word_ci(buf, (size_t)wchk, "check"));
	ASSERT(!buf_contains_word_ci(buf, (size_t)wchk, "fail"));
	ASSERT(!buf_contains_word_ci(buf, (size_t)wchk, "cover"));
	ASSERT(!buf_contains_word_ci(buf, (size_t)wchk, "decoy"));
}

static void test_state_velocity_and_crawler(void) {
	holt_guard_state *st = holt_guard_state_new();
	ASSERT(st != NULL);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 100, 300), 1);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 150, 300), 0);
	CHECK_EQ(holt_guard_nonce_consume(st, "nonce-a", 450, 300), 1);

	double cv = 0.0;
	size_t dp = 0;
	CHECK_EQ(holt_guard_velocity_record(st, "198.51.100.1", "/a", 1000, &cv, &dp), 0);
	CHECK_EQ(holt_guard_velocity_record(st, "198.51.100.1", "/b", 1100, &cv, &dp), 0);
	CHECK_EQ(holt_guard_velocity_record(st, "198.51.100.1", "/a", 1200, &cv, &dp), 0);
	CHECK_EQ(dp, 2);
	ASSERT(cv < 0.001);

	// Crawler rejects private/reserved IPs and caches positive results.
	CHECK_EQ(holt_guard_is_private_or_reserved_ip("10.0.0.1"), 1);
	CHECK_EQ(holt_guard_is_private_or_reserved_ip("127.0.0.1"), 1);
	CHECK_EQ(holt_guard_is_private_or_reserved_ip("192.168.1.5"), 1);
	CHECK_EQ(holt_guard_is_private_or_reserved_ip("::ffff:10.0.0.1"), 1);
	CHECK_EQ(holt_guard_is_private_or_reserved_ip("66.249.66.1"), 0);

	g_mock_ptr_calls = 0;
	holt_guard_dns_ops dns = { mock_ptr_ok, mock_fwd_ok, NULL };
	holt_guard_crawler_result cr;
	holt_guard_verify_crawler_cached(st, "Mozilla/5.0 Googlebot/2.1", "::ffff:66.249.66.1", &dns, 1000, &cr);
	ASSERT(cr.matched_ua == 1 && cr.verified == 1);
	CHECK_EQ(g_mock_ptr_calls, 1);
	holt_guard_verify_crawler_cached(st, "Mozilla/5.0 Googlebot/2.1", "66.249.66.1", &dns, 1060, &cr);
	ASSERT(cr.verified == 1);
	CHECK_EQ(g_mock_ptr_calls, 1);

	holt_guard_verify_crawler_cached(st, "Mozilla/5.0 Googlebot/2.1", "10.0.0.1", &dns, 1000, &cr);
	ASSERT(cr.matched_ua == 1 && cr.verified == 0);
	CHECK_STR(cr.reason, "reserved_ip");

	holt_guard_state_free(st);
}

static void test_wisp_multi_secret(void) {
	const char *ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
	char tok[256], nonce[16];
	int64_t exp_ms = 0;
	CHECK_EQ(holt_guard_mint_wisp_ticket("old-sec", ua, "198.51.100.12", 1800, 1700000000000LL,
	                                     tok, sizeof(tok), &exp_ms, nonce, sizeof(nonce)), 0);
	const char *secrets[2] = { "new-sec", "old-sec" };
	holt_guard_wisp_verify_result vr;
	holt_guard_verify_wisp_ticket_multi(tok, secrets, 2, ua, "198.51.100.12", 1, 1700000005000LL, &vr);
	ASSERT(vr.ok == 1);
	const char *bad[1] = { "wrong-sec" };
	holt_guard_verify_wisp_ticket_multi(tok, bad, 1, ua, "198.51.100.12", 1, 1700000005000LL, &vr);
	ASSERT(vr.ok == 0 && strcmp(vr.reason, "sig") == 0);
}

static void test_http_routes_full(void) {
	mock_clock clk = { 1000000ULL, 1000LL };
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret), "test-guard-secret");
	snprintf(cfg.byod_token, sizeof(cfg.byod_token), "test-admin-token");
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	app.now_ms = clock_now_ms;
	app.wall_sec = clock_wall_sec;
	app.clock_ud = &clk;
	holt_ctx *h = holt_new(&cfg, &app);
	ASSERT(h != NULL);

	holt_filter_provider_ops prov = { .name = "mock", .auth = "none", .check = mock_vendor_allow_block, .destroy = NULL };
	holt_filter_register_provider(h->filters, "goguardian", &prov, NULL);
	holt_filter_register_provider(h->filters, "securly", &prov, NULL);

	const char *ua_win = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0";
	const char *ua_ff = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0";
	holt_http_header h_win[] = { { "User-Agent", ua_win }, { "Accept", "application/json" } };
	holt_http_header h_ff[] = { { "User-Agent", ua_ff }, { "Accept", "application/json" } };

	holt_http_req req;
	holt_http_resp resp;

	// Name hygiene checks on JS, catalog JSON, gate HTML, decoy HTML, iframe HTML.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/t/rt.js";
	req.client_ip = "198.51.100.10";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "HoltClient") != NULL);
	assert_name_hygiene((const char *)resp.body);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/filter/extensions/catalog";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	assert_name_hygiene((const char *)resp.body);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/p";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "hg-retry") != NULL);
	ASSERT(strstr((const char *)resp.body, "hg-cancel") != NULL);
	assert_name_hygiene((const char *)resp.body);
	holt_http_resp_free(&resp);

	// /m?v=<ver> returns immutable cache header; mismatched returns no-cache.
	const char *ver = holt_guard_ext_catalog_version();
	char qv_ok[64];
	snprintf(qv_ok, sizeof(qv_ok), "v=%s", ver);
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/m";
	req.query = qv_ok;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp_header_val(&resp, "Cache-Control"), "public, max-age=31536000, immutable");
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.query = "v=000000000000&b=2";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(resp_header_val(&resp, "Cache-Control"), "no-cache");
	ASSERT(strstr(resp.content_type, "application/x-protobuf") != NULL);
	holt_http_resp_free(&resp);

	// /w without pass returns 401 {"status":"check"}.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "POST";
	req.path = "/_holt/api/t/w";
	req.client_ip = "198.51.100.10";
	req.headers = h_win;
	req.header_count = 2;
	req.body = (const uint8_t *)"{}";
	req.body_len = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"check\"") != NULL);
	holt_http_resp_free(&resp);

	// Start challenge on /_holt/api/t/s.
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/s";
	req.body = (const uint8_t *)"{\"purpose\":\"wisp\"}";
	req.body_len = strlen((const char *)req.body);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	char nonce[64] = {0}, salt[64] = {0}, ch_tok[1024] = {0};
	int64_t rounds = 0;
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "nonce", nonce, sizeof(nonce)), 0);
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "salt", salt, sizeof(salt)), 0);
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "token", ch_tok, sizeof(ch_tok)), 0);
	CHECK_EQ(holt_json_get_int64((const char *)resp.body, "rounds", &rounds), 0);
	CHECK_EQ(rounds, 64);
	holt_http_resp_free(&resp);

	char proof_ok[33], proof_r1[33], proof_bot[33];
	CHECK_EQ(holt_guard_compute_proof(nonce, salt, (uint32_t)rounds, "tm1", 0, "hg-proof-v2-active", proof_ok), 0);
	CHECK_EQ(holt_guard_compute_proof(nonce, salt, 1, "tm1", 0, "hg-proof-v2-active", proof_r1), 0);
	CHECK_EQ(holt_guard_compute_proof(nonce, salt, (uint32_t)rounds, "tm1", HOLT_GBOT_ZERO_VIEWPORT, "hg-proof-v2-active", proof_bot), 0);

	char fbody[1536];
	req.path = "/_holt/api/t/f";

	// 1. /f rejects forged nonce (no valid token).
	snprintf(fbody, sizeof(fbody), "{\"nonce\":\"%s\",\"salt\":\"%s\",\"rounds\":64,\"proof\":\"%s\",\"tm\":\"tm1\"}",
	         nonce, salt, proof_ok);
	memset(&resp, 0, sizeof(resp));
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);

	// 2. /f rejects submit faster than 180 ms.
	clk.ms += 50;
	snprintf(fbody, sizeof(fbody), "{\"token\":\"%s\",\"proof\":\"%s\",\"tm\":\"tm1\",\"botFlags\":0}",
	         ch_tok, proof_ok);
	memset(&resp, 0, sizeof(resp));
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);

	// Advance past 180 ms.
	clk.ms += 200;

	// 3. /f rejects UA-family swap.
	req.headers = h_ff;
	memset(&resp, 0, sizeof(resp));
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);
	req.headers = h_win;

	// 4. /f rejects single low-weight bot flag on non-sync purpose.
	snprintf(fbody, sizeof(fbody), "{\"token\":\"%s\",\"proof\":\"%s\",\"tm\":\"tm1\",\"botFlags\":%u}",
	         ch_tok, proof_bot, HOLT_GBOT_ZERO_VIEWPORT);
	memset(&resp, 0, sizeof(resp));
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);

	// Reset IP strike hold so subsequent checks run cleanly.
	holt_guard_reset(h->guard);

	// 5. /f rejects client-supplied rounds=1 override.
	snprintf(fbody, sizeof(fbody), "{\"token\":\"%s\",\"rounds\":1,\"proof\":\"%s\",\"tm\":\"tm1\",\"botFlags\":0}",
	         ch_tok, proof_r1);
	memset(&resp, 0, sizeof(resp));
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);

	// Start a fresh challenge and complete it properly.
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/s";
	req.body = (const uint8_t *)"{\"purpose\":\"wisp\"}";
	req.body_len = strlen((const char *)req.body);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "nonce", nonce, sizeof(nonce)), 0);
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "salt", salt, sizeof(salt)), 0);
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "token", ch_tok, sizeof(ch_tok)), 0);
	holt_http_resp_free(&resp);
	CHECK_EQ(holt_guard_compute_proof(nonce, salt, 64, "tm1", 0, "hg-proof-v2-active", proof_ok), 0);

	clk.ms += 250;
	snprintf(fbody, sizeof(fbody), "{\"token\":\"%s\",\"proof\":\"%s\",\"tm\":\"tm1\",\"botFlags\":0}",
	         ch_tok, proof_ok);
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/f";
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"success\"") != NULL);
	char pass_tok[768] = {0};
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "pass", pass_tok, sizeof(pass_tok)), 0);
	ASSERT(pass_tok[0] != '\0');
	const char *set_ck = resp_header_val(&resp, "Set-Cookie");
	ASSERT(set_ck != NULL && strncmp(set_ck, "_cv=", 4) == 0);
	char cv_hdr[256];
	snprintf(cv_hdr, sizeof(cv_hdr), "%s", set_ck);
	char *semi = strchr(cv_hdr, ';');
	if (semi) *semi = '\0';
	holt_http_resp_free(&resp);

	// 6. /f rejects replay of the same token/nonce.
	memset(&resp, 0, sizeof(resp));
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"fail\"") != NULL);
	holt_http_resp_free(&resp);

	// /w succeeds with pass token.
	char wbody[1024];
	snprintf(wbody, sizeof(wbody), "{\"pass\":\"%s\"}", pass_tok);
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/w";
	req.body = (const uint8_t *)wbody;
	req.body_len = strlen(wbody);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	char wtok[256] = {0};
	CHECK_EQ(holt_json_get_string((const char *)resp.body, "token", wtok, sizeof(wtok)), 0);
	holt_http_resp_free(&resp);

	// wisp-gate returns 204 with X-Wisp-Nonce for valid ticket.
	char fwd_uri[320];
	snprintf(fwd_uri, sizeof(fwd_uri), "/s/%s/ws", wtok);
	holt_http_header h_wg[] = { { "User-Agent", ua_win }, { "X-Forwarded-URI", fwd_uri } };
	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/t/wisp-gate";
	req.headers = h_wg;
	req.header_count = 2;
	req.body = NULL;
	req.body_len = 0;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 204);
	ASSERT(resp_header_val(&resp, "X-Wisp-Nonce") != NULL);
	holt_http_resp_free(&resp);

	// wisp-gate returns 403 for wrong UA.
	holt_http_header h_wg_bad[] = { { "User-Agent", ua_ff }, { "X-Forwarded-URI", fwd_uri } };
	memset(&resp, 0, sizeof(resp));
	req.headers = h_wg_bad;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	holt_http_resp_free(&resp);

	// wisp-gate returns 204 for valid _cv pass cookie.
	holt_http_header h_wg_cv[] = { { "User-Agent", ua_win }, { "Cookie", cv_hdr } };
	memset(&resp, 0, sizeof(resp));
	req.headers = h_wg_cv;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 204);
	holt_http_resp_free(&resp);

	// gate?mode=auth returns 204 on valid pass cookie, 401 on missing cookie.
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/gate";
	req.query = "mode=auth";
	req.headers = h_wg_cv;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 204);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.query = "";
	req.headers = NULL;
	req.header_count = 0;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	CHECK_STR(resp_header_val(&resp, "Cache-Control"), "private, no-store");
	holt_http_resp_free(&resp);

	// gate returns JSON when Accept is present.
	memset(&resp, 0, sizeof(resp));
	req.headers = h_win;
	req.header_count = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"decision\"") != NULL);
	holt_http_resp_free(&resp);

	// wisp-gate returns 403 when IP is pinned.
	holt_guard_pin_decoy(h->guard, req.client_ip, 0, clk.sec);
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/wisp-gate";
	req.headers = h_wg;
	req.header_count = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 403);
	holt_http_resp_free(&resp);

	// Admin routes require X-BYOD-Token.
	memset(&resp, 0, sizeof(resp));
	req.path = "/_holt/api/t/sources";
	req.headers = NULL;
	req.header_count = 0;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 401);
	holt_http_resp_free(&resp);

	holt_http_header h_adm[] = { { "X-BYOD-Token", "test-admin-token" } };
	memset(&resp, 0, sizeof(resp));
	req.headers = h_adm;
	req.header_count = 1;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"sources\"") != NULL);
	holt_http_resp_free(&resp);

	memset(&resp, 0, sizeof(resp));
	req.method = "POST";
	req.path = "/_holt/api/t/reset";
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"ok\":true") != NULL);
	holt_http_resp_free(&resp);

	holt_free(h);
}

static void test_guard_ip_allow(void) {
	unsigned char addr[4] = { 0 };
	int prefix = -1;

	// Parse checks for valid and malformed entries.
	CHECK_EQ(holt_guard_ip_allow_parse_entry("203.0.113.7", addr, &prefix), 0);
	CHECK_EQ(addr[0], 203);
	CHECK_EQ(addr[1], 0);
	CHECK_EQ(addr[2], 113);
	CHECK_EQ(addr[3], 7);
	CHECK_EQ(prefix, 32);

	CHECK_EQ(holt_guard_ip_allow_parse_entry("198.51.100.0/24", addr, &prefix), 0);
	CHECK_EQ(addr[0], 198);
	CHECK_EQ(addr[1], 51);
	CHECK_EQ(addr[2], 100);
	CHECK_EQ(addr[3], 0);
	CHECK_EQ(prefix, 24);

	CHECK_EQ(holt_guard_ip_allow_parse_entry("not-an-ip", addr, &prefix), -1);
	CHECK_EQ(holt_guard_ip_allow_parse_entry("999.0.0.1", addr, &prefix), -1);
	CHECK_EQ(holt_guard_ip_allow_parse_entry("203.0.113.1/33", addr, &prefix), -1);
	CHECK_EQ(holt_guard_ip_allow_parse_entry("203.0.113.1/", addr, &prefix), -1);
	CHECK_EQ(holt_guard_ip_allow_parse_entry("/24", addr, &prefix), -1);
	CHECK_EQ(holt_guard_ip_allow_parse_entry("", addr, &prefix), -1);

	// 1. Exact IPv4 match and 5. IPv4-mapped IPv6 form.
	CHECK_EQ(setenv("HOLT_GUARD_IP_ALLOW", "203.0.113.7", 1), 0);
	CHECK_EQ(holt_guard_ip_allow_load(), 1);
	CHECK_EQ(holt_guard_ip_allow_count(), 1);
	CHECK_EQ(holt_guard_ip_allow_match("203.0.113.7"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("::ffff:203.0.113.7"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("::ffff:203.0.113.8"), 0);
	CHECK_EQ(holt_guard_ip_allow_match("203.0.113.8"), 0);
	CHECK_EQ(holt_guard_ip_allow_match(NULL), 0);
	CHECK_EQ(holt_guard_ip_allow_match(""), 0);

	// 2. CIDR match and 3. non-match.
	CHECK_EQ(setenv("HOLT_GUARD_IP_ALLOW", "198.51.100.0/24", 1), 0);
	CHECK_EQ(holt_guard_ip_allow_load(), 1);
	CHECK_EQ(holt_guard_ip_allow_count(), 1);
	CHECK_EQ(holt_guard_ip_allow_match("198.51.100.0"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("198.51.100.42"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("198.51.100.255"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("198.51.101.1"), 0);
	CHECK_EQ(holt_guard_ip_allow_match("192.0.2.1"), 0);

	// 4. Malformed entry is dropped and must not widen the allowlist.
	CHECK_EQ(setenv("HOLT_GUARD_IP_ALLOW", "not-an-ip,203.0.113.7", 1), 0);
	CHECK_EQ(holt_guard_ip_allow_load(), 1);
	CHECK_EQ(holt_guard_ip_allow_count(), 1);
	CHECK_EQ(holt_guard_ip_allow_match("203.0.113.7"), 1);
	CHECK_EQ(holt_guard_ip_allow_match("192.0.2.1"), 0);
	CHECK_EQ(holt_guard_ip_allow_match("not-an-ip"), 0);

	// All-malformed list produces 0 entries and rejects everything.
	CHECK_EQ(setenv("HOLT_GUARD_IP_ALLOW", "bad-entry,999.0.0.1/99", 1), 0);
	CHECK_EQ(holt_guard_ip_allow_load(), 0);
	CHECK_EQ(holt_guard_ip_allow_count(), 0);
	CHECK_EQ(holt_guard_ip_allow_match("203.0.113.7"), 0);
	CHECK_EQ(holt_guard_ip_allow_match("bad-entry"), 0);

	// Reset env and process-wide list after the test.
	CHECK_EQ(unsetenv("HOLT_GUARD_IP_ALLOW"), 0);
	CHECK_EQ(holt_guard_ip_allow_load(), 0);
}

static void test_score_siteverify_related_and_gate_schema(void) {
	mock_clock clk = { 1000000ULL, 1000LL };
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.session_secret, sizeof(cfg.session_secret), "test-guard-secret");
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	app.now_ms = clock_now_ms;
	app.wall_sec = clock_wall_sec;
	app.clock_ud = &clk;
	holt_ctx *h = holt_new(&cfg, &app);
	ASSERT(h != NULL);
	const holt_http_header h_win[] = {
		{ "User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0" },
		{ "Accept", "application/json" },
	};
	holt_http_req req;
	holt_http_resp resp;

	// /t/gate emits decision, action, status, decoy together.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/t/gate";
	req.query = "format=json";
	req.client_ip = "198.51.100.77";
	req.headers = h_win;
	req.header_count = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"decision\":\"challenge\"") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"action\":\"challenge\"") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"status\":\"challenge\"") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"decoy\":false") != NULL);
	holt_http_resp_free(&resp);

	// /t/score returns score, riskLevel, recommendedAction.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "POST";
	req.path = "/_holt/api/t/score";
	req.client_ip = "198.51.100.77";
	req.headers = h_win;
	req.header_count = 2;
	req.body = (const uint8_t *)"{}";
	req.body_len = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"score\":") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"riskLevel\":") != NULL);
	ASSERT(strstr((const char *)resp.body, "\"recommendedAction\":") != NULL);
	holt_http_resp_free(&resp);

	// /t/siteverify rejects invalid token.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "POST";
	req.path = "/_holt/api/t/siteverify";
	req.client_ip = "198.51.100.77";
	req.headers = h_win;
	req.header_count = 2;
	req.body = (const uint8_t *)"{\"passToken\":\"bad\"}";
	req.body_len = strlen((const char *)req.body);
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"success\":false") != NULL);
	holt_http_resp_free(&resp);

	// /t/related degrades cleanly without DB.
	memset(&req, 0, sizeof(req));
	memset(&resp, 0, sizeof(resp));
	req.method = "GET";
	req.path = "/_holt/api/t/related";
	req.query = "tm=abc123";
	req.client_ip = "198.51.100.77";
	req.headers = h_win;
	req.header_count = 2;
	CHECK_EQ(holt_filter_handle_http(h, &req, &resp), 1);
	CHECK_EQ(resp.status, 200);
	ASSERT(strstr((const char *)resp.body, "\"crowded\":false") != NULL);
	holt_http_resp_free(&resp);

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_ext_catalog_and_mapping);
	RUN_CASE(test_classifiers_and_ua_family);
	RUN_CASE(test_tokens_and_cv_cookies);
	RUN_CASE(test_wire_domains_1_to_8);
	RUN_CASE(test_state_velocity_and_crawler);
	RUN_CASE(test_wisp_multi_secret);
	RUN_CASE(test_http_routes_full);
	RUN_CASE(test_guard_ip_allow);
	RUN_CASE(test_score_siteverify_related_and_gate_schema);
	printf("test_client_guard: %d checks passed\n", g_checks);
	return 0;
}
