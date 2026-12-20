/*
 * tests/c/test_filter_check.c - unit and HTTP route tests for Holt's Solar-aligned 22-vendor
 * web filter check framework, L1/L2 caches, bounded parallel probes, DNS wire-protocol probes,
 * Solar Discord embed JSON formatters, extension bridge, admin routes, and bulkcheck pagination.
 */
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"
#include "holt/filter_block_detect.h"
#include "internal.h"
#include "test.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct fake_kv {
	char key[384];
	char val[2048];
} fake_kv;

typedef struct fake_redis {
	fake_kv items[128];
	size_t count;
	int get_calls;
	int set_calls;
} fake_redis;

static int fake_redis_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	fake_redis *r = impl;
	r->get_calls++;
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->items[i].key, key) == 0) {
			size_t len = strlen(r->items[i].val);
			char *copy = malloc(len + 1);
			if (!copy) return -1;
			memcpy(copy, r->items[i].val, len + 1);
			*val_out = copy;
			*len_out = len;
			return 1;
		}
	}
	return 0;
}

static int fake_redis_set(void *impl, const char *key, const void *val, size_t len, uint64_t ttl_ms) {
	(void)ttl_ms;
	fake_redis *r = impl;
	r->set_calls++;
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->items[i].key, key) == 0) {
			snprintf(r->items[i].val, sizeof(r->items[0].val), "%.*s", (int)len, (const char *)val);
			return 0;
		}
	}
	if (r->count < 128) {
		snprintf(r->items[r->count].key, sizeof(r->items[0].key), "%s", key);
		snprintf(r->items[r->count].val, sizeof(r->items[0].val), "%.*s", (int)len, (const char *)val);
		r->count++;
	}
	return 0;
}

static const hw_redis_ops g_fake_redis_ops = {
	.get = fake_redis_get,
	.set = fake_redis_set
};

typedef struct probe_state {
	_Atomic int calls;
	int sleep_us;
} probe_state;

static int mock_probe_check(void *ud, const holt_filter_vendor_info *info,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out) {
	(void)canonical_url;
	probe_state *st = ud;
	atomic_fetch_add(&st->calls, 1);
	if (st->sleep_us > 0) usleep((useconds_t)st->sleep_us);

	if (info->id == HOLT_FV_GOGUARDIAN && strcmp(host, "example.org") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (info->id == HOLT_FV_FORTIGUARD && strcmp(host, "bad.test") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Proxy Avoidance");
		return 0;
	}
	if (info->id == HOLT_FV_DNSFILTER && strcmp(host, "new.test") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "New Domains");
		return 0;
	}
	if (info->id == HOLT_FV_SMOOTHWALL && strcmp(host, "warn.test") == 0) {
		return -1; // Transient error -> WARN, must not be cached
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Education");
	return 0;
}

typedef struct mock_ext_state {
	int install_calls;
	int uninstall_calls;
	int policy_calls;
	char last_dir[128];
	char last_id[64];
	char last_key[64];
	char last_val[128];
} mock_ext_state;

static size_t mock_list_exts(void *ud, holt_ext_summary *out, size_t cap) {
	(void)ud;
	if (out && cap >= 1) {
		snprintf(out[0].id, sizeof(out[0].id), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
		snprintf(out[0].name, sizeof(out[0].name), "SecurlyMock");
		snprintf(out[0].version, sizeof(out[0].version), "2.0.0");
		out[0].manifest_version = 3;
		out[0].static_rules = 12;
		out[0].dynamic_rules = 1;
	}
	return 1;
}

static int mock_match_vendor(void *ud, const char *vendor_slug, const char *url,
                             holt_ext_verdict *out) {
	(void)ud;
	if (vendor_slug && strcmp(vendor_slug, "securly") == 0 && strstr(url, "ext-blocked.org") != NULL) {
		snprintf(out->ext_id, sizeof(out->ext_id), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
		snprintf(out->ext_name, sizeof(out->ext_name), "SecurlyMock");
		out->blocked = 1;
		out->rule_id = 77;
		snprintf(out->detail, sizeof(out->detail), "Blocked by DNR rule 77");
		return 1;
	}
	return 0;
}

static int mock_install_ext(void *ud, const char *dir_path, const char *override_id,
                            char id_out[33], char *err, size_t err_cap) {
	mock_ext_state *st = ud;
	st->install_calls++;
	if (strstr(dir_path, "invalid") != NULL) {
		snprintf(err, err_cap, "bad manifest");
		return -1;
	}
	snprintf(st->last_dir, sizeof(st->last_dir), "%s", dir_path);
	snprintf(id_out, 33, "%s", override_id ? override_id : "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
	snprintf(st->last_id, sizeof(st->last_id), "%s", id_out);
	return 0;
}

static int mock_uninstall_ext(void *ud, const char *ext_id) {
	mock_ext_state *st = ud;
	st->uninstall_calls++;
	if (strcmp(ext_id, "missing") == 0) return -1;
	snprintf(st->last_id, sizeof(st->last_id), "%s", ext_id);
	return 0;
}

static int mock_seed_policy(void *ud, const char *ext_id, const char *key, const char *value_json) {
	mock_ext_state *st = ud;
	st->policy_calls++;
	if (strcmp(ext_id, "missing") == 0) return -1;
	snprintf(st->last_id, sizeof(st->last_id), "%s", ext_id);
	snprintf(st->last_key, sizeof(st->last_key), "%s", key);
	snprintf(st->last_val, sizeof(st->last_val), "%s", value_json);
	return 0;
}

typedef struct test_clock {
	uint64_t mono_ms;
	int64_t wall_sec;
} test_clock;

static uint64_t mock_now_ms(void *ud) {
	return ((test_clock *)ud)->mono_ms;
}

static int64_t mock_wall_sec(void *ud) {
	return ((test_clock *)ud)->wall_sec;
}

static void test_vendors_and_canonicalize(void) {
	size_t n = 0;
	const holt_filter_vendor_info *vs = holt_filter_vendors(&n);
	CHECK(vs != NULL, "vendors null");
	CHECK_EQ(n, 43);
	CHECK(holt_filter_find_vendor("blocksi") != NULL, "blocksi missing");
	CHECK(holt_filter_find_vendor("aristotlek12") != NULL, "aristotlek12 missing");
	CHECK(holt_filter_find_vendor("drewcotech-horizon") != NULL, "drewcotech-horizon missing");
	CHECK(holt_filter_find_vendor("zscaler") != NULL, "zscaler missing");
	CHECK(holt_filter_find_vendor("symantec") != NULL, "symantec missing");
	CHECK(holt_filter_find_vendor("hapara") != NULL, "hapara missing");
	CHECK(holt_filter_find_vendor("prisma") != NULL, "prisma missing");
	CHECK(holt_filter_find_vendor("dyknow") != NULL, "dyknow missing");
	CHECK(holt_filter_find_vendor("classlink") != NULL, "classlink missing");
	CHECK(holt_filter_find_vendor("gopherbuddy") != NULL, "gopherbuddy missing");
	CHECK(holt_filter_find_vendor("impero") != NULL, "impero missing");
	CHECK(holt_filter_find_vendor("imtlazarus") != NULL, "imtlazarus missing");
	CHECK(holt_filter_find_vendor("interclass") != NULL, "interclass missing");
	CHECK(holt_filter_find_vendor("loilo") != NULL, "loilo missing");
	CHECK(holt_filter_find_vendor("mobileguardian") != NULL, "mobileguardian missing");
	CHECK(holt_filter_find_vendor("netsupport") != NULL, "netsupport missing");
	CHECK(holt_filter_find_vendor("nonexistent") == NULL, "unexpected vendor");

	char url[512], host[256];
	CHECK_EQ(holt_filter_canonicalize_url("example.org", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "https://example.org/");
	CHECK_STR(host, "example.org");

	CHECK_EQ(holt_filter_canonicalize_url("http://SUB.Example.ORG:8080/path?a=1", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(host, "sub.example.org");

	// Query-string embedded "://" must NOT hijack host extraction
	CHECK_EQ(holt_filter_canonicalize_url("example.org/redirect?next=http://evil.com", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(host, "example.org");
	CHECK_STR(url, "https://example.org/redirect?next=http://evil.com");

	// Uppercase scheme normalized to lowercase
	CHECK_EQ(holt_filter_canonicalize_url("HTTP://EXAMPLE.ORG/", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(url, "http://EXAMPLE.ORG/");
	CHECK_STR(host, "example.org");

	// IPv6 literal with port strips :port cleanly
	CHECK_EQ(holt_filter_canonicalize_url("http://[::1]:8080/test", url, sizeof(url), host, sizeof(host)), 0);
	CHECK_STR(host, "[::1]");

	// Reject malformed leading/consecutive dots
	CHECK_EQ(holt_filter_canonicalize_url(".example.org", url, sizeof(url), host, sizeof(host)), -1);
	CHECK_EQ(holt_filter_canonicalize_url("example..org", url, sizeof(url), host, sizeof(host)), -1);
}

static void test_check_cache_ext_and_bulk(void) {
	fake_redis fr;
	memset(&fr, 0, sizeof(fr));
	test_clock clk = { .mono_ms = 1000, .wall_sec = 1765000000LL };
	hw_redis_client rc = { .impl = &fr, .ops = &g_fake_redis_ops, .owns_impl = 0 };
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = &rc,
		.now_ms = mock_now_ms,
		.wall_sec = mock_wall_sec,
		.clock_ud = &clk
	};
	holt_config cfg;
	holt_config_defaults(&cfg);
	snprintf(cfg.byod_token, sizeof(cfg.byod_token), "filter-admin-byod-secret-token");
	snprintf(cfg.license_secret, sizeof(cfg.license_secret), "license-secret-at-least-32-chars-long-0001");
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	holt_filter_engine *eng = holt_get_filter_engine(h);
	probe_state pst = {0};
	holt_filter_provider_ops pops = { .name = "mock", .check = mock_probe_check };
	CHECK_EQ(holt_filter_register_provider(eng, "*", &pops, &pst), 0);

	mock_ext_state est;
	memset(&est, 0, sizeof(est));
	holt_ext_bridge_ops eops = {
		.list_exts = mock_list_exts,
		.match_vendor = mock_match_vendor,
		.install_ext = mock_install_ext,
		.uninstall_ext = mock_uninstall_ext,
		.seed_policy = mock_seed_policy
	};
	holt_filter_set_ext_bridge(eng, &eops, &est);

	// 1. Live all-vendor check populates L1 and L2 Redis caches
	holt_filter_req req = { .url = "example.org", .vendor_slug = "all", .nocache = 0, .showms = 1, .expanded = 1 };
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.total_count, 43);
	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.cached, 0);
	CHECK_EQ(rep.max_role_score, 189 + 159 + 97 + 70 + 26 + 18 + 30 + 40 + 25 + 20 + 20 + 20 + 20 + 15 + 15 + 15);
	CHECK_EQ(rep.role_score, 159 + 97 + 70 + 26 + 18 + 30 + 40 + 25 + 20 + 20 + 20 + 20 + 15 + 15 + 15);
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN);
	CHECK_EQ(atomic_load(&pst.calls), 43);
	int gets_after_miss = fr.get_calls;
	// Batched L2 Redis lookup collapses GETs into 1 bundle GET (and SETs into 1 bundle SET).
	CHECK_EQ(gets_after_miss, 1);
	CHECK_EQ(fr.set_calls, 1);

	// 2. Second check hits L1 cache directly (zero probe calls AND zero Redis GETs)
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 1);
	CHECK_EQ(atomic_load(&pst.calls), 43);
	CHECK_EQ(fr.get_calls, gets_after_miss);

	// 3. Clearing L1 falls back to L2 Redis bundle (1 GET) and re-warms L1
	holt_filter_l1_clear(eng);
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 1);
	CHECK_EQ(atomic_load(&pst.calls), 43);
	CHECK_EQ(fr.get_calls, gets_after_miss + 1);
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(fr.get_calls, gets_after_miss + 1); // Back on L1

	// 4. Advancing clock past 60s expires L1 -> falls back to L2 Redis bundle (1 GET)
	clk.mono_ms += HOLT_FILTER_L1_TTL_MS;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 1);
	CHECK_EQ(fr.get_calls, gets_after_miss + 2);

	// 5. nocache=1 bypasses both L1 and L2
	req.nocache = 1;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 0);
	CHECK_EQ(atomic_load(&pst.calls), 86);

	// 6. Parallel mode evaluates all 43 uncached vendors cleanly
	holt_filter_set_parallel(eng, 1);
	pst.sleep_us = 1000;
	holt_filter_req par_req = { .url = "parallel.test", .vendor_slug = "all", .nocache = 1 };
	CHECK_EQ(holt_filter_check(eng, &par_req, &rep), 0);
	CHECK_EQ(rep.total_count, 43);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(atomic_load(&pst.calls), 129);
	pst.sleep_us = 0;
	holt_filter_set_parallel(eng, 0);

	// 7. Probe errors return HOLT_VERDICT_ERROR, are not counted in total_count, and are never cached.
	int sets_before_err = fr.set_calls;
	holt_filter_req err_req = { .url = "warn.test", .vendor_slug = "smoothwall", .nocache = 0 };
	CHECK_EQ(holt_filter_check(eng, &err_req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);
	CHECK_EQ(rep.total_count, 0);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK(strstr(rep.results[0].category, "Probe error:") != NULL, "missing Probe error prefix");
	CHECK_EQ(fr.set_calls, sets_before_err);
	CHECK_EQ(holt_filter_check(eng, &err_req, &rep), 0);
	CHECK_EQ(rep.cached, 0);
	CHECK_EQ(atomic_load(&pst.calls), 131);

	// 8. Hard proxy block and new domain classifications
	holt_filter_req bad_req = { .url = "bad.test", .vendor_slug = "all", .nocache = 1 };
	CHECK_EQ(holt_filter_check(eng, &bad_req, &rep), 0);
	CHECK_EQ(rep.classification, HOLT_FCLASS_BLOCKED);

	holt_filter_req new_req = { .url = "new.test", .vendor_slug = "all", .nocache = 1 };
	CHECK_EQ(holt_filter_check(eng, &new_req, &rep), 0);
	CHECK_EQ(rep.classification, HOLT_FCLASS_AVOID_NEWREG);

	// 9. Extension runtime bridge overrides fallback for Securly
	holt_filter_req ext_req = { .url = "ext-blocked.org", .vendor_slug = "securly", .nocache = 1 };
	CHECK_EQ(holt_filter_check(eng, &ext_req, &rep), 0);
	CHECK_EQ(rep.result_count, 1);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(rep.results[0].source, "ext-runtime");

	// 10. Bulk check pagination
	holt_filter_bulk_report *bulk = calloc(1, sizeof(*bulk));
	CHECK(bulk != NULL, "calloc bulk failed");
	CHECK_EQ(holt_filter_bulk_check(eng, "example.org,iana.org", 1, 1, 0, 1, 0, bulk), 0);
	CHECK_EQ(bulk->total_urls, 2);
	CHECK_EQ(bulk->total_pages, 2);
	CHECK_EQ(bulk->item_count, 1);
	CHECK_STR(bulk->items[0].host, "example.org");
	CHECK_EQ(bulk->items[0].cached, 1);

	// 11. Solar Discord embed JSON formatting
	char embed[16384];
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&bulk->items[0], embed, sizeof(embed)), 0);
	CHECK(strstr(embed, "\"author\":{\"name\":\"Holt Filter Check\"}") != NULL, "missing author");
	CHECK(strstr(embed, "\"title\":\"example.org\"") != NULL, "bad embed title");
	CHECK(strstr(embed, "\"url\":\"https://example.org/\"") != NULL, "missing embed url");
	CHECK(strstr(embed, "> **Status:**") == NULL, "must not include status blockquote blip");
	CHECK(strstr(embed, "**Filters**") == NULL, "must not include redundant Filters header");
	CHECK(strstr(embed, "\xE2\x9D\x8C `GoGuardian        ` Uncategorized") != NULL, "missing aligned block row");
	CHECK(strstr(embed, "\xE2\x9C\x85 `Lightspeed        ` Education") != NULL, "missing aligned allow row");
	CHECK(strstr(embed, "Cached \xC2\xB7 Filters use default settings \xC2\xB7 1/43 blocked") != NULL,
	      "missing cached footer");

	CHECK_EQ(holt_filter_bulk_to_discord_embed_json(bulk, "987654321", embed, sizeof(embed)), 0);
	CHECK(strstr(embed, "\"author\":{\"name\":\"Holt Bulk Check\"}") != NULL, "missing bulk author");
	CHECK(strstr(embed, "\"title\":\"https://example.org/\"") != NULL, "bad bulk title");
	CHECK(strstr(embed, "Cached \xC2\xB7 Filters use default settings \xC2\xB7 1/43 blocked \xC2\xB7 Page 1/2") != NULL,
	      "missing bulk p1 footer");
	CHECK(strstr(embed, "\"custom_id\":\"bp:987654321\"") != NULL, "missing bp button");
	CHECK(strstr(embed, "\"custom_id\":\"bn:987654321\"") != NULL, "missing bn button");
	CHECK(strstr(embed, "\"custom_id\":\"bn:987654321\",\"emoji\":{\"name\":\"\xE2\x9E\xA1\xEF\xB8\x8F\"},\"disabled\":false") != NULL,
	      "bn must be enabled on page 1");

	CHECK_EQ(holt_filter_bulk_check(eng, "example.org,iana.org", 2, 1, 0, 0, 0, bulk), 0);
	CHECK_STR(bulk->items[0].host, "iana.org");
	CHECK_EQ(holt_filter_bulk_to_discord_embed_json(bulk, "987654321", embed, sizeof(embed)), 0);
	CHECK(strstr(embed, "Filters use default settings \xC2\xB7 0/43 blocked \xC2\xB7 Page 2/2") != NULL,
	      "missing bulk p2 footer");
	CHECK(strstr(embed, "Cached \xC2\xB7") == NULL, "page 2 should not be cached");
	CHECK(strstr(embed, "\"custom_id\":\"bn:987654321\",\"emoji\":{\"name\":\"\xE2\x9E\xA1\xEF\xB8\x8F\"},\"disabled\":true") != NULL,
	      "bn must be disabled on page 2");
	free(bulk);

	// 12. Public filter HTTP endpoints work WITHOUT X-Holt-License + emit CORS + OpenAPI + GET /check
	char lic[1024];
	const char *lic_payload =
		"{\"typ\":\"holt-license\",\"lid\":\"filter_lid\",\"platform\":\"holt\","
		"\"iat\":1764999000,\"exp\":1765099000}";
	CHECK_EQ(holt_jwt_sign_hs256(lic_payload, cfg.license_secret, lic, sizeof(lic)), 0);
	holt_http_header lic_only[1] = { { "X-Holt-License", lic } };
	holt_http_header admin_hdrs[2] = {
		{ "X-Holt-License", lic },
		{ "X-BYOD-Token", "filter-admin-byod-secret-token" }
	};

	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));

	hreq.method = "OPTIONS";
	hreq.path = "/_holt/api/filter/check";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 204);
	int saw_cors = 0;
	for (size_t i = 0; i < hresp.extra_header_count; i++) {
		if (strstr(hresp.extra_headers[i], "Access-Control-Allow-Origin: *") != NULL) {
			saw_cors = 1;
		}
	}
	CHECK(saw_cors == 1, "missing Access-Control-Allow-Origin: * on OPTIONS");
	holt_http_resp_free(&hresp);

	hreq.method = "GET";
	hreq.path = "/_holt/api/filter/vendors";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"drewcotech-horizon\"") != NULL, "missing drewcotech-horizon");
	CHECK(strstr((const char *)hresp.body, "\"configuredCount\":43") != NULL, "missing configuredCount");
	CHECK(strstr((const char *)hresp.body, "\"configured\":true") != NULL, "missing configured field");
	CHECK(strstr((const char *)hresp.body, "\"probe\":\"mock\"") != NULL, "missing probe field");
	CHECK(strstr((const char *)hresp.body, "\"auth\":\"none\"") != NULL, "missing auth field");
	CHECK(strstr((const char *)hresp.body, "\"reason\":\"\"") != NULL, "missing reason field");
	saw_cors = 0;
	for (size_t i = 0; i < hresp.extra_header_count; i++) {
		if (strstr(hresp.extra_headers[i], "Access-Control-Allow-Origin: *") != NULL) {
			saw_cors = 1;
		}
	}
	CHECK(saw_cors == 1, "missing Access-Control-Allow-Origin: * on GET /vendors");
	holt_http_resp_free(&hresp);

	hreq.path = "/_holt/api/filter/openapi.json";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"openapi\":\"3.1.0\"") != NULL, "bad openapi version");
	holt_http_resp_free(&hresp);

	hreq.path = "/_holt/api/filter/extensions";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"SecurlyMock\"") != NULL, "missing ext");
	holt_http_resp_free(&hresp);

	hreq.path = "/_holt/api/filter/check";
	hreq.query = "url=example.org%00evil.com";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	holt_http_resp_free(&hresp);

	hreq.query = "url=example.org&vendor=all&showms=true";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"canonicalUrl\":\"https://example.org/\"") != NULL, "bad GET canonicalUrl");
	CHECK(strstr((const char *)hresp.body, "\"elapsedMs\":") != NULL, "missing GET elapsedMs");
	holt_http_resp_free(&hresp);
	hreq.query = NULL;

	const char *cbody = "{\"url\":\"example.org\",\"vendor\":\"all\",\"nocache\":false,\"showms\":true,\"expanded\":true}";
	hreq.method = "POST";
	hreq.path = "/_holt/api/filter/check";
	hreq.body = (const uint8_t *)cbody;
	hreq.body_len = strlen(cbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"canonicalUrl\":\"https://example.org/\"") != NULL, "bad canonicalUrl");
	CHECK(strstr((const char *)hresp.body, "\"categories\":[") != NULL, "missing categories array");
	CHECK(strstr((const char *)hresp.body, "\"elapsedMs\":") != NULL, "missing elapsedMs");
	holt_http_resp_free(&hresp);

	const char *dbody = "{\"url\":\"warn.test\",\"vendor\":\"smoothwall\",\"format\":\"discord\"}";
	hreq.body = (const uint8_t *)dbody;
	hreq.body_len = strlen(dbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\xF0\x9F\x9F\xA0 `Smoothwall        `") != NULL, "missing aligned error row");
	holt_http_resp_free(&hresp);

	const char *bad_bbody = "{\"urls\":\"not..valid,.alsobad\",\"page\":1,\"pageSize\":2}";
	hreq.path = "/_holt/api/filter/bulkcheck";
	hreq.body = (const uint8_t *)bad_bbody;
	hreq.body_len = strlen(bad_bbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	holt_http_resp_free(&hresp);

	const char *bbody = "{\"urls\":\"example.org,iana.org\",\"page\":2,\"pageSize\":1}";
	hreq.path = "/_holt/api/filter/bulkcheck";
	hreq.body = (const uint8_t *)bbody;
	hreq.body_len = strlen(bbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"totalPages\":2") != NULL, "bad totalPages");
	CHECK(strstr((const char *)hresp.body, "\"host\":\"iana.org\"") != NULL, "wrong page 2");
	holt_http_resp_free(&hresp);

	const char *bdbody = "{\"urls\":\"example.org,iana.org\",\"page\":1,\"pageSize\":1,\"format\":\"discord\",\"messageId\":\"42\"}";
	hreq.body = (const uint8_t *)bdbody;
	hreq.body_len = strlen(bdbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\"custom_id\":\"bn:42\"") != NULL, "missing bn:42");
	holt_http_resp_free(&hresp);

	// 13. Admin extension endpoints require BOTH X-Holt-License AND X-BYOD-Token
	const char *inst_body = "{\"dirPath\":\"/opt/exts/securly\",\"id\":\"cccccccccccccccccccccccccccccccc\"}";
	hreq.path = "/_holt/api/filter/extensions/install";
	hreq.body = (const uint8_t *)inst_body;
	hreq.body_len = strlen(inst_body);
	hreq.headers = lic_only;
	hreq.header_count = 1;
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 403);
	holt_http_resp_free(&hresp);

	hreq.headers = admin_hdrs;
	hreq.header_count = 2;
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "cccccccccccccccccccccccccccccccc") != NULL, "bad install id");
	CHECK_EQ(est.install_calls, 1);
	holt_http_resp_free(&hresp);

	const char *bad_inst = "{\"dirPath\":\"/opt/exts/invalid\"}";
	hreq.body = (const uint8_t *)bad_inst;
	hreq.body_len = strlen(bad_inst);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 400);
	CHECK(strstr((const char *)hresp.body, "bad manifest") != NULL, "missing install error");
	holt_http_resp_free(&hresp);

	const char *pol_body = "{\"id\":\"cccccccccccccccccccccccccccccccc\",\"key\":\"cluster\",\"valueJson\":\"\\\"us-1\\\"\"}";
	hreq.path = "/_holt/api/filter/extensions/policy";
	hreq.body = (const uint8_t *)pol_body;
	hreq.body_len = strlen(pol_body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK_EQ(est.policy_calls, 1);
	CHECK_STR(est.last_key, "cluster");
	holt_http_resp_free(&hresp);

	const char *uninst_body = "{\"id\":\"cccccccccccccccccccccccccccccccc\"}";
	hreq.path = "/_holt/api/filter/extensions/uninstall";
	hreq.body = (const uint8_t *)uninst_body;
	hreq.body_len = strlen(uninst_body);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK_EQ(est.uninstall_calls, 1);
	holt_http_resp_free(&hresp);

	const char *uninst_miss = "{\"id\":\"missing\"}";
	hreq.body = (const uint8_t *)uninst_miss;
	hreq.body_len = strlen(uninst_miss);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 404);
	holt_http_resp_free(&hresp);

	holt_free(h);
}

// ---- DNS wire-protocol probe tests ------------------------------------------------------------

typedef struct mock_dns_ctx {
	const char *mode;
} mock_dns_ctx;

static int mock_dns_transport(void *ud, const char *resolver_ip, uint16_t resolver_port,
                              const uint8_t *query, size_t query_len,
                              uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out,
                              int timeout_ms) {
	(void)resolver_ip;
	(void)resolver_port;
	(void)timeout_ms;
	mock_dns_ctx *ctx = ud;
	if (strcmp(ctx->mode, "timeout") == 0) return -1;
	if (query_len < 12 || resp_cap < 64) return -1;

	memset(resp_out, 0, 64);
	resp_out[0] = query[0];
	resp_out[1] = query[1];
	resp_out[2] = 0x81; // QR=1, RD=1

	if (strcmp(ctx->mode, "nxdomain") == 0) {
		resp_out[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
		*resp_len_out = 12;
		return 0;
	}
	if (strcmp(ctx->mode, "servfail") == 0) {
		resp_out[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
		*resp_len_out = 12;
		return 0;
	}

	// Echo question section + compressed pointer answer (0xC0 0x0C)
	resp_out[3] = 0x80; // RA=1, NOERROR
	resp_out[4] = 0; resp_out[5] = 1; // QDCOUNT=1
	resp_out[6] = 0; resp_out[7] = 1; // ANCOUNT=1
	size_t qsec = query_len - 12;
	if (12 + qsec + 16 > resp_cap) return -1;
	memcpy(resp_out + 12, query + 12, qsec);
	size_t a = 12 + qsec;
	resp_out[a++] = 0xC0; resp_out[a++] = 0x0C; // Compression pointer to QNAME at offset 12
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // TYPE = A
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // CLASS = IN
	resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x3C; // TTL=60
	resp_out[a++] = 0x00; resp_out[a++] = 0x04; // RDLENGTH=4
	if (strcmp(ctx->mode, "sinkhole") == 0) {
		resp_out[a++] = 0; resp_out[a++] = 0; resp_out[a++] = 0; resp_out[a++] = 0;
	} else if (strcmp(ctx->mode, "blockpage") == 0) {
		resp_out[a++] = 146; resp_out[a++] = 112; resp_out[a++] = 61; resp_out[a++] = 106;
	} else {
		resp_out[a++] = 93; resp_out[a++] = 184; resp_out[a++] = 216; resp_out[a++] = 34;
	}
	*resp_len_out = a;
	return 0;
}

static void test_dns_wire_and_probes(void) {
	// 1. Encode/decode + compression loop and txid mismatch guards
	uint8_t q[512];
	size_t qlen = 0;
	CHECK_EQ(holt_dns_build_a_query("Example.ORG", 0xBEEFu, q, sizeof(q), &qlen), 0);
	CHECK(qlen == 12 + 13 + 4, "unexpected DNS query length");
	CHECK_EQ(holt_dns_build_a_query("bad host!", 1, q, sizeof(q), &qlen), -1);
	CHECK_EQ(holt_dns_build_a_query("example.org", 1, q, 8, &qlen), -1);

	uint8_t bad_loop[20] = { 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0,
	                         0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 };
	uint8_t rcode = 0;
	uint32_t ips[4];
	size_t nip = 0;
	CHECK_EQ(holt_dns_parse_a_response(bad_loop, 18, 0x1234, &rcode, ips, 4, &nip), -1);
	CHECK_EQ(holt_dns_parse_a_response(bad_loop, 18, 0x9999, &rcode, ips, 4, &nip), -1);

	// 2. Register DNS probe on holt_filter_engine and exercise every verdict path
	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);

	static const char *const block_ips[] = { "146.112.61.106" };
	mock_dns_ctx dctx = { .mode = "allow" };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "208.67.222.222",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = 1,
		.block_ips = block_ips,
		.block_ip_count = 1,
		.label = "dns-mock",
		.transport = mock_dns_transport,
		.transport_ud = &dctx
	};
	CHECK_EQ(holt_filter_register_dns_probe(eng, "dnsfilter", &dcfg), 0);

	holt_filter_req req = { .url = "example.org", .vendor_slug = "dnsfilter", .nocache = 1 };
	holt_filter_report rep;

	dctx.mode = "allow";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(rep.results[0].category, "Resolved (93.184.216.34)");

	dctx.mode = "sinkhole";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(rep.results[0].category, "0.0.0.0") != NULL, "missing 0.0.0.0");

	dctx.mode = "blockpage";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(rep.results[0].category, "146.112.61.106") != NULL, "missing block page IP");

	dctx.mode = "nxdomain";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);

	dctx.mode = "servfail";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);

	dctx.mode = "timeout";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);

	holt_free(h);
}

typedef struct sf_thread_arg {
	holt_filter_engine *eng;
	holt_filter_report rep;
	int rc;
} sf_thread_arg;

static void *sf_thread_fn(void *arg) {
	sf_thread_arg *a = arg;
	holt_filter_req req = { .url = "coalesce.test", .vendor_slug = "all", .nocache = 0 };
	a->rc = holt_filter_check(a->eng, &req, &a->rep);
	return NULL;
}

static void test_singleflight_coalescing(void) {
	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);

	probe_state pst = { .calls = 0, .sleep_us = 2000 };
	holt_filter_provider_ops pops = { .name = "sf-mock", .check = mock_probe_check };
	CHECK_EQ(holt_filter_register_provider(eng, "*", &pops, &pst), 0);

	sf_thread_arg args[6];
	pthread_t tids[6];
	for (int i = 0; i < 6; i++) {
		memset(&args[i], 0, sizeof(args[i]));
		args[i].eng = eng;
		CHECK_EQ(pthread_create(&tids[i], NULL, sf_thread_fn, &args[i]), 0);
	}
	for (int i = 0; i < 6; i++) {
		pthread_join(tids[i], NULL);
		CHECK_EQ(args[i].rc, 0);
		CHECK_EQ(args[i].rep.total_count, 43);
	}
	// All 6 concurrent threads must coalesce into a single 43-vendor probe round.
	CHECK_EQ(atomic_load(&pst.calls), 43);

	holt_free(h);
}

static int resp_has_header(const holt_http_resp *resp, const char *prefix) {
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		if (strstr(resp->extra_headers[i], prefix) != NULL) return 1;
	}
	return 0;
}

static void test_ratelimit(void) {
	test_clock clk = { .mono_ms = 5000, .wall_sec = 1765000000LL };
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.now_ms = mock_now_ms,
		.wall_sec = mock_wall_sec,
		.clock_ud = &clk
	};
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	holt_http_req hreq;
	holt_http_resp hresp;
	memset(&hreq, 0, sizeof(hreq));
	hreq.method = "GET";
	hreq.path = "/_holt/api/filter/check";
	hreq.query = "url=example.org&vendor=goguardian";

	// 1. Loopback 127.0.0.1 is exempt even after >150 rapid calls and still emits headers.
	hreq.client_ip = "127.0.0.1";
	for (int i = 0; i < 160; i++) {
		holt_http_resp_init(&hresp);
		CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
		CHECK_EQ(hresp.status, 200);
		if (i == 0) {
			CHECK(resp_has_header(&hresp, "X-RateLimit-Limit: 120"), "missing limit hdr");
			CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 120"), "missing rem hdr");
			CHECK(resp_has_header(&hresp, "X-RateLimit-Reset: 0"), "missing reset hdr");
			CHECK(resp_has_header(&hresp, "RateLimit-Limit: 120"), "missing IETF limit hdr");
			CHECK(resp_has_header(&hresp, "RateLimit-Remaining: 120"), "missing IETF rem hdr");
			CHECK(resp_has_header(&hresp, "RateLimit-Reset: 0"), "missing IETF reset hdr");
		}
		holt_http_resp_free(&hresp);
	}

	// 2. Non-loopback IP gets 120 burst on standard bucket, then 429 with Retry-After + CORS.
	hreq.client_ip = "203.0.113.10";
	for (int i = 0; i < 120; i++) {
		holt_http_resp_init(&hresp);
		CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
		CHECK_EQ(hresp.status, 200);
		if (i == 0) {
			CHECK(resp_has_header(&hresp, "X-RateLimit-Limit: 120"), "missing std limit");
			CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 119"), "bad std rem");
		}
		holt_http_resp_free(&hresp);
	}
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 429);
	CHECK(resp_has_header(&hresp, "Retry-After: "), "missing Retry-After");
	CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 0"), "bad 429 rem");
	CHECK(resp_has_header(&hresp, "RateLimit-Remaining: 0"), "bad IETF 429 rem");
	CHECK(resp_has_header(&hresp, "Access-Control-Allow-Origin: *"), "missing CORS on 429");
	CHECK(strstr((const char *)hresp.body, "rate limit exceeded") != NULL, "bad 429 body");
	CHECK(strstr((const char *)hresp.body, "\"retryAfterSeconds\":") != NULL, "missing retryAfterSeconds");
	holt_http_resp_free(&hresp);

	// 3. nocache=true uses its own separate bucket (burst 40) even while std bucket is exhausted.
	hreq.query = "url=example.org&vendor=goguardian&nocache=true";
	for (int i = 0; i < 40; i++) {
		holt_http_resp_init(&hresp);
		CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
		CHECK_EQ(hresp.status, 200);
		if (i == 0) {
			CHECK(resp_has_header(&hresp, "X-RateLimit-Limit: 40"), "missing nc limit");
			CHECK(resp_has_header(&hresp, "X-RateLimit-Remaining: 39"), "bad nc rem");
		}
		holt_http_resp_free(&hresp);
	}
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 429);
	CHECK(resp_has_header(&hresp, "Retry-After: "), "missing nc Retry-After");
	holt_http_resp_free(&hresp);

	// 4. Advancing clock refills tokens (1s at 5 tok/s -> 5 std tokens available).
	clk.mono_ms += 1000;
	hreq.query = "url=example.org&vendor=goguardian";
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	holt_http_resp_free(&hresp);

	holt_free(h);
}

static void test_discord_truncation_and_reasons(void) {
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	snprintf(rep.host, sizeof(rep.host), "example.org");
	snprintf(rep.canonical_url, sizeof(rep.canonical_url), "https://example.org/");
	rep.classification = HOLT_FCLASS_GREEN;
	rep.result_count = 3;
	rep.total_count = 3;

	rep.results[0].vendor = HOLT_FV_LIGHTSPEED;
	snprintf(rep.results[0].slug, sizeof(rep.results[0].slug), "lightspeed");
	snprintf(rep.results[0].display_name, sizeof(rep.results[0].display_name), "Lightspeed");
	rep.results[0].verdict = HOLT_VERDICT_ALLOW;
	snprintf(rep.results[0].category, sizeof(rep.results[0].category),
	         "Very Long Category Name That Definitely Exceeds Thirty Four Chars");

	rep.results[1].vendor = HOLT_FV_IBOSS;
	snprintf(rep.results[1].slug, sizeof(rep.results[1].slug), "iboss");
	snprintf(rep.results[1].display_name, sizeof(rep.results[1].display_name), "iBoss");
	rep.results[1].verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(rep.results[1].category, sizeof(rep.results[1].category), "Unconfigured");

	rep.results[2].vendor = HOLT_FV_PALO;
	snprintf(rep.results[2].slug, sizeof(rep.results[2].slug), "palo");
	snprintf(rep.results[2].display_name, sizeof(rep.results[2].display_name), "Palo Alto");
	rep.results[2].verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(rep.results[2].category, sizeof(rep.results[2].category), "Unconfigured");

	char buf[16384];
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.total_count, 1);

	rep.expanded = 0;
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&rep, buf, sizeof(buf)), 0);
	CHECK(strstr(buf, "Very Long Category Name That De...") != NULL, "missing 34-char truncation");
	CHECK(strstr(buf, "Unconfigured") != NULL, "all embed must include unconfigured rows");
	CHECK(strstr(buf, "1/1") == NULL && strstr(buf, "0/1 blocked") != NULL, "total must exclude unconfigured");

	// Single explicit vendor check still returns its row and reason when expanded.
	holt_filter_report single;
	memset(&single, 0, sizeof(single));
	snprintf(single.host, sizeof(single.host), "example.org");
	snprintf(single.canonical_url, sizeof(single.canonical_url), "https://example.org/");
	single.result_count = 1;
	single.total_count = 1;
	single.expanded = 1;
	single.results[0] = rep.results[1];
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&single, buf, sizeof(buf)), 0);
	CHECK(strstr(buf, "Unconfigured (No public API)") != NULL, "missing iboss reason on single vendor check");

	// Live probe returning UNKNOWN + non-"Unconfigured" category stays visible under Filters with heavy minus.
	rep.results[1].verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(rep.results[1].category, sizeof(rep.results[1].category), "Not Rated");
	snprintf(rep.results[1].source, sizeof(rep.results[1].source), "fortiguard-wf");
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.total_count, 2);
	rep.expanded = 0;
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&rep, buf, sizeof(buf)), 0);
	CHECK(strstr(buf, "\xE2\x9E\x96 `iBoss             ` Not Rated") != NULL, "live unrated row must stay visible");
	CHECK(strstr(buf, "Palo Alto") != NULL, "unconfigured palo row must be visible");
}

static void test_vendor_unconfigured_reasons(void) {
	char json[16384];
	CHECK_EQ(holt_filter_vendors_to_json(json, sizeof(json)), 0);
	CHECK(strstr(json, "\"count\":43") != NULL, "vendors count must be 43");
	CHECK(strstr(json, "\"configuredCount\":0") != NULL, "configuredCount must be 0");
	CHECK(strstr(json, "Needs HOLT_PALO_API_URL and HOLT_PALO_API_KEY (NGFW or Panorama XML API)") != NULL, "palo reason");
	CHECK(strstr(json, "Needs HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, HOLT_ZSCALER_CLIENT_SECRET (ZIA API)") != NULL, "zscaler reason");
	CHECK(strstr(json, "Needs HOLT_WEBSHRINKER_KEY and HOLT_WEBSHRINKER_SECRET (Webshrinker v3), or HOLT_DNSFILTER_TOKEN (guest lookup)") != NULL, "dnsfilter reason");
	CHECK(strstr(json, "Needs OpenSSL crypto in the build for the ContentKeeper sync responder") != NULL, "contentkeeper reason");
	CHECK(strstr(json, "Needs a managed tenant TenantId and UNCL serial") != NULL, "smoothwall reason");
	CHECK(strstr(json, "Needs the Gaggle guest category API to be reachable") != NULL, "gaggle reason");
	CHECK(strstr(json, "No public API or extension") != NULL, "drewcotech reason");
	CHECK(strstr(json, "No public categorization API; the extension evaluates teacher-pushed Focus Session lists") != NULL, "hapara reason");
	CHECK(strstr(json, "Needs a Prisma Access Browser tenant; the talon classifier rejects an inactive credential") != NULL, "prisma reason");
	CHECK(strstr(json, "No public categorization API; the extension evaluates teacher-pushed local lists") != NULL, "dyknow reason");
	CHECK(strstr(json, "No public categorization API; the extension posts SSO telemetry only") != NULL, "classlink reason");
	CHECK(strstr(json, "Needs a GoGuardian Admin tenant; the categories API rejects an unauthenticated request") != NULL, "gopherbuddy reason");
	CHECK(strstr(json, "No public categorization API; the extension evaluates tutor-pushed lists locally") != NULL, "impero reason");
	CHECK(strstr(json, "Needs an IMTLazarus district tenant; the endpoint needs a tenant subdomain and device code") != NULL, "imtlazarus reason");
	CHECK(strstr(json, "Needs an InterCLASS Filtering Service tenant; the endpoint rejects an unauthenticated request") != NULL, "interclass reason");
	CHECK(strstr(json, "No public categorization API; the extension filters tabs against tutor-pushed lists") != NULL, "netsupport reason");
}

static void test_category_normalization(void) {
	static const struct { const char *raw; const char *want; } cases[] = {
		{ "Sex Education", "Sex Education" },
		{ "Pornography", "Pornography" },
		{ "Other Adult Materials", "Mature" },
		{ "Nudity and Risque", "Nudity" },
		{ "Lingerie and Swimsuit", "Nudity" },
		{ "Proxy Avoidance", "Proxy & VPN" },
		{ "Peer-to-peer File Sharing", "File Sharing" },
		{ "Freeware and Software Downloads", "Technology" },
		{ "Web-based Email", "Email" },
		{ "Newsgroups and Message Boards", "Forums & Blogs" },
		{ "News and Media", "News" },
		{ "Sports Hunting and War Games", "Weapons" },
		{ "Explicit Violence", "Violence" },
		{ "Extremist Groups", "Extremism" },
		{ "Illegal or Unethical", "Illegal Activity" },
		{ "Crypto Mining", "Malware & Phishing" },
		{ "Cryptocurrency", "Finance" },
		{ "Job Search", "Business" },
		{ "Search Engines and Portals", "Search Engines" },
		{ "Child Education", "Education" },
		{ "Child Abuse", "Child Abuse" },
		{ "Artificial Intelligence Technology", "Artificial Intelligence" },
		{ "Internet Radio and TV", "Streaming Media" },
		{ "Internet Telephony", "Chat & Messaging" },
		{ "Dynamic DNS", "New & Parked Domains" },
		{ "Dynamic Content", "Technology" },
		{ "Web Analytics", "Advertising" },
		{ "Advocacy Organizations", "Government & Politics" },
		{ "General Organizations", "Business" },
		{ "Not Rated", "Uncategorized" },
		{ "Anonymizers / Proxy / VPN", "Proxy & VPN" },
		{ "Peer-to-peer / Illegal downloads", "File Sharing" },
		{ "Gaming / Entertainment", "Games" },
		{ "Violence / Weapons", "Violence" },
		{ "Health / drugs classifier group", "Drugs" },
		{ "Self-harm / Crisis content", "Self-Harm" },
		{ "Child Safety / IWF content", "Child Abuse" },
		{ "Safe-for-work Adult", "Mature" },
		{ "security.proxy", "Proxy & VPN" },
		{ "security.translators", "Proxy & VPN" },
		{ "security.shorteners", "Technology" },
		{ "education.sex", "Sex Education" },
		{ "education.music", "Education" },
		{ "education.games", "Education" },
		{ "mature.language", "Profanity" },
		{ "forums.personals", "Dating" },
		{ "forums.im", "Chat & Messaging" },
		{ "forums.email", "Email" },
		{ "forums.p2p", "File Sharing" },
		{ "forums.social_networking", "Social Media" },
		{ "kids_and_teens.chat", "Chat & Messaging" },
		{ "sports.esports", "Games" },
		{ "sports.martial_arts", "Sports" },
		{ "society.politics", "Government & Politics" },
		{ "society.crime", "Illegal Activity" },
		{ "business.real_estate", "Finance" },
		{ "computers.analytics", "Advertising" },
		{ "violence.extremism", "Extremism" },
		{ "porn.illicit", "Pornography" },
		{ "ai.generative", "Artificial Intelligence" },
		{ "Web Page Translation", "Proxy & VPN" },
		{ "Transportation", "Other" },
		{ "Agriculture", "Other" }
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const char *out[3] = {0};
		size_t n = holt_filter_normalize_category(cases[i].raw, out, 3);
		CHECK_EQ(n, 1);
		CHECK_STR(out[0], cases[i].want);
	}
	const char *multi[3] = {0};
	size_t mn = holt_filter_normalize_category("porn, , Pornography, games, news", multi, 3);
	CHECK_EQ(mn, 3);
	CHECK_STR(multi[0], "Pornography");
	CHECK_STR(multi[1], "Games");
	CHECK_STR(multi[2], "News");
}

static void test_probe_parsers(void) {
	holt_filter_result r;

	/* The HTTP vendor parsers live inside the curl guard, so their checks exist only
	 * in a build with libcurl. The parsers below the guard are plain JSON readers and
	 * are tested in every build. */
#if defined(HOLT_HAVE_CURL)
	// Blocksi
	memset(&r, 0, sizeof(r));
	const char *bs_blk = "{\"Category\":206}";
	CHECK_EQ(holt_fp_blocksi_parse_rating(bs_blk, strlen(bs_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Proxy Avoidance");
	const char *bs_unr = "{\"Category\":700}";
	CHECK_EQ(holt_fp_blocksi_parse_rating(bs_unr, strlen(bs_unr), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);

	// FortiGuard
	const char *fg_ok = "{\"status\":0,\"data\":[59]}";
	CHECK_EQ(holt_fp_fortiguard_parse_response(fg_ok, strlen(fg_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Proxy Avoidance");
	const char *fg_bad = "{\"status\":2,\"data\":[]}";
	CHECK_EQ(holt_fp_fortiguard_parse_response(fg_bad, strlen(fg_bad), &r), -1);

	// Linewize
	const char *lw_ok = "{\"verdict\":0,\"subCategory\":\"security.proxy\"}";
	CHECK_EQ(holt_fp_linewize_parse_verdict(lw_ok, strlen(lw_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Lightspeed (multiple cats[])
	const char *ls_ok = "{\"action\":\"host_lookup\",\"cats\":[9,13]}";
	CHECK_EQ(holt_fp_lightspeed_parse_reply(ls_ok, strlen(ls_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK(strstr(r.category, "Education") != NULL && strstr(r.category, "Games") != NULL, "ls multi-cat");
	const char *ls_blk = "{\"action\":\"host_lookup\",\"cats\":[9,28]}";
	CHECK_EQ(holt_fp_lightspeed_parse_reply(ls_blk, strlen(ls_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Securly broker + keyword + manifest version
	const char *sc_kw = "DENY:12:256:badterm";
	CHECK_EQ(holt_fp_securly_parse_broker(sc_kw, strlen(sc_kw), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(r.category, "badterm") != NULL, "securly keyword missing");
	const char *sc_nokw = "ALLOW:1:2:-1";
	CHECK_EQ(holt_fp_securly_parse_broker(sc_nokw, strlen(sc_nokw), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK(strstr(r.category, "-1") == NULL, "securly -1 leaked");
	char ver[32];
	const char *xml = "<u version=\"2.98.60\"/><u version=\"2.99.10\"/><u version=\"2.98.99\"/>";
	CHECK_EQ(holt_fp_securly_parse_manifest_version(xml, strlen(xml), ver, sizeof(ver)), 0);
	CHECK_STR(ver, "2.99.10");

	// Aristotle
	const char *ar_ok = "{\"block\":true,\"category\":\"Proxy\"}";
	CHECK_EQ(holt_fp_aristotle_parse_reply(ar_ok, strlen(ar_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Deledao
	const char *dl_ok = "{\"Cats\":[51]}";
	CHECK_EQ(holt_fp_deledao_parse_category(dl_ok, strlen(dl_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Senso
	const char *sn_ok = "[10085]";
	CHECK_EQ(holt_fp_senso_parse_response(sn_ok, strlen(sn_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Sophos SXL4 minimal protobuf: lookup(3) -> url_results(2) -> category(2) -> prod_cat(5)=3 (Proxy)
	const uint8_t pb_sophos[] = { 0x1A, 0x06, 0x12, 0x04, 0x12, 0x02, 0x28, 0x03 };
	CHECK_EQ(holt_fp_sophos_parse_lookup((const char *)pb_sophos, sizeof(pb_sophos), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Symantec
	const char *sy_ok = "{\"rating\":\"g\",\"categories\":[27]}";
	CHECK_EQ(holt_fp_symantec_parse_response(sy_ok, strlen(sy_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Education");

	// iBoss intrinsic allow + filtering parser
	CHECK_EQ(holt_fp_iboss_is_intrinsic_allow("gstatic.com"), 1);
	CHECK_EQ(holt_fp_iboss_is_intrinsic_allow("sub.googleapis.com"), 1);
	CHECK_EQ(holt_fp_iboss_is_intrinsic_allow("example.org"), 0);
	const char *ib_ok = "{\"blockUrl\":1,\"blockReason\":\"Proxy\"}";
	CHECK_EQ(holt_fp_iboss_parse_filtering(ib_ok, strlen(ib_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// LanSchool
	const char *ls_ns = "BLOCK &cat=32";
	CHECK_EQ(holt_fp_lanschool_parse_response(ls_ns, strlen(ls_ns), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Web Proxy");

	// GoGuardian models
	const char *gg_m = "{\"proxy_keywords\":[\"ultraviolet\",\"rammerhead\"]}";
	CHECK_EQ(holt_fp_goguardian_parse_models(gg_m, strlen(gg_m), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);

	// GoGuardian Panther categories. A non-empty list blocks and carries the category name.
	const char *gg_cat = "{\"categories\":[\"Pornography\",\"Gambling\"]}";
	CHECK_EQ(holt_fp_goguardian_parse_categories(gg_cat, strlen(gg_cat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	// An empty category list is never evidence of a clean host, so the parser fails and the
	// caller keeps looking instead of answering ALLOW.
	const char *gg_cat_empty = "{\"categories\":[]}";
	CHECK_EQ(holt_fp_goguardian_parse_categories(gg_cat_empty, strlen(gg_cat_empty), &r), -1);
	const char *gg_cat_absent = "{\"error\":\"Not Found\"}";
	CHECK_EQ(holt_fp_goguardian_parse_categories(gg_cat_absent, strlen(gg_cat_absent), &r), -1);
	CHECK_EQ(holt_fp_goguardian_parse_categories("", 0, &r), -1);

	// Palo Alto XML
	const char *pa_ok = "<response status=\"success\"><result><category>proxy-avoidance</category></result></response>";
	CHECK_EQ(holt_fp_palo_parse_response(pa_ok, strlen(pa_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	const char *pa_err = "<response status=\"error\"><msg>bad key</msg></response>";
	CHECK_EQ(holt_fp_palo_parse_response(pa_err, strlen(pa_err), &r), -1);

	// Zscaler ZIA
	const char *zs_ok = "[{\"urlClassifications\":[\"EDUCATION\"]}]";
	CHECK_EQ(holt_fp_zscaler_parse_lookup(zs_ok, strlen(zs_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	const char *zs_blk = "[{\"urlClassifications\":[\"ANONYMIZER\"]}]";
	CHECK_EQ(holt_fp_zscaler_parse_lookup(zs_blk, strlen(zs_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Webshrinker v3
	const char *ws_ok = "{\"data\":[{\"categories\":[{\"id\":\"IAB1\",\"label\":\"Education\"}]}]}";
	CHECK_EQ(holt_fp_webshrinker_parse_response(ws_ok, strlen(ws_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	const char *ws_blk = "{\"data\":[{\"categories\":[{\"id\":\"proxy\",\"label\":\"Proxy\"}]}]}";
	CHECK_EQ(holt_fp_webshrinker_parse_response(ws_blk, strlen(ws_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);

	// Hapara state
	const char *hp_lock = "{\"CurrentSessions\":[{\"ID\":\"1\",\"Type\":\"lock\"}]}";
	CHECK_EQ(holt_fp_hapara_parse_state(hp_lock, strlen(hp_lock), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	const char *hp_pause = "{\"CurrentSessions\":[{\"ID\":\"2\",\"Type\":\"pausescreen\"}]}";
	CHECK_EQ(holt_fp_hapara_parse_state(hp_pause, strlen(hp_pause), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	const char *hp_empty = "{\"CurrentSessions\":[]}";
	CHECK_EQ(holt_fp_hapara_parse_state(hp_empty, strlen(hp_empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
#endif /* HOLT_HAVE_CURL */

	// Gaggle guest category API
	const char *gg_blk = "{\"category\":\"ADULT_CONTENT\",\"rating\":\"TV_G\"}";
	CHECK_EQ(holt_fp_gaggle_parse_reply(gg_blk, strlen(gg_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult Content");
	const char *gg_ok = "{\"category\":\"OTHER\"}";
	CHECK_EQ(holt_fp_gaggle_parse_reply(gg_ok, strlen(gg_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Other");
	const char *gg_rating = "{\"rating\":\"TV_G\"}";
	CHECK_EQ(holt_fp_gaggle_parse_reply(gg_rating, strlen(gg_rating), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Tv G");
	const char *gg_empty = "{}";
	CHECK_EQ(holt_fp_gaggle_parse_reply(gg_empty, strlen(gg_empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unknown");

	// ContentKeeper sync responder
	const char *ck_ok = "{\"vlan\":0,\"cfgUpd\":1761765028,\"filterMode\":100,\"iLogging\":1,\"status\":9,\"dslCfg\":1}";
	CHECK_EQ(holt_fp_contentkeeper_parse_reply(ck_ok, strlen(ck_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "ContentKeeper");
	const char *ck_blk = "{\"pol\":\"default\",\"catDesc\":\"Adult Content (Global)\",\"redirectUrl\":\"\",\"vlan\":0,\"filterMode\":100,\"iLogging\":1,\"status\":2,\"dslCfg\":1}";
	CHECK_EQ(holt_fp_contentkeeper_parse_reply(ck_blk, strlen(ck_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult Content (Global)");
	// A host the tenant does not manage still gets blocked, by the global policy.
	const char *ck_nonmanaged = "{\"pol\":\"default\",\"catDesc\":\"Non-Managed\",\"redirectUrl\":\"\",\"vlan\":0,\"filterMode\":100,\"iLogging\":1,\"status\":2,\"dslCfg\":1}";
	CHECK_EQ(holt_fp_contentkeeper_parse_reply(ck_nonmanaged, strlen(ck_nonmanaged), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Non-Managed (Global)");
	// A reply with no category at all is the generic case.
	const char *ck_nocat = "{\"status\":2}";
	CHECK_EQ(holt_fp_contentkeeper_parse_reply(ck_nocat, strlen(ck_nocat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Non-Managed (Global)");
	const char *ck_junk = "not json at all";
	CHECK_EQ(holt_fp_contentkeeper_parse_reply(ck_junk, strlen(ck_junk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);

	// DNSFilter guest domain lookup
	const char *df_ok = "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"example.com\",\"host\":\"example.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"19\",\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_ok, strlen(df_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Engineering & Science");
	const char *df_blk = "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"pornhub.com\",\"host\":\"pornhub.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"2\",\"type\":\"categories\"}]},\"applications\":{\"data\":[{\"id\":377,\"name\":\"pornhub\",\"category\":\"BETA\"}]}}}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_blk, strlen(df_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult Content");
	// A host in several categories lists all of them.
	const char *df_multi = "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"github.com\",\"host\":\"github.com\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"6\",\"type\":\"categories\"},{\"id\":\"19\",\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_multi, strlen(df_multi), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Automotive, Engineering & Science");
	// A host the filter does not classify gets a negative id, which is not a block.
	const char *df_unknown = "{\"data\":{\"id\":\"\",\"type\":\"domains\",\"attributes\":{\"name\":\"nope.example\",\"host\":\"nope.example\"},\"relationships\":{\"categories\":{\"data\":[{\"id\":\"-2\",\"type\":\"categories\"}]},\"applications\":{\"data\":[]}}}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_unknown, strlen(df_unknown), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Category -2");
	// An empty category list means the host is not in any allow list.
	const char *df_none = "{\"data\":{\"relationships\":{\"categories\":{\"data\":[]}}}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_none, strlen(df_none), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Uncategorized");
	// A reply with no categories at all cannot be read.
	const char *df_nocat = "{\"data\":{}}";
	CHECK_EQ(holt_fp_dnsfilter_parse_lookup(df_nocat, strlen(df_nocat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");

	// LoiLo fallback categorization. "can" is the block signal, so false means blocked.
	const char *lo_ok = "{\"url\":\"https://github.com/\",\"can\":true,\"source\":\"Categories\",\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Information Tech\"]}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_ok, strlen(lo_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Information Tech");
	const char *lo_blk = "{\"url\":\"https://pornhub.com/\",\"can\":false,\"source\":\"Categories\",\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Adult\"]}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_blk, strlen(lo_blk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult");
	// A block with no category of its own is still a block.
	const char *lo_uncat = "{\"url\":\"https://example.com/\",\"can\":false,\"source\":\"Categories\",\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Uncategorized\"]}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_uncat, strlen(lo_uncat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Uncategorized");
	// A judgement that had not finished carries no verdict.
	const char *lo_pending = "{\"url\":\"https://reddit.com/\",\"can\":false,\"categorizing\":true}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_pending, strlen(lo_pending), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Categorizing");
	// An allow with no categories array still reads as an allow.
	const char *lo_nocat = "{\"url\":\"https://example.com/\",\"can\":true}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_nocat, strlen(lo_nocat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Uncategorized");
	// A reply with no "can" field cannot be read.
	const char *lo_nocan = "{\"url\":\"https://example.com/\",\"categories\":[\"Adult\"]}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_nocan, strlen(lo_nocan), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");
	// Several categories are joined.
	const char *lo_multi = "{\"url\":\"https://example.com/\",\"can\":true,\"categorizing\":false,\"categories\":[\"Adult\",\"Social Network\"]}";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_multi, strlen(lo_multi), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Adult, Social Network");
	const char *lo_junk = "not json at all";
	CHECK_EQ(holt_fp_loilo_parse_reply(lo_junk, strlen(lo_junk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
}

static void test_crypto_containers(void) {
	// Standard base64 round trip, including the '=' padding cases.
	const char *b64_in = "example.com";
	char b64_out[128];
	int enc_len = holt_b64_encode((const uint8_t *)b64_in, strlen(b64_in), b64_out, sizeof(b64_out));
	CHECK(enc_len > 0, "b64 encode failed");
	CHECK_STR(b64_out, "ZXhhbXBsZS5jb20=");

	uint8_t raw[64];
	int dec_len = holt_b64_decode("ZXhhbXBsZS5jb20=", 16, raw, sizeof(raw));
	CHECK_EQ(dec_len, 11);
	CHECK(memcmp(raw, b64_in, 11) == 0, "b64 decode mismatch");

	// Every byte value must survive the round trip.
	uint8_t all_bytes[256];
	for (int i = 0; i < 256; i++) all_bytes[i] = (uint8_t)i;
	char all_b64[512];
	int all_len = holt_b64_encode(all_bytes, sizeof(all_bytes), all_b64, sizeof(all_b64));
	CHECK_EQ(all_len, 344);
	uint8_t all_back[256];
	int all_dec = holt_b64_decode(all_b64, (size_t)all_len, all_back, sizeof(all_back));
	CHECK_EQ(all_dec, 256);
	CHECK(memcmp(all_bytes, all_back, 256) == 0, "b64 round trip lost bytes");

#if defined(HOLT_HAVE_OPENSSL_CRYPTO)
	// The ContentKeeper container derives its key with OpenSSL's EVP_BytesToKey, which
	// starts from an empty digest. A round trip catches a wrong first-round digest.
	const char *plain = "<a>test@test.com</a><i>1</i><os>1</os><c>example.com</c>";
	char container[1024];
	CHECK_EQ(holt_fp_ck_encrypt_container(plain, container, sizeof(container)), 0);
	CHECK(strncmp(container, "U2FsdGVkX1", 10) == 0, "container must use the Salted__ prefix");

	char decrypted[1024];
	CHECK_EQ(holt_fp_ck_decrypt_container(container, decrypted, sizeof(decrypted)), 0);
	CHECK_STR(decrypted, plain);

	// Decoding something that is not a container must fail rather than return garbage.
	CHECK_EQ(holt_fp_ck_decrypt_container("not-a-container", decrypted, sizeof(decrypted)), -1);
#endif
}

static void test_block_detect(void) {
	char label[128] = { 0 };

	// A vendor's own block page is direct evidence of a block.
	CHECK_EQ(holt_block_detect_classify_url("goguardian",
	                                         "https://blocked.goguardian.com/blocked.html",
	                                         label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);
	CHECK_STR(label, "Blocked by GoGuardian");

	// A subdomain of the block page host also counts.
	CHECK_EQ(holt_block_detect_classify_url("goguardian",
	                                         "https://sub.blocked.goguardian.com/x",
	                                         label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);

	// An unrelated host is not a block page.
	CHECK_EQ(holt_block_detect_classify_url("goguardian", "https://example.com/",
	                                         label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// A host that merely contains the block host as a substring is not a match.
	CHECK_EQ(holt_block_detect_classify_url("goguardian", "https://notblocked.goguardian.com/",
	                                         label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// Block markers from the Civil corpus.
	const char *gg_block = "<html><body><h1>Page Blocked by School Admin</h1>"
	                       "<p>All attempts are logged.</p></body></html>";
	CHECK_EQ(holt_block_detect_classify("goguardian", gg_block, strlen(gg_block),
	                                    label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);
	CHECK_STR(label, "Blocked by GoGuardian");

	// A marker from a different vendor does not block this one.
	CHECK_EQ(holt_block_detect_classify("securly", gg_block, strlen(gg_block),
	                                    label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// A clean page is clean.
	const char *clean = "<html><body><h1>Welcome</h1></body></html>";
	CHECK_EQ(holt_block_detect_classify("goguardian", clean, strlen(clean),
	                                    label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// A bot wall with no block text is a challenge, never a block and never clean.
	const char *captcha = "<html><body><div class=\"g-recaptcha\"></div></body></html>";
	CHECK_EQ(holt_block_detect_classify("goguardian", captcha, strlen(captcha),
	                                    label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CHALLENGE);
	CHECK_STR(label, "Challenge page");

	// A vendor's own block text outranks a bot wall on the same page: text the
	// vendor wrote about its policy is stronger evidence than a third-party
	// widget that happens to sit beside it.
	const char *captcha_with_marker =
		"<html><body><h1>Page Blocked by School Admin</h1>"
		"<div class=\"g-recaptcha\"></div></body></html>";
	CHECK_EQ(holt_block_detect_classify("goguardian", captcha_with_marker,
	                                    strlen(captcha_with_marker), label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);
	CHECK_STR(label, "Blocked by GoGuardian");

	// Prose that merely mentions captcha is not a bot wall. A district help page
	// saying so must not be reported as a challenge.
	const char *captcha_prose =
		"<html><body><p>If you see a captcha, contact IT.</p></body></html>";
	CHECK_EQ(holt_block_detect_classify("goguardian", captcha_prose,
	                                    strlen(captcha_prose), label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// A fetch error is never clean.
	CHECK_EQ(holt_block_detect_inspect("goguardian", "https://example.com/", NULL, 0,
	                                    "timeout", label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CHALLENGE);
	CHECK(strstr(label, "Probe error") != NULL, "fetch error label");

	// The combined inspection reads a block page before the body.
	CHECK_EQ(holt_block_detect_inspect("goguardian",
	                                    "https://blocked.goguardian.com/blocked.html",
	                                    clean, strlen(clean), NULL, label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);

	// Every vendor in the corpus is present.
	CHECK(holt_block_detect_vendor_count() >= 22, "vendor corpus size");
	CHECK(strcmp(holt_block_detect_vendor_slug(0), "goguardian") == 0, "first vendor");
	CHECK(holt_block_detect_vendor_slug(9999) == NULL, "out of range vendor");
}

static void test_block_detect_civil_corpus(void) {
	// Every block marker in Civil's misc/filterProbe/probeData.json, one case each.
	// A body that also carried a bot wall must still read as a block, so each
	// case is wrapped with a recaptcha widget, which proves the ordering holds
	// for real corpus text instead of one hand-picked marker.
	struct {
		const char *slug;
		const char *marker;
	} cases[] = {
		{ "aristotle", "The website you are attempting to reach has been blocked" },
		{ "aristotle", "cannot be reached while a block-by-default policy is in place" },
		{ "aristotle", "Internet browsing is currently restricted." },
		{ "blocksi", "Blocksi | Access Denied" },
		{ "blocksi", "Blocked by Youtube Keyword Filter" },
		{ "blocksi", "Blocked by Blocksi web chat policy" },
		{ "blocksi", "blocked by the school\xe2\x80\x99s keyword filter list" },
		{ "blocksi", "Access blocked due to general access time restrictions" },
		{ "blocksi", "Access blocked due to bedtime restrictions" },
		{ "cisco", "This site is blocked due to content filtering." },
		{ "cisco", "This site was blocked due to the following categories:" },
		{ "cisco", "Block Page ID" },
		{ "cisco", "This site is blocked due to a security threat." },
		{ "cisco", "SECURITY THREAT DETECTED AND BLOCKED" },
		{ "cisco", "has been blocked to prevent an attack on" },
		{ "contentkeeper", "ContentKeeper Content Filtering" },
		{ "fortiguard", "Web Page Blocked!" },
		{ "fortiguard", "administrator has blocked this category" },
		{ "fortiguard", "has been configured to block unknown urls" },
		{ "fortiguard", "the FortiGuard url rating service is inaccessible" },
		{ "goguardian", "Page Blocked by School Admin" },
		{ "goguardian", "This page has been blocked by your school" },
		{ "goguardian", "Page blocked by your school" },
		{ "goguardian", "All attempts are logged." },
		{ "hapara", "Hapara Highlights Extension - Blocked" },
		{ "hapara", "Are you in the right place for learning?" },
		{ "hapara", "There may be a better site to visit for now." },
		{ "hapara", "Your browsing is guided by" },
		{ "hapara", "This page contains blocked content" },
		{ "iboss", "Page Restricted" },
		{ "iboss", "Access to the requested site has been restricted." },
		{ "iboss", "Group Number:" },
		{ "impero", "ask your teacher to whitelist the site" },
		{ "imtlazarus", "Tiempo de internet excedido" },
		{ "imtlazarus", "L\xc3\xadmite horario excedido" },
		{ "interclass", "\xe3\x83\x9a\xe3\x83\xbc\xe3\x82\xb8\xe3\x81\x8c\xe3\x83\x96\xe3\x83\xad\xe3\x83\x83\xe3\x82\xaf\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xa6\xe3\x81\x84\xe3\x81\xbe\xe3\x81\x99" },
		{ "interclass", "\xe3\x81\x93\xe3\x81\xaeWeb\xe3\x82\xb5\xe3\x82\xa4\xe3\x83\x88\xe3\x81\xb8\xe3\x81\xae\xe3\x82\xa2\xe3\x82\xaf\xe3\x82\xbb\xe3\x82\xb9\xe3\x81\xaf\xe5\x88\xb6\xe9\x99\x90\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xa6\xe3\x81\x84\xe3\x81\xbe\xe3\x81\x99\xe3\x80\x82" },
		{ "interclass", "\xe5\x88\xa9\xe7\x94\xa8\xe6\x99\x82\xe9\x96\x93\xe3\x81\x8c\xe5\x88\xb6\xe9\x99\x90\xe3\x81\xab\xe9\x81\x94\xe3\x81\x97\xe3\x81\xbe\xe3\x81\x97\xe3\x81\x9f\xe3\x80\x82" },
		{ "lanschool", "The requested website is blocked." },
		{ "lanschool", "All websites are currently blocked." },
		{ "lanschool", "Browse by IP Address is blocked" },
		{ "lightspeed", "Lightspeed Systems - DNS Cloud Filter" },
		{ "lightspeed", "your teacher has blocked this website for now" },
		{ "lightspeed", "Your access to the internet has been suspended for" },
		{ "lightspeed", "minutes for repeatedly attempting to visit blocked websites" },
		{ "lightspeed", "it is on a custom block list" },
		{ "lightspeed", "Internet access has been disabled on this device" },
		{ "linewize", "has been blocked by your school" },
		{ "linewize", "The Linewize Team" },
		{ "linewize", "terrorist content identified through CTIRU safeguards" },
		{ "linewize", "indecent images of children as identified by the Internet Watch Foundation" },
		{ "loilo", "Web\xe3\x83\x95\xe3\x82\xa3\xe3\x83\xab\xe3\x82\xbf\xe3\x81\xab\xe3\x82\x88\xe3\x82\x8a\xe3\x83\x96\xe3\x83\xad\xe3\x83\x83\xe3\x82\xaf\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xbe\xe3\x81\x97\xe3\x81\x9f" },
		{ "mobileguardian", "Request access to this site" },
		{ "mobileguardian", "due to the device not having an internet connection" },
		{ "netsupport", "Click Internet button for a list of approved web sites" },
		{ "securly", "Looks like this page isn't allowed" },
		{ "securly", "for explanation of blocking details" },
		{ "securly", "Blocked by Category" },
		{ "securly", "Site is in policy Block List" },
		{ "securly", "Show more information about the blocked site" },
		{ "securly", "This site has been blocked by a teacher" },
		{ "securly", "This site has been blocked by the administrator" },
		{ "securly", "This site is not available during site lock" },
		{ "securly", "This content has been blocked by your administrator" },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		char label[128] = { 0 };
		/* The widget goes in every body so a block marker can never be demoted
		 * to a challenge by a bot wall sitting beside it. */
		char body[1024];
		int n = snprintf(body, sizeof(body),
		                 "<html><body>%s<div class=\"g-recaptcha\"></div></body></html>",
		                 cases[i].marker);
		CHECK(n > 0 && (size_t)n < sizeof(body), "corpus body %zu fits", i);
		CHECK_EQ(holt_block_detect_classify(cases[i].slug, body, (size_t)n,
		                                    label, sizeof(label)),
		         HOLT_BLOCK_DETECT_BLOCK);
	}

	// A vendor's marker does not make a different vendor's page a block.
	char label[128] = { 0 };
	const char *ck = "ContentKeeper Content Filtering";
	CHECK_EQ(holt_block_detect_classify("goguardian", ck, strlen(ck), label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// With no vendor named, any vendor's marker counts.
	CHECK_EQ(holt_block_detect_classify(NULL, ck, strlen(ck), label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);

	// Extension block pages. A real URL is chrome-extension://<id>/<path>, so
	// the table's file has to match the tail of the path rather than the bytes
	// right after the scheme. Both a subpath entry and a bare filename entry
	// are covered, and any extension id is accepted.
	CHECK_EQ(holt_block_detect_classify_url(
	             "goguardian", "chrome-extension://abcdefghijklmnop/x3/x3-block.html",
	             label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);
	CHECK_EQ(holt_block_detect_classify_url(
	             "aristotle", "chrome-extension://abcdefghijklmnop/blocked.html",
	             label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);

	// A locale folder before the filename still matches.
	CHECK_EQ(holt_block_detect_classify_url(
	             "aristotle", "chrome-extension://abcdefghijklmnop/en_US/blocked.html",
	             label, sizeof(label)),
	         HOLT_BLOCK_DETECT_BLOCK);

	// A different extension page under the same id is not this vendor's block.
	CHECK_EQ(holt_block_detect_classify_url(
	             "goguardian", "chrome-extension://abcdefghijklmnop/other.html",
	             label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// An ordinary web URL must not match an extension entry.
	CHECK_EQ(holt_block_detect_classify_url(
	             "goguardian", "https://example.org/x3/x3-block.html",
	             label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);

	// A vendor with no markers and no pages reports clean, not a crash.
	CHECK_EQ(holt_block_detect_classify("gopherbuddy", "<html><body>hi</body></html>",
	                                    strlen("<html><body>hi</body></html>"),
	                                    label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);
	CHECK_EQ(holt_block_detect_classify_url("gopherbuddy", "https://example.org/",
	                                        label, sizeof(label)),
	         HOLT_BLOCK_DETECT_CLEAN);
}

int main(void) {
	RUN_CASE(test_vendors_and_canonicalize);
	RUN_CASE(test_check_cache_ext_and_bulk);
	RUN_CASE(test_dns_wire_and_probes);
	RUN_CASE(test_singleflight_coalescing);
	RUN_CASE(test_ratelimit);
	RUN_CASE(test_discord_truncation_and_reasons);
	RUN_CASE(test_vendor_unconfigured_reasons);
	RUN_CASE(test_category_normalization);
	RUN_CASE(test_probe_parsers);
	RUN_CASE(test_crypto_containers);
	RUN_CASE(test_block_detect);
	RUN_CASE(test_block_detect_civil_corpus);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
