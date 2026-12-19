/*
 * tests/c/test_filter_check.c - unit and HTTP route tests for Holt's Solar-aligned 22-vendor
 * web filter check framework, L1/L2 caches, bounded parallel probes, DNS wire-protocol probes,
 * Solar Discord embed JSON formatters, extension bridge, admin routes, and bulkcheck pagination.
 */
#include "holt/filter_check.h"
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
	CHECK_EQ(n, 28);
	CHECK(holt_filter_find_vendor("blocksi") != NULL, "blocksi missing");
	CHECK(holt_filter_find_vendor("aristotlek12") != NULL, "aristotlek12 missing");
	CHECK(holt_filter_find_vendor("drewcotech-horizon") != NULL, "drewcotech-horizon missing");
	CHECK(holt_filter_find_vendor("zscaler") != NULL, "zscaler missing");
	CHECK(holt_filter_find_vendor("symantec") != NULL, "symantec missing");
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
	CHECK_EQ(rep.total_count, 28);
	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.cached, 0);
	CHECK_EQ(rep.max_role_score, 189 + 159 + 97 + 70 + 26 + 18 + 30 + 40 + 25 + 20 + 20 + 20);
	CHECK_EQ(rep.role_score, 159 + 97 + 70 + 26 + 18 + 30 + 40 + 25 + 20 + 20 + 20);
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN);
	CHECK_EQ(atomic_load(&pst.calls), 28);
	int gets_after_miss = fr.get_calls;
	// Batched L2 Redis lookup collapses 22 GETs into 1 bundle GET (and 22 SETs into 1 bundle SET).
	CHECK_EQ(gets_after_miss, 1);
	CHECK_EQ(fr.set_calls, 1);

	// 2. Second check hits L1 cache directly (zero probe calls AND zero Redis GETs)
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 1);
	CHECK_EQ(atomic_load(&pst.calls), 28);
	CHECK_EQ(fr.get_calls, gets_after_miss);

	// 3. Clearing L1 falls back to L2 Redis bundle (1 GET) and re-warms L1
	holt_filter_l1_clear(eng);
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.cached, 1);
	CHECK_EQ(atomic_load(&pst.calls), 28);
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
	CHECK_EQ(atomic_load(&pst.calls), 56);

	// 6. Parallel mode evaluates all 22 uncached vendors cleanly
	holt_filter_set_parallel(eng, 1);
	pst.sleep_us = 1000;
	holt_filter_req par_req = { .url = "parallel.test", .vendor_slug = "all", .nocache = 1 };
	CHECK_EQ(holt_filter_check(eng, &par_req, &rep), 0);
	CHECK_EQ(rep.total_count, 28);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(atomic_load(&pst.calls), 84);
	pst.sleep_us = 0;
	holt_filter_set_parallel(eng, 0);

	// 7. WARN errors are never cached in L1 or L2
	int sets_before_warn = fr.set_calls;
	holt_filter_req warn_req = { .url = "warn.test", .vendor_slug = "smoothwall", .nocache = 0 };
	CHECK_EQ(holt_filter_check(eng, &warn_req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_WARN);
	CHECK_EQ(fr.set_calls, sets_before_warn);
	CHECK_EQ(holt_filter_check(eng, &warn_req, &rep), 0);
	CHECK_EQ(rep.cached, 0);
	CHECK_EQ(atomic_load(&pst.calls), 86);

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
	CHECK(strstr(embed, "Cached \xC2\xB7 Filters use default settings \xC2\xB7 1/28 blocked") != NULL,
	      "missing cached footer");

	CHECK_EQ(holt_filter_bulk_to_discord_embed_json(bulk, "987654321", embed, sizeof(embed)), 0);
	CHECK(strstr(embed, "\"author\":{\"name\":\"Holt Bulk Check\"}") != NULL, "missing bulk author");
	CHECK(strstr(embed, "\"title\":\"https://example.org/\"") != NULL, "bad bulk title");
	CHECK(strstr(embed, "Cached \xC2\xB7 Filters use default settings \xC2\xB7 1/28 blocked \xC2\xB7 Page 1/2") != NULL,
	      "missing bulk p1 footer");
	CHECK(strstr(embed, "\"custom_id\":\"bp:987654321\"") != NULL, "missing bp button");
	CHECK(strstr(embed, "\"custom_id\":\"bn:987654321\"") != NULL, "missing bn button");
	CHECK(strstr(embed, "\"custom_id\":\"bn:987654321\",\"emoji\":{\"name\":\"\xE2\x9E\xA1\xEF\xB8\x8F\"},\"disabled\":false") != NULL,
	      "bn must be enabled on page 1");

	CHECK_EQ(holt_filter_bulk_check(eng, "example.org,iana.org", 2, 1, 0, 0, 0, bulk), 0);
	CHECK_STR(bulk->items[0].host, "iana.org");
	CHECK_EQ(holt_filter_bulk_to_discord_embed_json(bulk, "987654321", embed, sizeof(embed)), 0);
	CHECK(strstr(embed, "Filters use default settings \xC2\xB7 0/28 blocked \xC2\xB7 Page 2/2") != NULL,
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
	CHECK(strstr((const char *)hresp.body, "\"configuredCount\":28") != NULL, "missing configuredCount");
	CHECK(strstr((const char *)hresp.body, "\"configured\":true") != NULL, "missing configured field");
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
	CHECK(strstr((const char *)hresp.body, "\"elapsedMs\":") != NULL, "missing elapsedMs");
	holt_http_resp_free(&hresp);

	const char *dbody = "{\"url\":\"warn.test\",\"vendor\":\"smoothwall\",\"format\":\"discord\"}";
	hreq.body = (const uint8_t *)dbody;
	hreq.body_len = strlen(dbody);
	holt_http_resp_init(&hresp);
	CHECK_EQ(holt_on_http(h, &hreq, &hresp), 1);
	CHECK_EQ(hresp.status, 200);
	CHECK(strstr((const char *)hresp.body, "\xE2\x9A\xA0\xEF\xB8\x8F `Smoothwall        `") != NULL, "missing aligned warn row");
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
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_WARN);

	dctx.mode = "timeout";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_WARN);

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
		CHECK_EQ(args[i].rep.total_count, 28);
	}
	// All 6 concurrent threads must coalesce into a single 22-vendor probe round (not 132).
	CHECK_EQ(atomic_load(&pst.calls), 28);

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
	CHECK(resp_has_header(&hresp, "Access-Control-Allow-Origin: *"), "missing CORS on 429");
	CHECK(strstr((const char *)hresp.body, "rate limit exceeded") != NULL, "bad 429 body");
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
	CHECK(strstr(buf, "Unconfigured") == NULL, "all embed must hide unconfigured rows");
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
	CHECK(strstr(buf, "Unconfigured (Needs org key)") != NULL, "missing iboss reason on single vendor check");

	// Live probe returning UNKNOWN + non-"Unconfigured" category stays visible under Filters with heavy minus.
	rep.results[1].verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(rep.results[1].category, sizeof(rep.results[1].category), "Not Rated");
	snprintf(rep.results[1].source, sizeof(rep.results[1].source), "fortiguard-wf");
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.total_count, 2);
	rep.expanded = 0;
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&rep, buf, sizeof(buf)), 0);
	CHECK(strstr(buf, "\xE2\x9E\x96 `iBoss             ` Not Rated") != NULL, "live unrated row must stay visible");
	CHECK(strstr(buf, "Palo Alto") == NULL, "unconfigured palo row must stay hidden");
}

int main(void) {
	RUN_CASE(test_vendors_and_canonicalize);
	RUN_CASE(test_check_cache_ext_and_bulk);
	RUN_CASE(test_dns_wire_and_probes);
	RUN_CASE(test_singleflight_coalescing);
	RUN_CASE(test_ratelimit);
	RUN_CASE(test_discord_truncation_and_reasons);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
