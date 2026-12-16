/*
 * tests/c/test_byod_route.c - unit tests for native C11 BYOD domain routing
 * (HMGET linkroute:v1 __ready, 30s fresh / 24h stale cache, pub/sub unsubscribe, sites_mask).
 */
#include "holt/holt.h"
#include "test.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct fake_redis {
	int down;
	int ready;
	int hmget_calls;
	int unsubscribed;
	char keys[16][128];
	char vals[16][64];
	size_t count;
	hw_redis_pubsub_cb sub_cb;
	void *sub_ud;
} fake_redis;

static void fake_redis_set_route(fake_redis *r, const char *domain, const char *site) {
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->keys[i], domain) == 0) {
			snprintf(r->vals[i], sizeof(r->vals[i]), "%s", site);
			return;
		}
	}
	snprintf(r->keys[r->count], sizeof(r->keys[0]), "%s", domain);
	snprintf(r->vals[r->count], sizeof(r->vals[0]), "%s", site);
	r->count++;
}

static int fake_hmget(void *impl, const char *key, const char *const *fields, size_t field_count,
                      char **vals_out, size_t *lens_out) {
	fake_redis *r = (fake_redis *)impl;
	(void)key;
	r->hmget_calls++;
	if (r->down) return -1;

	for (size_t i = 0; i < field_count; i++) {
		vals_out[i] = NULL;
		if (lens_out) lens_out[i] = 0;
		if (strcmp(fields[i], "__ready") == 0) {
			if (r->ready) {
				vals_out[i] = strdup("1765000000");
				if (lens_out) lens_out[i] = strlen(vals_out[i]);
			}
			continue;
		}
		for (size_t j = 0; j < r->count; j++) {
			if (strcmp(fields[i], r->keys[j]) == 0) {
				vals_out[i] = strdup(r->vals[j]);
				if (lens_out) lens_out[i] = strlen(vals_out[i]);
				break;
			}
		}
	}
	return 0;
}

static int fake_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	(void)impl;
	(void)key;
	*val_out = NULL;
	if (len_out) *len_out = 0;
	return 0;
}

static int fake_subscribe(void *impl, const char *channel, hw_redis_pubsub_cb cb, void *ud,
                          void **sub_out) {
	fake_redis *r = (fake_redis *)impl;
	(void)channel;
	r->sub_cb = cb;
	r->sub_ud = ud;
	if (sub_out) *sub_out = (void *)0x1;
	return 0;
}

static void fake_unsubscribe(void *impl, void *sub) {
	fake_redis *r = (fake_redis *)impl;
	(void)sub;
	r->sub_cb = NULL;
	r->sub_ud = NULL;
	r->unsubscribed = 1;
}

static const hw_redis_ops FAKE_REDIS_OPS = {
	.hmget = fake_hmget,
	.get = fake_get,
	.set = NULL,
	.del = NULL,
	.publish = NULL,
	.subscribe = fake_subscribe,
	.unsubscribe = fake_unsubscribe,
	.destroy = NULL,
};

static uint64_t g_clock_ms = 1000000u;

static uint64_t fake_clock(void *ud) {
	(void)ud;
	return g_clock_ms;
}

static void test_normalize_host_and_sni(void) {
	char out[HOLT_MAX_DOMAIN_LEN + 1];
	CHECK_EQ(holt_normalize_host("WWW.Example.COM:443", out, sizeof(out)), 0);
	CHECK_STR(out, "example.com");

	CHECK_EQ(holt_normalize_host("play.krunk.io.", out, sizeof(out)), 0);
	CHECK_STR(out, "play.krunk.io");

	// SNI preserves www. and rejects :port, underscores, and all-numeric TLDs.
	CHECK_EQ(holt_normalize_sni("WWW.Example.COM.", out, sizeof(out)), 0);
	CHECK_STR(out, "www.example.com");
	CHECK_EQ(holt_normalize_sni("example.com:443", out, sizeof(out)), -1);
	CHECK_EQ(holt_normalize_sni("bad_host.example.com", out, sizeof(out)), -1);
	CHECK_EQ(holt_normalize_sni("1.2.3.4.5", out, sizeof(out)), -1);
	CHECK_EQ(holt_normalize_sni("-bad.example.com", out, sizeof(out)), -1);

	CHECK_EQ(holt_normalize_host("[::1]:443", out, sizeof(out)), -1);
	CHECK_EQ(holt_normalize_host("bad..example.com", out, sizeof(out)), -1);
	CHECK_EQ(holt_normalize_host("", out, sizeof(out)), -1);
}

static void test_suffix_lookup_sites_mask_and_pubsub(void) {
	fake_redis fr;
	memset(&fr, 0, sizeof(fr));
	fr.ready = 1;
	fake_redis_set_route(&fr, "example.com", "fracital");
	fake_redis_set_route(&fr, "sub.example.com", "stomp");
	fake_redis_set_route(&fr, "krunk.custom", "krunk");
	fake_redis_set_route(&fr, "holy.custom", "holy");
	fake_redis_set_route(&fr, "abs.custom", "abstract");
	fake_redis_set_route(&fr, "play.splash.example", "splash");

	hw_redis_client *rc = hw_redis_client_wrap(&fr, &FAKE_REDIS_OPS, 0);
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = rc,
		.pg = NULL,
		.now_ms = fake_clock,
		.wall_sec = NULL,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	CHECK_EQ(holt_byod_resolve(h, "deep.sub.example.com"), HOLT_SITE_STOMP);
	CHECK_EQ(holt_byod_resolve(h, "other.example.com"), HOLT_SITE_FRACITAL);
	CHECK_EQ(holt_byod_resolve(h, "WWW.KRUNK.CUSTOM:443"), HOLT_SITE_KRUNK);
	CHECK_EQ(holt_byod_resolve(h, "holy.custom"), HOLT_SITE_HOLY);
	CHECK_EQ(holt_byod_resolve(h, "abs.custom"), HOLT_SITE_ABSTRACT);
	CHECK_EQ(holt_byod_resolve(h, "play.splash.example"), HOLT_SITE_SPLASH);
	CHECK_STR(holt_byod_site_name(HOLT_SITE_SPLASH), "splash");
	CHECK_EQ(holt_byod_resolve(h, "unregistered.invalid"), HOLT_SITE_HOLYWISP);

	// Fresh cache hit within 30s must not touch Redis again.
	int calls_before = fr.hmget_calls;
	g_clock_ms += 15000u;
	CHECK_EQ(holt_byod_resolve(h, "krunk.custom"), HOLT_SITE_KRUNK);
	CHECK_EQ(fr.hmget_calls, calls_before);

	// Pub/sub invalidation expires fresh entry while preserving stale fallback.
	fake_redis_set_route(&fr, "krunk.custom", "holy");
	CHECK(fr.sub_cb != NULL, "pub/sub callback not registered");
	fr.sub_cb("linkroute:invalidate", "krunk.custom", strlen("krunk.custom"), fr.sub_ud);
	CHECK_EQ(holt_byod_resolve(h, "krunk.custom"), HOLT_SITE_HOLY);
	CHECK_EQ(fr.hmget_calls, calls_before + 1);

	holt_free(h);
	CHECK_EQ(fr.unsubscribed, 1);
	hw_redis_client_free(rc);
}

static void test_stale_fallback_survives_invalidation(void) {
	fake_redis fr;
	memset(&fr, 0, sizeof(fr));
	fr.ready = 1;
	fake_redis_set_route(&fr, "sticky.example", "fracital");

	hw_redis_client *rc = hw_redis_client_wrap(&fr, &FAKE_REDIS_OPS, 0);
	hw_app_ctx app = {
		.abi_version = HOLT_ABI_VERSION,
		.redis = rc,
		.pg = NULL,
		.now_ms = fake_clock,
		.wall_sec = NULL,
		.clock_ud = NULL,
	};
	holt_config cfg;
	holt_config_defaults(&cfg);

	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");

	CHECK_EQ(holt_byod_resolve(h, "sticky.example"), HOLT_SITE_FRACITAL);

	// Invalidate while Redis is down: stale copy (24h) must still answer!
	holt_byod_invalidate(h, "sticky.example");
	fr.down = 1;
	CHECK_EQ(holt_byod_resolve(h, "sticky.example"), HOLT_SITE_FRACITAL);

	// Uncached domain during Redis outage gets unavailable_site (abstract) without hammering Redis.
	int calls_at_outage = fr.hmget_calls;
	CHECK_EQ(holt_byod_resolve(h, "brandnew.example"), HOLT_SITE_ABSTRACT);
	CHECK_EQ(fr.hmget_calls, calls_at_outage);

	holt_free(h);
	hw_redis_client_free(rc);
}

int main(void) {
	RUN_CASE(test_normalize_host_and_sni);
	RUN_CASE(test_suffix_lookup_sites_mask_and_pubsub);
	RUN_CASE(test_stale_fallback_survives_invalidation);
	CHECK(g_checks > 0, "no checks ran");
	return 0;
}
