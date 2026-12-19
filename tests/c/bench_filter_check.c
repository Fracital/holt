/*
 * tests/c/bench_filter_check.c - C11 microbenchmark for Holt's filter checking engine.
 *
 * Reports /proc/loadavg alongside ops/sec and ns/op for:
 *   - L1 cache hit (22-vendor holt_filter_check)
 *   - Uncached 22-vendor check (sequential and parallel)
 *   - Bulkcheck pagination (4 URLs, pageSize=2)
 *   - JSON report serialization (holt_filter_report_to_json)
 *   - Solar Discord embed JSON serialization (single and bulk)
 */
#include "holt/filter_check.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t bench_now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void print_loadavg(void) {
	FILE *fp = fopen("/proc/loadavg", "r");
	if (!fp) return;
	char buf[128] = {0};
	if (fgets(buf, sizeof(buf), fp)) {
		size_t len = strlen(buf);
		while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
		printf("loadavg: %s\n", buf);
	}
	fclose(fp);
}

static int bench_probe_check(void *ud, const holt_filter_vendor_info *info,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)canonical_url;
	(void)host;
	if (info->id == HOLT_FV_GOGUARDIAN || info->id == HOLT_FV_CISCO) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Information Technology");
	}
	return 0;
}

static void report_bench(const char *name, size_t iters, uint64_t elapsed_ns) {
	double secs = (double)elapsed_ns / 1e9;
	double ops_s = secs > 0.0 ? ((double)iters / secs) : 0.0;
	double ns_op = iters > 0 ? ((double)elapsed_ns / (double)iters) : 0.0;
	printf("%-36s %10zu iters  %12.0f ops/s  %9.1f ns/op\n", name, iters, ops_s, ns_op);
}

int main(void) {
	print_loadavg();

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	if (!h) return 1;

	holt_filter_engine *eng = holt_get_filter_engine(h);
	holt_filter_provider_ops pops = { .name = "bench", .check = bench_probe_check };
	if (holt_filter_register_provider(eng, "*", &pops, NULL) != 0) {
		holt_free(h);
		return 1;
	}

	holt_filter_report rep;
	holt_filter_req cached_req = { .url = "example.org", .vendor_slug = "all", .nocache = 0, .showms = 1, .expanded = 1 };
	holt_filter_req uncached_req = { .url = "example.org", .vendor_slug = "all", .nocache = 1, .showms = 0, .expanded = 0 };

	// Warm L1 cache
	if (holt_filter_check(eng, &cached_req, &rep) != 0) {
		holt_free(h);
		return 1;
	}

	volatile size_t sink = 0;

	// 1. L1 cache hit (22 vendors)
	const size_t n_l1 = 200000;
	for (size_t i = 0; i < 1000; i++) (void)holt_filter_check(eng, &cached_req, &rep);
	uint64_t t0 = bench_now_ns();
	for (size_t i = 0; i < n_l1; i++) {
		if (holt_filter_check(eng, &cached_req, &rep) == 0) sink += rep.blocked_count;
	}
	report_bench("l1_hit_22_vendors", n_l1, bench_now_ns() - t0);

	// 2. Uncached 22-vendor check (sequential)
	const size_t n_unc = 50000;
	holt_filter_set_parallel(eng, 0);
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_unc; i++) {
		if (holt_filter_check(eng, &uncached_req, &rep) == 0) sink += rep.blocked_count;
	}
	report_bench("uncached_22_vendors_seq", n_unc, bench_now_ns() - t0);

	// 3. Uncached 22-vendor check (parallel)
	const size_t n_par = 1000;
	holt_filter_set_parallel(eng, 1);
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_par; i++) {
		if (holt_filter_check(eng, &uncached_req, &rep) == 0) sink += rep.blocked_count;
	}
	report_bench("uncached_22_vendors_parallel", n_par, bench_now_ns() - t0);
	holt_filter_set_parallel(eng, 0);

	// 4. Bulkcheck pagination (4 URLs, pageSize=2, L1-warm)
	holt_filter_bulk_report *bulk = calloc(1, sizeof(*bulk));
	if (!bulk) {
		holt_free(h);
		return 1;
	}
	const char *bulk_urls = "example.org,iana.org,example.com,example.net";
	(void)holt_filter_bulk_check(eng, bulk_urls, 1, 2, 0, 1, 0, bulk);
	const size_t n_bulk = 50000;
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_bulk; i++) {
		if (holt_filter_bulk_check(eng, bulk_urls, 1, 2, 0, 1, 0, bulk) == 0) {
			sink += bulk->item_count;
		}
	}
	report_bench("bulkcheck_4urls_p1_sz2_l1", n_bulk, bench_now_ns() - t0);

	// 5. JSON report serialization
	char json_buf[16384];
	const size_t n_ser = 100000;
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_ser; i++) {
		if (holt_filter_report_to_json(&rep, json_buf, sizeof(json_buf)) == 0) {
			sink += (size_t)json_buf[0];
		}
	}
	report_bench("serialize_report_json", n_ser, bench_now_ns() - t0);

	// 6. Solar Discord embed JSON serialization (single)
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_ser; i++) {
		if (holt_filter_report_to_discord_embed_json(&rep, json_buf, sizeof(json_buf)) == 0) {
			sink += (size_t)json_buf[0];
		}
	}
	report_bench("serialize_discord_embed_single", n_ser, bench_now_ns() - t0);

	// 7. Solar Discord embed JSON serialization (bulk)
	t0 = bench_now_ns();
	for (size_t i = 0; i < n_ser; i++) {
		if (holt_filter_bulk_to_discord_embed_json(bulk, "1234567890", json_buf, sizeof(json_buf)) == 0) {
			sink += (size_t)json_buf[0];
		}
	}
	report_bench("serialize_discord_embed_bulk", n_ser, bench_now_ns() - t0);

	(void)sink;
	free(bulk);
	holt_free(h);
	return 0;
}
