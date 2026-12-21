/*
 * tests/c/test_filter_bench.c - Per-request latency benchmark for Holt's filter engine.
 *
 * Measures p50, p90, p99 latencies (in ms and us) for:
 *   1. Cache-warm all-vendor check (L1 hit, >=100 iters)
 *   2. Cache-warm single-vendor check (L1 hit, >=100 iters)
 *   3. Cache-cold single-vendor check (live probe, >=100 iters, default: cloudflare)
 *   4. Cache-cold all-vendor check with all configured live probes (parallel mode, default
 *      100 iters, or configurable via HOLT_BENCH_LIVE_ITERS)
 *   5. Cache-cold all-vendor check with all configured live probes (sequential mode, sample
 *      to compare serial sum against parallel wall time)
 *   6. Per-vendor breakdown across all 44 catalog vendors using report.results[i].elapsed_ms
 *      (populated by eval_one_vendor in src/c/filter_check.c) plus direct per-vendor
 *      single-slug timing, ranked slowest to fastest.
 *
 * Environment knobs (optional):
 *   HOLT_BENCH_URL            target domain (default "example.org")
 *   HOLT_BENCH_WARM_ITERS     iterations for warm L1 checks (default 1000, min 100)
 *   HOLT_BENCH_SINGLE_ITERS   iterations for cold single-vendor live check (default 100)
 *   HOLT_BENCH_LIVE_ITERS     iterations for cold all-vendor parallel check (default 100)
 *   HOLT_BENCH_SEQ_ITERS      iterations for cold all-vendor sequential check (default 3)
 *   HOLT_BENCH_SINGLE_VENDOR  slug for single-vendor benchmark (default "cloudflare")
 */
#include "holt/filter_check.h"
#include "internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t bench_now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void print_loadavg(const char *tag) {
	FILE *fp = fopen("/proc/loadavg", "r");
	if (!fp) return;
	char buf[128] = {0};
	if (fgets(buf, sizeof(buf), fp)) {
		size_t len = strlen(buf);
		while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
		printf("loadavg[%s]: %s\n", tag, buf);
	}
	fclose(fp);
}

static int cmp_u64(const void *a, const void *b) {
	uint64_t va = *(const uint64_t *)a;
	uint64_t vb = *(const uint64_t *)b;
	if (va < vb) return -1;
	if (va > vb) return 1;
	return 0;
}

typedef struct pct_stats {
	uint64_t min_ns;
	uint64_t p50_ns;
	uint64_t p90_ns;
	uint64_t p99_ns;
	uint64_t max_ns;
	double mean_ns;
} pct_stats;

static pct_stats compute_stats(uint64_t *samples, size_t n) {
	pct_stats s = {0};
	if (n == 0) return s;
	qsort(samples, n, sizeof(samples[0]), cmp_u64);
	uint64_t sum = 0;
	for (size_t i = 0; i < n; i++) sum += samples[i];
	s.min_ns = samples[0];
	s.p50_ns = samples[(size_t)((n - 1) * 50 / 100)];
	s.p90_ns = samples[(size_t)((n - 1) * 90 / 100)];
	s.p99_ns = samples[(size_t)((n - 1) * 99 / 100)];
	s.max_ns = samples[n - 1];
	s.mean_ns = (double)sum / (double)n;
	return s;
}

static void print_stats_row(const char *label, size_t n, const pct_stats *s) {
	printf("%-36s %6zu  %9.3f  %9.3f  %9.3f  %9.3f  %9.3f\n",
	       label, n,
	       (double)s->p50_ns / 1e6,
	       (double)s->p90_ns / 1e6,
	       (double)s->p99_ns / 1e6,
	       s->mean_ns / 1e6,
	       (double)s->max_ns / 1e6);
}

static size_t env_size_t(const char *name, size_t def_val, size_t min_val) {
	const char *v = getenv(name);
	if (!v || !v[0]) return def_val;
	char *end = NULL;
	unsigned long long parsed = strtoull(v, &end, 10);
	if (!end || *end != '\0') return def_val;
	if ((size_t)parsed < min_val) return min_val;
	return (size_t)parsed;
}

typedef struct vendor_rank_row {
	size_t idx;
	const char *slug;
	const char *source;
	enum holt_filter_verdict last_verdict;
	pct_stats stats;
	size_t samples;
	size_t errors;
} vendor_rank_row;

static int cmp_vendor_p50_desc(const void *a, const void *b) {
	const vendor_rank_row *ra = (const vendor_rank_row *)a;
	const vendor_rank_row *rb = (const vendor_rank_row *)b;
	if (rb->stats.p50_ns > ra->stats.p50_ns) return 1;
	if (rb->stats.p50_ns < ra->stats.p50_ns) return -1;
	if (rb->stats.mean_ns > ra->stats.mean_ns) return 1;
	if (rb->stats.mean_ns < ra->stats.mean_ns) return -1;
	return strcmp(ra->slug, rb->slug);
}

int main(void) {
	const char *url = getenv("HOLT_BENCH_URL");
	if (!url || !url[0]) url = "example.org";
	const char *single_slug = getenv("HOLT_BENCH_SINGLE_VENDOR");
	if (!single_slug || !single_slug[0]) single_slug = "cloudflare";

	size_t n_warm = env_size_t("HOLT_BENCH_WARM_ITERS", 1000, 100);
	size_t n_single = env_size_t("HOLT_BENCH_SINGLE_ITERS", 100, 1);
	size_t n_live = env_size_t("HOLT_BENCH_LIVE_ITERS", 100, 1);
	size_t n_seq = env_size_t("HOLT_BENCH_SEQ_ITERS", 3, 0);

	print_loadavg("start");

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	if (!h) {
		fprintf(stderr, "holt_new failed\n");
		return 1;
	}

	holt_filter_engine *eng = holt_get_filter_engine(h);
	int registered = holt_filter_install_live_probes(eng);
	size_t catalog_count = 0;
	const holt_filter_vendor_info *catalog = holt_filter_vendors(&catalog_count);

	printf("holt filter_bench: catalog=%zu registered_live=%d url=%s single=%s\n",
	       catalog_count, registered, url, single_slug);
	printf("cache: L1_cap=%u L1_ttl_ms=%u L2_ttl_ms=%u\n",
	       HOLT_FILTER_L1_CAP, HOLT_FILTER_L1_TTL_MS, HOLT_FILTER_CACHE_TTL_MS);
	fflush(stdout);

	holt_filter_report rep;

	/* Prime L1 cache once for warm benchmarks. */
	holt_filter_req warm_all_req = {
		.url = url, .vendor_slug = "all", .nocache = 0, .showms = 1, .expanded = 1
	};
	holt_filter_req warm_one_req = {
		.url = url, .vendor_slug = single_slug, .nocache = 0, .showms = 1, .expanded = 0
	};
	holt_filter_req cold_all_req = {
		.url = url, .vendor_slug = "all", .nocache = 1, .showms = 1, .expanded = 1
	};
	holt_filter_req cold_one_req = {
		.url = url, .vendor_slug = single_slug, .nocache = 1, .showms = 1, .expanded = 0
	};

	uint64_t t_prime0 = bench_now_ns();
	if (holt_filter_check(eng, &warm_all_req, &rep) != 0) {
		fprintf(stderr, "prime holt_filter_check failed\n");
		holt_free(h);
		return 1;
	}
	uint64_t t_prime_ns = bench_now_ns() - t_prime0;
	printf("prime_cold_all_ms: %.3f (results=%zu blocked=%zu total=%zu)\n",
	       (double)t_prime_ns / 1e6, rep.result_count, rep.blocked_count, rep.total_count);
	fflush(stdout);

	/* 1. Warm L1 all-vendor check */
	uint64_t *warm_all_ns = calloc(n_warm, sizeof(uint64_t));
	uint64_t *warm_one_ns = calloc(n_warm, sizeof(uint64_t));
	uint64_t *cold_one_ns = calloc(n_single, sizeof(uint64_t));
	uint64_t *cold_all_par_ns = calloc(n_live, sizeof(uint64_t));
	uint64_t *cold_all_seq_ns = n_seq ? calloc(n_seq, sizeof(uint64_t)) : NULL;
	uint64_t *per_vendor_ns = calloc(catalog_count * n_live, sizeof(uint64_t));
	char (*vendor_sources)[32] = calloc(catalog_count, sizeof(*vendor_sources));
	enum holt_filter_verdict *vendor_verdicts = calloc(catalog_count, sizeof(*vendor_verdicts));
	size_t *vendor_errors = calloc(catalog_count, sizeof(size_t));

	if (!warm_all_ns || !warm_one_ns || !cold_one_ns || !cold_all_par_ns ||
	    !per_vendor_ns || !vendor_sources || !vendor_verdicts || !vendor_errors) {
		fprintf(stderr, "OOM\n");
		holt_free(h);
		return 1;
	}

	/* Ensure L1 is populated even for vendors that returned WARN/ERROR by checking warm_all_req.
	 * Note: WARN/ERROR verdicts are never cached in L1, so warm_all_req with live probes will
	 * re-probe any vendor whose verdict was WARN/ERROR on the previous call! Measure both
	 * real-world warm_all_req (with live probes) and a pure-L1 hit on a single cached vendor. */
	size_t warm_all_cached_hits = 0;
	for (size_t i = 0; i < n_warm; i++) {
		uint64_t t0 = bench_now_ns();
		int rc = holt_filter_check(eng, &warm_all_req, &rep);
		uint64_t dt = bench_now_ns() - t0;
		warm_all_ns[i] = dt;
		if (rc == 0 && rep.cached) warm_all_cached_hits++;
		if (i == 0 && !rep.cached && n_warm > 100) {
			/* Re-probing uncached WARN/ERROR vendors 1000 times would take minutes.
			 * Shrink warm_all to 100 iterations if not fully cached so we still report >=100. */
			n_warm = 100;
		}
	}
	pct_stats st_warm_all = compute_stats(warm_all_ns, n_warm);

	/* 2. Warm L1 single-vendor check */
	size_t n_warm_one = env_size_t("HOLT_BENCH_WARM_ITERS", 1000, 100);
	free(warm_one_ns);
	warm_one_ns = calloc(n_warm_one, sizeof(uint64_t));
	(void)holt_filter_check(eng, &warm_one_req, &rep);
	size_t warm_one_cached_hits = 0;
	for (size_t i = 0; i < n_warm_one; i++) {
		uint64_t t0 = bench_now_ns();
		int rc = holt_filter_check(eng, &warm_one_req, &rep);
		warm_one_ns[i] = bench_now_ns() - t0;
		if (rc == 0 && rep.cached) warm_one_cached_hits++;
	}
	pct_stats st_warm_one = compute_stats(warm_one_ns, n_warm_one);

	/* 3. Cold single-vendor live check */
	for (size_t i = 0; i < n_single; i++) {
		uint64_t t0 = bench_now_ns();
		(void)holt_filter_check(eng, &cold_one_req, &rep);
		cold_one_ns[i] = bench_now_ns() - t0;
	}
	pct_stats st_cold_one = compute_stats(cold_one_ns, n_single);

	/* 4. Cold all-vendor live check (parallel, default mode after install_live_probes) */
	holt_filter_set_parallel(eng, 1);
	for (size_t i = 0; i < n_live; i++) {
		uint64_t t0 = bench_now_ns();
		int rc = holt_filter_check(eng, &cold_all_req, &rep);
		cold_all_par_ns[i] = bench_now_ns() - t0;
		if (rc == 0) {
			for (size_t v = 0; v < rep.result_count && v < catalog_count; v++) {
				const holt_filter_result *r = &rep.results[v];
				per_vendor_ns[v * n_live + i] = (uint64_t)r->elapsed_ms * 1000000ULL;
				if (vendor_sources[v][0] == '\0') {
					snprintf(vendor_sources[v], sizeof(vendor_sources[v]), "%s", r->source);
				}
				vendor_verdicts[v] = r->verdict;
				if (r->verdict == HOLT_VERDICT_ERROR || r->verdict == HOLT_VERDICT_WARN) {
					vendor_errors[v]++;
				}
			}
		}
	}
	pct_stats st_cold_all_par = compute_stats(cold_all_par_ns, n_live);

	/* 5. Cold all-vendor live check (sequential, for direct comparison against parallel) */
	pct_stats st_cold_all_seq = {0};
	if (n_seq > 0 && cold_all_seq_ns) {
		holt_filter_set_parallel(eng, 0);
		for (size_t i = 0; i < n_seq; i++) {
			uint64_t t0 = bench_now_ns();
			(void)holt_filter_check(eng, &cold_all_req, &rep);
			cold_all_seq_ns[i] = bench_now_ns() - t0;
		}
		st_cold_all_seq = compute_stats(cold_all_seq_ns, n_seq);
		holt_filter_set_parallel(eng, 1);
	}

	/* Print summary latency table */
	printf("\n=== Per-Request Latency (ms) ===\n");
	printf("%-36s %6s  %9s  %9s  %9s  %9s  %9s\n",
	       "benchmark", "iters", "p50_ms", "p90_ms", "p99_ms", "mean_ms", "max_ms");
	print_stats_row("warm_l1_single_vendor", n_warm_one, &st_warm_one);
	print_stats_row("warm_l1_all_vendors", n_warm, &st_warm_all);
	print_stats_row("cold_live_single_vendor", n_single, &st_cold_one);
	print_stats_row("cold_live_all_vendors_parallel", n_live, &st_cold_all_par);
	if (n_seq > 0) {
		print_stats_row("cold_live_all_vendors_sequential", n_seq, &st_cold_all_seq);
	}
	printf("warm_all_full_l1_hits=%zu/%zu  warm_single_full_l1_hits=%zu/%zu\n",
	       warm_all_cached_hits, n_warm, warm_one_cached_hits, n_warm_one);

	/* 6. Per-vendor breakdown ranked slowest to fastest by p50 */
	vendor_rank_row *rows = calloc(catalog_count, sizeof(*rows));
	double sum_p50_ms = 0.0;
	double sum_mean_ms = 0.0;
	double sum_p99_ms = 0.0;
	size_t live_configured = 0;
	for (size_t v = 0; v < catalog_count; v++) {
		rows[v].idx = v;
		rows[v].slug = catalog[v].slug;
		rows[v].source = vendor_sources[v][0] ? vendor_sources[v] : "unconfigured";
		rows[v].last_verdict = vendor_verdicts[v];
		rows[v].samples = n_live;
		rows[v].errors = vendor_errors[v];
		rows[v].stats = compute_stats(&per_vendor_ns[v * n_live], n_live);
		if (strcmp(rows[v].source, "unconfigured") != 0) {
			live_configured++;
			sum_p50_ms += (double)rows[v].stats.p50_ns / 1e6;
			sum_mean_ms += rows[v].stats.mean_ns / 1e6;
			sum_p99_ms += (double)rows[v].stats.p99_ns / 1e6;
		}
	}
	qsort(rows, catalog_count, sizeof(rows[0]), cmp_vendor_p50_desc);

	printf("\n=== Per-Vendor Breakdown (n=%zu, ranked by p50_ms desc) ===\n", n_live);
	printf("%-20s %-22s %-8s %6s %7s %7s %7s %7s %7s\n",
	       "slug", "source", "verdict", "err/n", "p50_ms", "p90_ms", "p99_ms", "mean", "max_ms");
	for (size_t i = 0; i < catalog_count; i++) {
		printf("%-20s %-22s %-8s %3zu/%-3zu %7.1f %7.1f %7.1f %7.1f %7.1f\n",
		       rows[i].slug,
		       rows[i].source,
		       holt_filter_verdict_name(rows[i].last_verdict),
		       rows[i].errors, rows[i].samples,
		       (double)rows[i].stats.p50_ns / 1e6,
		       (double)rows[i].stats.p90_ns / 1e6,
		       (double)rows[i].stats.p99_ns / 1e6,
		       rows[i].stats.mean_ns / 1e6,
		       (double)rows[i].stats.max_ns / 1e6);
	}

	printf("\n=== Serial vs Parallel Summary ===\n");
	printf("configured_live_vendors: %zu (unconfigured: %zu)\n",
	       live_configured, catalog_count - live_configured);
	printf("sum_of_vendor_p50_ms:    %.1f ms\n", sum_p50_ms);
	printf("sum_of_vendor_mean_ms:   %.1f ms\n", sum_mean_ms);
	printf("sum_of_vendor_p99_ms:    %.1f ms\n", sum_p99_ms);
	printf("measured_parallel_p50:   %.1f ms (speedup vs sum_p50: %.2fx)\n",
	       (double)st_cold_all_par.p50_ns / 1e6,
	       st_cold_all_par.p50_ns > 0 ? sum_p50_ms / ((double)st_cold_all_par.p50_ns / 1e6) : 0.0);
	if (n_seq > 0) {
		printf("measured_sequential_p50: %.1f ms (speedup par vs seq: %.2fx)\n",
		       (double)st_cold_all_seq.p50_ns / 1e6,
		       st_cold_all_par.p50_ns > 0
		           ? (double)st_cold_all_seq.p50_ns / (double)st_cold_all_par.p50_ns
		           : 0.0);
	}

	print_loadavg("end");

	free(rows);
	free(warm_all_ns);
	free(warm_one_ns);
	free(cold_one_ns);
	free(cold_all_par_ns);
	free(cold_all_seq_ns);
	free(per_vendor_ns);
	free(vendor_sources);
	free(vendor_verdicts);
	free(vendor_errors);
	holt_free(h);
	return 0;
}
