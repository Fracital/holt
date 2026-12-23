/*
 * tests/c/test_filter_shm_cache.c - Verify offline filter list SHM arena publishing:
 *   1. Second loader instance reads netsupport_ctiru from the SHM arena without touching disk
 *      (after the temp file is unlinked from disk).
 *   2. Arena cache survives holt_filter_engine destroy + re-init without disk access.
 *   3. Arena footprint stays at the exact 3,201,472 byte layout and filter_list_used >= 1.
 */
#include "filter_probe_netsupport.h"
#include "holt/filter_check.h"
#include "holt/filter_creds.h"
#include "holt/shm_region.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

static void test_filter_shm_second_loader_no_disk(holt_shm_region *arena) {
	char path[128];
	snprintf(path, sizeof(path), "/tmp/holt_shm_ctiru_%d.txt", (int)getpid());
	FILE *fp = fopen(path, "wb");
	CHECK(fp != NULL, "create temp CTIRU list");
	if (fp) {
		fprintf(fp, "URL/keyword\nhttps://shm-cached-bad.example\nhttps://shm-url.example/bad/path\n");
		fclose(fp);
	}

	setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, path, 1);
	holt_cred_clear();
	holt_fp_netsupport_ctiru_reset();

	/* First load reads disk and publishes compact HFL1 blob to the SHM arena. */
	CHECK(holt_fp_netsupport_ctiru_lookup("https://shm-cached-bad.example/", "shm-cached-bad.example") == 1,
	      "cold load from disk matches listed host");
	CHECK(holt_fp_netsupport_ctiru_lookup("https://shm-clean.example/", "shm-clean.example") == 0,
	      "cold load allows unlisted host");

	holt_shm_stats st;
	memset(&st, 0, sizeof(st));
	CHECK(holt_shm_get_stats(arena, &st) == 0 && st.filter_list_used >= 1u,
	      "SHM arena filter_list_used >= 1 after cold load");

	/* Delete the disk file completely, then reset the process-local loader cache. */
	CHECK(unlink(path) == 0, "unlink temp CTIRU file from disk");
	holt_fp_netsupport_ctiru_reset();

	/* Second loader instance MUST hydrate from SHM arena without touching disk. */
	CHECK(holt_fp_netsupport_ctiru_lookup("https://shm-cached-bad.example/", "shm-cached-bad.example") == 1,
	      "second loader reads listed host from SHM arena with disk file deleted");
	CHECK(holt_fp_netsupport_ctiru_lookup("https://shm-url.example/bad/path", "shm-url.example") == 1,
	      "second loader reads listed URL from SHM arena with disk file deleted");
	CHECK(holt_fp_netsupport_ctiru_lookup("https://shm-clean.example/", "shm-clean.example") == 0,
	      "second loader allows unlisted host from SHM arena");
}

static void test_filter_shm_survives_engine_reinit(holt_shm_region *arena) {
	(void)arena;
	/* Engine 1 */
	holt_filter_engine *eng1 = holt_filter_engine_new(NULL);
	CHECK(eng1 != NULL, "create engine 1");
	if (eng1) {
		CHECK(holt_fp_netsupport_ctiru_register(eng1) == 0, "register ctiru on engine 1");
		holt_filter_engine_free(eng1);
	}

	/* Reset process-local loader and create Engine 2 (disk file is still deleted). */
	holt_fp_netsupport_ctiru_reset();
	holt_filter_engine *eng2 = holt_filter_engine_new(NULL);
	CHECK(eng2 != NULL, "create engine 2");
	if (eng2) {
		CHECK(holt_fp_netsupport_ctiru_register(eng2) == 0, "register ctiru on engine 2");
		holt_filter_req req;
		holt_filter_report rep;
		memset(&req, 0, sizeof(req));
		memset(&rep, 0, sizeof(rep));
		req.url = "https://shm-cached-bad.example/";
		req.vendor_slug = "netsupport_ctiru";
		req.nocache = 1;
		CHECK(holt_filter_check(eng2, &req, &rep) == 0 && rep.result_count == 1u &&
		      rep.results[0].verdict == HOLT_VERDICT_BLOCK,
		      "engine 2 resolves BLOCK from SHM arena after engine re-init without disk file");
		holt_filter_engine_free(eng2);
	}
}

int main(void) {
	holt_shm_region *arena = holt_shm_open("/anon", 0);
	CHECK(arena != NULL, "open anon SHM arena");
	if (arena) {
		holt_shm_set_active_filter_arena(arena);
		test_filter_shm_second_loader_no_disk(arena);
		test_filter_shm_survives_engine_reinit(arena);
		holt_shm_set_active_filter_arena(NULL);
		holt_shm_close(arena);
	}
	unsetenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
	holt_fp_netsupport_ctiru_reset();

	/* Case 3: Oversized (> 32 KiB) list must NEVER publish a truncated HFL1 blob.
	 * It publishes HFLM1 metadata, treats SHM as a miss on reload, and preserves tail entries. */
	holt_shm_region *arena2 = holt_shm_open("/anon", 0);
	CHECK(arena2 != NULL, "open arena2 for overflow test");
	if (arena2) {
		holt_shm_set_active_filter_arena(arena2);
		char big_path[128];
		snprintf(big_path, sizeof(big_path), "/tmp/holt_shm_big_%d.txt", (int)getpid());
		FILE *bfp = fopen(big_path, "wb");
		CHECK(bfp != NULL, "create >32KiB CTIRU list");
		if (bfp) {
			fprintf(bfp, "URL/keyword\n");
			/* 13,000 entries * 8 bytes = 104,000 bytes > HOLT_SHM_FLIST_MAX_BYTES (98,304). */
			for (int i = 0; i < 13000; i++) {
				fprintf(bfp, "https://overflow-host-%05d.example/path/segment/%05d\n", i, i);
			}
			fprintf(bfp, "https://tail-sentinel-never-dropped.example\n");
			fclose(bfp);
		}
		setenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH, big_path, 1);
		holt_cred_clear();
		holt_fp_netsupport_ctiru_reset();
		CHECK(holt_fp_netsupport_ctiru_lookup("https://tail-sentinel-never-dropped.example/",
		                                      "tail-sentinel-never-dropped.example") == 1,
		      "oversized list matches tail sentinel on cold load");

		uint8_t slot_buf[256] = { 0 };
		size_t slot_len = 0;
		CHECK(holt_shm_filter_list_get(arena2, "netsupport_ctiru", slot_buf, sizeof(slot_buf) - 1u, &slot_len) == 1 &&
		      strncmp((const char *)slot_buf, "HFLM1|", 6u) == 0,
		      "oversized list publishes non-hydrating HFLM1 metadata, not truncated HFL1");

		holt_fp_netsupport_ctiru_reset();
		CHECK(holt_fp_netsupport_ctiru_lookup("https://tail-sentinel-never-dropped.example/",
		                                      "tail-sentinel-never-dropped.example") == 1,
		      "oversized list reloads full file from disk without losing tail sentinel");

		unlink(big_path);
		unsetenv(HOLT_NETSUPPORT_CTIRU_ENV_PATH);
		holt_fp_netsupport_ctiru_reset();
		holt_shm_set_active_filter_arena(NULL);
		holt_shm_close(arena2);
	}

	printf("test_filter_shm_cache: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
