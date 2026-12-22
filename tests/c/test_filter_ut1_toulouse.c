/*
 * tests/c/test_filter_ut1_toulouse.c - Unit tests for UT1 Toulouse feed probe.
 */
#include "filter_probe_ut1_toulouse.h"
#include "filter_feed_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

static void write_le64(unsigned char *p, uint64_t v) {
	for (int i = 0; i < 8; i++) p[i] = (unsigned char)((v >> (8 * i)) & 0xFFu);
}

static int write_idx_file(const char *path, const char *feed_id, const char *host) {
	FILE *fp = fopen(path, "wb");
	if (!fp) return -1;
	unsigned char hdr[424];
	memset(hdr, 0, sizeof(hdr));
	memcpy(hdr, HOLT_FEED_INDEX_MAGIC, HOLT_FEED_INDEX_MAGIC_LEN);
	hdr[8] = HOLT_FEED_INDEX_VERSION;
	size_t idlen = strlen(feed_id);
	hdr[16] = (unsigned char)(idlen & 0xFFu);
	hdr[17] = (unsigned char)((idlen >> 8) & 0xFFu);
	memcpy(hdr + 18, feed_id, idlen);
	write_le64(hdr + 82, 1u);
	write_le64(hdr + 90, 1766400000u);
	uint64_t h = holt_feed_index_hash(host);
	unsigned char raw[8];
	write_le64(raw, h);
	fwrite(hdr, 1, sizeof(hdr), fp);
	fwrite(raw, 1, sizeof(raw), fp);
	fclose(fp);
	return 0;
}

int main(void) {
	CHECK(strcmp(holt_fp_ut1_toulouse_cat_name("ut1_gambling"), "Gambling") == 0, "ut1_gambling");
	CHECK(strcmp(holt_fp_ut1_toulouse_cat_name("proxy"), "Proxy & Filter Avoidance") == 0, "proxy");
	CHECK(holt_fp_ut1_toulouse_is_blocked_cat("ut1_gambling") == 1, "gambling blocked");
	CHECK(holt_fp_ut1_toulouse_is_blocked_cat("ut1_liste_bu") == 0, "education allowed");

	char dir[] = "/tmp/holt_ut1_test_XXXXXX";
	CHECK(mkdtemp(dir) != NULL, "mkdtemp");
	char idx_path[256];
	snprintf(idx_path, sizeof(idx_path), "%s/ut1_gambling.idx", dir);
	CHECK(write_idx_file(idx_path, "ut1_gambling", "bet.example") == 0, "write idx");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_ut1_toulouse_check_dir(dir, "sub.bet.example", &r) == 0, "check hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "UT1: Gambling") == 0, "category UT1: Gambling");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_ut1_toulouse_check_dir(dir, "clean.example", &r) == 0, "check miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	unlink(idx_path);
	rmdir(dir);
	printf("test_filter_ut1_toulouse: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
