/*
 * tests/c/test_filter_dnsbl_feeds.c - Unit tests for StevenBlack / OISD / Hagezi DNSBL feed probe.
 */
#include "filter_probe_dnsbl_feeds.h"
#include "filter_feed_index.h"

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
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("stevenblack_hosts"), "StevenBlack: Adware & Malware") == 0, "stevenblack");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("oisd_big"), "OISD: Adware & Malware") == 0, "oisd");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("hagezi_tif"), "Hagezi: Threat Intelligence") == 0, "hagezi_tif");

	char dir[] = "/tmp/holt_dnsbl_test_XXXXXX";
	CHECK(mkdtemp(dir) != NULL, "mkdtemp");
	char idx_path[256];
	snprintf(idx_path, sizeof(idx_path), "%s/stevenblack_hosts.idx", dir);
	CHECK(write_idx_file(idx_path, "stevenblack_hosts", "ads.tracker.example") == 0, "write idx");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_dnsbl_feeds_check_dir(dir, "ads.tracker.example", &r) == 0, "check hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "StevenBlack: Adware & Malware") == 0, "category label");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_dnsbl_feeds_check_dir(dir, "clean.example", &r) == 0, "check miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	unlink(idx_path);
	rmdir(dir);
	printf("test_filter_dnsbl_feeds: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
