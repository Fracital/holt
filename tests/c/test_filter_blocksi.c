/*
 * tests/c/test_filter_blocksi.c - Unit tests for Blocksi 204-entry category table
 * (generated from background.js keyed by `num`), built-in carve-out precedence,
 * and drift check against staged extensions-staging/blocksi/background.js.
 */
#include "test.h"
#include "filter_probe_blocksi_table.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_blocksi_parse_rating_table(void) {
	holt_filter_result r;

	/* 306 = Pornography (adult -> BLOCK) */
	const char *p = "{\"URL\":\"porn.com\",\"Category\":306}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(p, strlen(p), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Pornography");

	/* 304 = Gambling (adult -> BLOCK) */
	const char *c = "{\"URL\":\"casino.com\",\"Category\":304}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(c, strlen(c), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling");

	/* 506 = Information Technology (business -> ALLOW) */
	const char *e = "{\"URL\":\"example.com\",\"Category\":506}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(e, strlen(e), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Information Technology");

	/* 700 = Unrated (unrated -> UNKNOWN) */
	const char *u = "{\"URL\":\"\",\"Category\":700}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(u, strlen(u), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unrated");

	/* 10 = Music (youtube -> ALLOW, from background.js fallback table) */
	const char *yt = "{\"URL\":\"youtube.com\",\"Category\":10}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(yt, strlen(yt), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Music");

	/* 35 = Documentary (keyed by num field, not object key) */
	const char *doc = "{\"URL\":\"youtube.com\",\"Category\":35}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_parse_rating(doc, strlen(doc), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Documentary");

	/* Built-in verdict_kind carve-outs MUST NOT be overridden by bundle group! */
	static const struct {
		int id;
		enum holt_filter_verdict expected;
	} carveouts[] = {
		{ 207, HOLT_VERDICT_ALLOW }, /* Plagiarism */
		{ 300, HOLT_VERDICT_ALLOW }, /* Alternative Beliefs */
		{ 301, HOLT_VERDICT_ALLOW }, /* Abortion */
		{ 303, HOLT_VERDICT_ALLOW }, /* Advocacy Organizations */
		{ 310, HOLT_VERDICT_ALLOW }, /* Sex Education */
		{ 103, HOLT_VERDICT_WARN  }, /* Newly Registered Domain */
		{ 104, HOLT_VERDICT_WARN  }, /* Newly Observed Domain */
		{ 105, HOLT_VERDICT_WARN  }, /* Dynamic DNS */
	};
	for (size_t i = 0; i < sizeof(carveouts) / sizeof(carveouts[0]); i++) {
		char body[64];
		snprintf(body, sizeof(body), "{\"URL\":\"example.org\",\"Category\":%d}", carveouts[i].id);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_blocksi_parse_rating(body, strlen(body), &r), 0);
		CHECK_EQ(r.verdict, carveouts[i].expected);
	}
}

static const holt_blocksi_bundle_cat *find_in_table(int id) {
	for (size_t i = 0; i < HOLT_BLOCKSI_BUNDLE_CAT_COUNT; i++) {
		if (k_blocksi_bundle_cats[i].id == id) return &k_blocksi_bundle_cats[i];
	}
	return NULL;
}

static void test_blocksi_bundle_drift(void) {
	/* Verify table is strictly sorted by id (num field) for binary search. */
	CHECK_EQ(HOLT_BLOCKSI_BUNDLE_CAT_COUNT, 204);
	for (size_t i = 1; i < HOLT_BLOCKSI_BUNDLE_CAT_COUNT; i++) {
		CHECK(k_blocksi_bundle_cats[i].id > k_blocksi_bundle_cats[i - 1u].id,
		      "k_blocksi_bundle_cats sorted strictly ascending");
	}

	/* Re-read staged background.js when present on disk and verify zero drift by num field. */
	const char *path = "/home/dev/.local/share/holt/extensions-staging/blocksi/background.js";
	FILE *fp = fopen(path, "rb");
	if (!fp) {
		return; /* Bundle not staged on this machine. */
	}
	fseek(fp, 0, SEEK_END);
	long sz = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	CHECK(sz > 0 && sz < 4 * 1024 * 1024, "background.js size sane");
	char *buf = malloc((size_t)sz + 1u);
	CHECK(buf != NULL, "malloc background.js");
	size_t nread = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	buf[nread] = '\0';

	const char *p = buf;
	size_t found = 0;
	while ((p = strstr(p, ":{name:\"")) != NULL) {
		const char *name_p = p + 8;
		const char *name_end = strchr(name_p, '"');
		if (!name_end || strncmp(name_end, "\",cat:\"", 7) != 0) {
			p += 8;
			continue;
		}
		const char *cat_p = name_end + 7;
		const char *cat_end = strchr(cat_p, '"');
		if (!cat_end || strncmp(cat_end, "\",num:", 6) != 0) {
			p = cat_p;
			continue;
		}
		const char *num_p = cat_end + 6;
		char *num_end = NULL;
		long num = strtol(num_p, &num_end, 10);
		if (num_end == num_p || strncmp(num_end, ",action:", 8) != 0) {
			p = num_p;
			continue;
		}

		char name[128];
		char grp[64];
		size_t name_len = (size_t)(name_end - name_p);
		size_t grp_len = (size_t)(cat_end - cat_p);
		CHECK(name_len < sizeof(name) && grp_len < sizeof(grp), "name/group fit");
		memcpy(name, name_p, name_len);
		name[name_len] = '\0';
		memcpy(grp, cat_p, grp_len);
		grp[grp_len] = '\0';

		const holt_blocksi_bundle_cat *row = find_in_table((int)num);
		CHECK(row != NULL, "bundle num present in k_blocksi_bundle_cats");
		if (row) {
			CHECK_STR(row->name, name);
			CHECK_STR(row->group, grp);
		}
		found++;
		p = num_end;
	}
	free(buf);
	CHECK_EQ(found, HOLT_BLOCKSI_BUNDLE_CAT_COUNT);
}

int main(void) {
	RUN_CASE(test_blocksi_parse_rating_table);
	RUN_CASE(test_blocksi_bundle_drift);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
