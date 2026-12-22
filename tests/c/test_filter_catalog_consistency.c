/*
 * tests/c/test_filter_catalog_consistency.c - Guard test asserting that
 * HOLT_FILTER_VENDOR_COUNT, holt_filter_vendor_count(), g_vendors[], and
 * holt_filter_find_vendor() stay strictly aligned with zero drift.
 */
#include "holt/filter_check.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	size_t count = 0;
	const holt_filter_vendor_info *all = holt_filter_vendors(&count);
	CHECK(all != NULL && count == (size_t)HOLT_FILTER_VENDOR_COUNT,
	      "holt_filter_vendors() count must equal HOLT_FILTER_VENDOR_COUNT");

	for (size_t i = 0; i < count; i++) {
		CHECK((size_t)all[i].id == i, "vendor id must match table index");
		CHECK(all[i].slug != NULL && all[i].slug[0] != '\0', "vendor slug non-empty");
		CHECK(all[i].display_name != NULL && all[i].display_name[0] != '\0', "vendor display_name non-empty");
		const holt_filter_vendor_info *found = holt_filter_find_vendor(all[i].slug);
		CHECK(found != NULL && found->id == all[i].id, "holt_filter_find_vendor round-trips slug");
		for (size_t j = i + 1u; j < count; j++) {
			CHECK(strcmp(all[i].slug, all[j].slug) != 0, "vendor slug must be unique");
		}
	}

	printf("test_filter_catalog_consistency: %s (%zu vendors)\n", g_failed ? "FAIL" : "PASS", count);
	return g_failed ? 1 : 0;
}
