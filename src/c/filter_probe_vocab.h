/*
 * src/c/filter_probe_vocab.h - Compiled-in Netsweeper (1202-entry) and
 * Deledao (56-entry) category vocabulary tables.
 *
 * Follows the sorted static table + binary search pattern from
 * filter_probe_lswire.c. Netsweeper protocol markers (such as ID 302
 * "Hypertext Transfer Secure") and country-code IDs (2000-2299, such as
 * 2000 "Unknown Country" and 2167 "Netherlands") remain accessible via the
 * raw lookup but are excluded from content-category verdict selection.
 */
#ifndef HOLT_FILTER_PROBE_VOCAB_H
#define HOLT_FILTER_PROBE_VOCAB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct holt_fp_nsw_cat_entry {
	int id;
	const char *name;
} holt_fp_nsw_cat_entry;

typedef struct holt_fp_deledao_cat_entry {
	int id;
	const char *name;
	int blocked;
} holt_fp_deledao_cat_entry;

/*
 * Return the raw Netsweeper category name for id from the compiled-in
 * 1202-entry table. Returns "Unknown" for ID 0 or any unmapped ID; never
 * returns NULL.
 */
const char *holt_fp_vocab_nsw_raw_name(int id);

/*
 * Return 1 if a Netsweeper category ID is a non-content marker that must
 * never be reported as a verdict content category:
 *   - id <= 0 (null / unset)
 *   - 301..308 and 316 (transport/protocol markers, e.g. 302 HTTPS)
 *   - 2000..2299 (GeoIP country-code markers, e.g. 2000 Unknown Country,
 *     2167 Netherlands)
 * Returns 0 otherwise.
 */
int holt_fp_vocab_nsw_is_non_content_id(int id);

/*
 * Return the Netsweeper CONTENT category name for id, excluding protocol
 * markers and country-code IDs. Returns NULL if id is a non-content marker
 * or is not present in the table.
 */
const char *holt_fp_vocab_nsw_content_name(int id);

/*
 * Select the first content category name from a list of Netsweeper category
 * IDs, skipping protocol markers, country-code IDs, and unmapped IDs.
 * Stores the selected ID in *chosen_id_out when non-NULL (or 0 if none).
 * Returns "Unknown" if no content category ID was found; never returns NULL.
 */
const char *holt_fp_vocab_nsw_select_content_cat(const int *ids, size_t count,
                                                 int *chosen_id_out);

/* Return the number of entries in the compiled-in Netsweeper table. */
size_t holt_fp_vocab_nsw_count(void);

/*
 * Map a Deledao numeric category ID to its canonical name and set *is_blocked
 * (when non-NULL) to 1 if blocked under K-12 policy, 0 otherwise.
 * Returns NULL if id is not in the compiled-in table.
 */
const char *holt_fp_vocab_deledao_cat_name(int id, int *is_blocked);

/* Return the number of entries in the compiled-in Deledao table. */
size_t holt_fp_vocab_deledao_count(void);

/*
 * Netsweeper -> canonical 24-category mapping (include/holt/filter_category_vocab.h).
 *   - HOLT_CANON_EXACT (1): case-insensitive exact match on canonical name (9 entries).
 *   - HOLT_CANON_PARTIAL (2): explicit vendor-synonym / safeguarding tier table.
 *   - HOLT_CANON_APPROXIMATE (3): documented nearest-category cluster for general web
 *     and granular app-action categories (flag visible in struct; raw_name preserved).
 *   - HOLT_CANON_UNMAPPED (0): strictly non-content markers (GeoIP 2000-2299,
 *     transport/protocol 301-308/316, and system/filter error diagnostic codes).
 */
typedef enum holt_fp_canon_match_kind {
	HOLT_CANON_UNMAPPED    = 0,
	HOLT_CANON_EXACT       = 1,
	HOLT_CANON_PARTIAL     = 2,
	HOLT_CANON_APPROXIMATE = 3,
} holt_fp_canon_match_kind;

typedef struct holt_fp_nsw_canon_map {
	holt_fp_canon_match_kind kind;
	int canonical_id;
	const char *canonical_name;
	const char *raw_name;
} holt_fp_nsw_canon_map;

/* Map a Netsweeper category ID to the canonical 24-category vocabulary. */
holt_fp_canon_match_kind holt_fp_vocab_nsw_to_canonical(int nsw_id, holt_fp_nsw_canon_map *out);

/* Compute exact, partial, approximate, and unmapped counts across all 1202 Netsweeper entries. */
void holt_fp_vocab_nsw_canonical_stats(size_t *exact_out, size_t *partial_out,
                                       size_t *approx_out, size_t *unmapped_out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_VOCAB_H */
