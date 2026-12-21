/*
 * src/c/filter_probe_goguardian.h - GoGuardian Panther category probe,
 * 93-entry category vocabulary, per-district policy cache, and multi-tenant
 * district probes (Albuquerque default, Boerne ISD secondary).
 */
#ifndef HOLT_FILTER_PROBE_GOGUARDIAN_H
#define HOLT_FILTER_PROBE_GOGUARDIAN_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Live districts with active policies (Texarkana orgRand is dead). */
#define HOLT_GG_ORGRAND_ALBUQUERQUE "fghjloeiiigikmpggkchkjjpobejinko" /* orgID 15880 */
#define HOLT_GG_ORGRAND_BOERNE      "lebhpmlligofigppnjkflmkagdgagcaj" /* orgID 18974 */
#define HOLT_GG_ORGRAND_MILWAUKEE   "dmhpekdihnngbkinliefnclgmgkpjeoo" /* orgID 11218 */
#define HOLT_GG_ORGRAND_EXPLORE     "jjfeehgdeghiknkilcildnjofkcndjcm" /* orgID 22387 */
#define HOLT_GG_ORGRAND_HOOVER      "hpgndaipaddppljndnfgikkonikhiljm" /* orgID 8235 */
#define HOLT_GG_ORGRAND_TEXARKANA   "ccajkibjnganmdhmmbnkljcnfhmkmopj" /* orgID 7906, dead policy negative control */
#define HOLT_GG_DEFAULT_ORGRAND     HOLT_GG_ORGRAND_ALBUQUERQUE

#define HOLT_GG2_SLUG         "goguardian_b"
#define HOLT_GG2_PRIMARY_SLUG "goguardian"
#define HOLT_GG2_DISPLAY_NAME "GoGuardian (Albuquerque)"

#define HOLT_GG3_SLUG         "goguardian_c"
#define HOLT_GG3_PRIMARY_SLUG "goguardian"
#define HOLT_GG3_DISPLAY_NAME "GoGuardian (Boerne ISD)"

#define HOLT_GG4_SLUG         "goguardian_d"
#define HOLT_GG4_PRIMARY_SLUG "goguardian"
#define HOLT_GG4_DISPLAY_NAME "GoGuardian (Milwaukee PS)"

#define HOLT_GG5_SLUG         "goguardian_e"
#define HOLT_GG5_PRIMARY_SLUG "goguardian"
#define HOLT_GG5_DISPLAY_NAME "GoGuardian (Explore Academy)"

#define HOLT_GG6_SLUG         "goguardian_f"
#define HOLT_GG6_PRIMARY_SLUG "goguardian"
#define HOLT_GG6_DISPLAY_NAME "GoGuardian (Hoover City)"

#define HOLT_GG_FALLBACK_VER      "4.0.7468.1"
#define HOLT_GG_POLICY_MAX_CAP    131072u
#define HOLT_GG_MAX_BLACKLIST_IDS 64u
#define HOLT_GG_MAX_PARSED_CATS   32u
#define HOLT_GG_CACHE_TTL_MS      (3600u * 1000u)
#define HOLT_GG_RETRY_BACKOFF_MS  (30u * 1000u)

typedef struct holt_gg_policy {
	int policy_version;
	int is_dead;
	int blacklist_ids[HOLT_GG_MAX_BLACKLIST_IDS];
	size_t blacklist_count;
} holt_gg_policy;

/*
 * Look up a GoGuardian category name by numeric ID using the compiled-in
 * 93-entry vocabulary. Always returns a non-NULL string ("Unknown" when
 * the ID is not in the table).
 */
const char *holt_fp_goguardian_cat_name(int id);

/*
 * Return 1 if category ID is blocked by default in the compiled-in
 * 93-entry vocabulary, 0 otherwise.
 */
int holt_fp_goguardian_cat_default_blocked(int id);

/* Return the number of entries in the compiled-in GoGuardian vocabulary (93). */
size_t holt_fp_goguardian_cat_count(void);

/*
 * Read vocabulary entry at zero-based index. Returns 0 on success, -1 if
 * index is out of bounds.
 */
int holt_fp_goguardian_cat_at(size_t index, int *id_out, const char **name_out, int *blocked_out);

/*
 * Parse a GoGuardian /api/v1/ext/policy JSON response into out.
 * Detects dead districts (policyVersion == -1 and all filter lists empty)
 * and extracts siteCategoryFilters blacklist category IDs.
 * Returns 0 on valid policy JSON, -1 on invalid input.
 */
int holt_fp_goguardian_parse_policy(const char *body, size_t len, holt_gg_policy *out);

/*
 * Return 1 if cat_id is blocked under policy (present in policy's
 * siteCategoryFilters blacklist OR in the compiled-in blocked set),
 * 0 otherwise.
 */
int holt_fp_goguardian_policy_blocks_cat(const holt_gg_policy *policy, int cat_id);

/*
 * Extract integer category IDs from a Panther /api/v1/ext/fullurl/categories
 * JSON response: {"categories":[{"url":"...","cats":[22]}]}.
 * Returns 0 with *count_out > 0 on success, -1 if categories is missing,
 * empty (dead district), or malformed.
 */
int holt_fp_goguardian_parse_panther_ids(const char *body, size_t len, int *ids_out,
                                         size_t ids_cap, size_t *count_out);

/*
 * Evaluate a Panther /api/v1/ext/fullurl/categories response against policy
 * (or compiled-in blocked set when policy is NULL) and populate out.
 * Empty categories or a dead district policy always produce HOLT_VERDICT_ERROR
 * and return -1 (never HOLT_VERDICT_ALLOW).
 */
int holt_fp_goguardian_eval_panther(const char *body, size_t len, const holt_gg_policy *policy,
                                    holt_filter_result *out);

/*
 * Check a host against GoGuardian Panther using an explicit compRandUuid token.
 * Fetches and caches the district policy for the token, detects dead districts,
 * and queries GET https://panther.goguardian.com/api/v1/ext/fullurl/categories.
 * Returns 0 on a real verdict, -1 with out->verdict == HOLT_VERDICT_ERROR on failure.
 */
int holt_fp_goguardian_check_with_token(const char *token, const char *ver, const char *host,
                                        const char *source_name, holt_filter_result *out);

/*
 * Check a host against GoGuardian Panther for a given district orgRand.
 * Registers via extapi.goguardian.com/api/v1/ext/register, caches the
 * compRandUuid token and snat.goguardian.com/api/v1/ext/policy per district,
 * and queries Panther. Returns 0 on a real verdict, -1 on error.
 */
int holt_fp_goguardian_check_district(const char *org_rand, const char *source_name,
                                      const char *host, holt_filter_result *out);

/* Clear cached per-district GoGuardian tokens and policies. */
void holt_fp_goguardian_cache_clear(void);

/* Second-tenant GoGuardian probe callback (HOLT_GOGUARDIAN_ORGRAND2 / Albuquerque). */
int holt_fp_goguardian2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* Third-tenant GoGuardian probe callback (HOLT_GOGUARDIAN_ORGRAND3 / Boerne ISD). */
int holt_fp_goguardian3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* Fourth-tenant GoGuardian probe callback (HOLT_GOGUARDIAN_ORGRAND4 / Milwaukee PS). */
int holt_fp_goguardian4_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* Fifth-tenant GoGuardian probe callback (HOLT_GOGUARDIAN_ORGRAND5 / Explore Academy). */
int holt_fp_goguardian5_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* Sixth-tenant GoGuardian probe callback (HOLT_GOGUARDIAN_ORGRAND6 / Hoover City). */
int holt_fp_goguardian6_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_GOGUARDIAN_H */
