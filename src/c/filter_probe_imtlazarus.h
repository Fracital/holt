/*
 * src/c/filter_probe_imtlazarus.h - IMTLazarus offline category list probe.
 *
 * Reads IMTLazarus's local bl/categories.js forced block cache from disk (via
 * HOLT_IMT_LIST_PATH when set, otherwise the installed extension path and devbox
 * staging fallback). When the list file is missing or unreadable, reports the
 * missing path as HOLT_VERDICT_ERROR instead of a fake upstream failure.
 */
#ifndef HOLT_FILTER_PROBE_IMTLAZARUS_H
#define HOLT_FILTER_PROBE_IMTLAZARUS_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_IMTLAZARUS_SLUG         "imtlazarus"
#define HOLT_IMTLAZARUS_SOURCE       "imtlazarus-offline"
#define HOLT_IMTLAZARUS_ENV_PATH     "HOLT_IMT_LIST_PATH"
#define HOLT_IMTLAZARUS_DEFAULT_PATH "/opt/holt/extensions/imtlazarus/bl/categories.js"
#define HOLT_IMTLAZARUS_STAGING_PATH \
	"/home/dev/.local/share/holt/extensions-staging/imtlazarus/bl/categories.js"

/*
 * Look up host (and its parent domain suffixes) in the loaded IMTLazarus list.
 * Returns 1 when blocked (cat_out holds the category), 0 when allowed (miss),
 * or -1 when the list file could not be loaded or host is empty.
 */
int holt_fp_imtlazarus_lookup(const char *host, char *cat_out, size_t cat_cap);

/*
 * Copy the path that failed to load into out (empty string if loaded).
 * Returns 0 on success, -1 if out is NULL or cap is 0.
 */
int holt_fp_imtlazarus_missing_path(char *out, size_t cap);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Never reports a fake "upstream failure" when the local list is absent: sets
 * out->verdict = HOLT_VERDICT_ERROR with a category naming the missing path.
 */
int holt_fp_imtlazarus_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Register the IMTLazarus offline probe with eng under slug "imtlazarus".
 * Returns 0 on success, -1 on error.
 */
int holt_fp_imtlazarus_register(holt_filter_engine *eng);

/*
 * Release cached hash sets and reset loader state so the next lookup re-reads
 * HOLT_IMT_LIST_PATH / default paths from disk.
 */
void holt_fp_imtlazarus_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_IMTLAZARUS_H */
