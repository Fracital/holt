/*
 * src/c/filter_probe_ut1_toulouse.h - UT1 Toulouse offline blocklist feed probe.
 *
 * Upstream packs (live, zero-auth):
 *   - Full:    https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz
 *   - pfSense: https://dsi.ut-capitole.fr/blacklists/download/blacklists_for_pfsense_reducted.tar.gz
 *
 * Reads pre-indexed HOLTFIDX (.idx) files built by tooling/feeds_index.py under
 * HOLT_UT1_FEED_DIR (fallback: HOLT_FEED_INDEX_DIR, then /var/lib/holt/feeds),
 * matching feed files prefixed with "ut1_" or "ut1-".
 */
#ifndef HOLT_FILTER_PROBE_UT1_TOULOUSE_H
#define HOLT_FILTER_PROBE_UT1_TOULOUSE_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_UT1_TOULOUSE_SLUG         "ut1-toulouse"
#define HOLT_UT1_TOULOUSE_DISPLAY_NAME "UT1 Toulouse"
#define HOLT_UT1_TOULOUSE_SOURCE       "ut1-toulouse-feed"
#define HOLT_UT1_TOULOUSE_FULL_URL     "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"
#define HOLT_UT1_TOULOUSE_PFSENSE_URL  "https://dsi.ut-capitole.fr/blacklists/download/blacklists_for_pfsense_reducted.tar.gz"

/* Map a UT1 category slug (with or without "ut1_" / "ut1-" prefix) to its display name, or NULL. */
const char *holt_fp_ut1_toulouse_cat_name(const char *cat_slug);

/* Return 1 if a UT1 category slug is a default-block category, else 0. */
int holt_fp_ut1_toulouse_is_blocked_cat(const char *cat_slug);

/* Look up host across all ut1_*.idx / ut1-*.idx files in dir. */
int holt_fp_ut1_toulouse_check_dir(const char *dir, const char *host, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_ut1_toulouse_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/* Register the UT1 Toulouse feed probe on eng. Returns 0 on success. */
int holt_fp_ut1_toulouse_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_UT1_TOULOUSE_H */
