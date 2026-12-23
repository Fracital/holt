/*
 * src/c/filter_probe_smoothwall_iwf_ctiru.h - Smoothwall extended offline lists
 * (iwflist.json = 11,106 SHA-1 cat 171 Child Abuse, ctirulist.json = 15,060 SHA-1
 * cat 207 Terrorism, removetags.json exclusions, and all 24 categorydata.json IDs).
 */
#ifndef HOLT_FILTER_PROBE_SMOOTHWALL_IWF_CTIRU_H
#define HOLT_FILTER_PROBE_SMOOTHWALL_IWF_CTIRU_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SMOOTHWALL_IWF_CTIRU_SLUG         "smoothwall-iwf-ctiru"
#define HOLT_SMOOTHWALL_IWF_CTIRU_DISPLAY_NAME "Smoothwall IWF/CTIRU"
#define HOLT_SMOOTHWALL_IWF_CTIRU_SOURCE       "smoothwall-iwf-ctiru"
#define HOLT_SMOOTHWALL_ASSETS_DEFAULT_DIR     "/opt/holt/extensions/smoothwall/mini-blocklist-data/assets"

/* Map all 24 exact Smoothwall categorydata.json numeric IDs to their display names, or NULL. */
const char *holt_fp_smoothwall_cat_name(int cat_id);

/* Check host against iwflist.json and ctirulist.json inside assets_dir. */
int holt_fp_smoothwall_iwf_ctiru_check_dir(const char *assets_dir, const char *host,
                                           holt_filter_result *out);

/* Check whether a 40-char lowercase SHA-1 hex appears in a Smoothwall JSON list buffer. */
int holt_fp_smoothwall_json_contains_sha1(const char *buf, size_t len, const char sha1_hex[41]);

/* Check whether host + cat_id is excluded in a Smoothwall removetags.json buffer ("<rev_domain>|<cat_ids>"). */
int holt_fp_smoothwall_is_removetag(const char *buf, size_t len, const char *host, int cat_id);

/* Look up a YouTube video ID in a Smoothwall videoids.json buffer ("<video_id>|<cat_id>"). Returns cat_id or -1. */
int holt_fp_smoothwall_lookup_videoid(const char *buf, size_t len, const char *video_id);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_smoothwall_iwf_ctiru_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out);

/* Register the Smoothwall IWF/CTIRU probe on eng. Returns 0 on success. */
int holt_fp_smoothwall_iwf_ctiru_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SMOOTHWALL_IWF_CTIRU_H */
