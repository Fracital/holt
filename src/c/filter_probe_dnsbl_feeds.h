/*
 * src/c/filter_probe_dnsbl_feeds.h - District open-source DNSBL feed probe
 * (StevenBlack hosts, OISD, Hagezi) backed by filter_feed_index.c.
 */
#ifndef HOLT_FILTER_PROBE_DNSBL_FEEDS_H
#define HOLT_FILTER_PROBE_DNSBL_FEEDS_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DNSBL_FEEDS_SLUG            "dnsbl-feeds"
#define HOLT_DNSBL_FEEDS_DISPLAY_NAME    "DNSBL Feeds"
#define HOLT_DNSBL_FEEDS_SOURCE          "dnsbl-feed-index"
#define HOLT_DNSBL_STEVENBLACK_HOSTS_URL "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

/* Map a DNSBL feed id (stevenblack*, oisd*, hagezi*) to a human-readable category label, or NULL. */
const char *holt_fp_dnsbl_feeds_cat_name(const char *feed_id);

/* Look up host across all stevenblack/oisd/hagezi .idx files in dir. */
int holt_fp_dnsbl_feeds_check_dir(const char *dir, const char *host, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_dnsbl_feeds_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);

/* Register the DNSBL feeds probe on eng. Returns 0 on success. */
int holt_fp_dnsbl_feeds_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DNSBL_FEEDS_H */
