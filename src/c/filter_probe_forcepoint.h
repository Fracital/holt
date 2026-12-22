/*
 * src/c/filter_probe_forcepoint.h - Forcepoint URL Database category lookup probe.
 *
 * Public sitelookup.forcepoint.com is NXDOMAIN as of 2026-12-22, so this probe
 * stays dark unless credentials or a licensed feed URL are configured via:
 *   HOLT_FORCEPOINT_API_KEY + HOLT_FORCEPOINT_ENDPOINT
 *   or HOLT_FORCEPOINT_FEED_URL
 */
#ifndef HOLT_FILTER_PROBE_FORCEPOINT_H
#define HOLT_FILTER_PROBE_FORCEPOINT_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_FORCEPOINT_SLUG         "forcepoint"
#define HOLT_FORCEPOINT_DISPLAY_NAME "Forcepoint"
#define HOLT_FORCEPOINT_SOURCE       "forcepoint-api"

/* Return 1 if Forcepoint credentials or licensed feed URL are configured, else 0. */
int holt_fp_forcepoint_is_configured(void);

/* Map a Forcepoint SIEM numeric category ID to its canonical name, or NULL if unmapped. */
const char *holt_fp_forcepoint_cat_name(int cat_id);

/* Return 1 if a Forcepoint SIEM numeric category ID is default-blocked, else 0. */
int holt_fp_forcepoint_is_blocked_cat(int cat_id);

/* Parse a Forcepoint JSON lookup response carrying category_id / categories into out. */
int holt_fp_forcepoint_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_forcepoint_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out);

/* Register the Forcepoint probe on eng only when configured. Returns 0 on success, -1 if dark. */
int holt_fp_forcepoint_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_FORCEPOINT_H */
