/*
 * src/c/filter_probe_netspark.h - NetSpark dynamic content filtering probe
 * (netsparkmobile.com).
 *
 * Dark unless credentials are configured via:
 *   HOLT_NETSPARK_SESSION_COOKIE (or HOLT_NETSPARK_TOKEN holding the session cookie,
 *   or legacy HOLT_NETSPARK_API_KEY)
 * Optional endpoint override:
 *   HOLT_NETSPARK_ENDPOINT (default https://www.netsparkmobile.com/mobile.php?my_block_host=)
 */
#ifndef HOLT_FILTER_PROBE_NETSPARK_H
#define HOLT_FILTER_PROBE_NETSPARK_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_NETSPARK_SLUG             "netspark"
#define HOLT_NETSPARK_DISPLAY_NAME     "NetSpark"
#define HOLT_NETSPARK_SOURCE           "netspark-api"
#define HOLT_NETSPARK_DEFAULT_ENDPOINT "https://www.netsparkmobile.com/mobile.php?my_block_host="

/* Return 1 if NetSpark credentials are configured, else 0. */
int holt_fp_netspark_is_configured(void);

/* Map a NetSpark numeric category ID to its canonical name, or NULL if unmapped. */
const char *holt_fp_netspark_cat_name(int cat_id);

/* Return 1 if a NetSpark numeric category ID is default-blocked, else 0. */
int holt_fp_netspark_is_blocked_cat(int cat_id);

/* Parse a NetSpark JSON lookup response carrying category_id / action into out. */
int holt_fp_netspark_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_netspark_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out);

/* Register the NetSpark probe on eng only when configured. Returns 0 on success, -1 if dark. */
int holt_fp_netspark_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_NETSPARK_H */
