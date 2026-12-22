/*
 * src/c/filter_probe_sophos_sxl4_t14.h - Sophos SXL4 T14 productivity category
 * taxonomy (14 T14 policy groups, 22 ProductivityCategory IDs, UniversalCategory
 * 50/52 fallbacks) from sophos_chrome_security/unpacked/src/utils/t14.js.
 */
#ifndef HOLT_FILTER_PROBE_SOPHOS_SXL4_T14_H
#define HOLT_FILTER_PROBE_SOPHOS_SXL4_T14_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SOPHOS_SXL4_T14_SLUG         "sophos-sxl4-t14"
#define HOLT_SOPHOS_SXL4_T14_DISPLAY_NAME "Sophos SXL4 T14"
#define HOLT_SOPHOS_SXL4_T14_SOURCE       "sophos-sxl4-t14"
#define HOLT_SOPHOS_SXL4_DEMO_ENDPOINT    "https://android.demo.sophosxl.net/lookup"

/* Map a Sophos SXL4 ProductivityCategory ID to its T14 group display name, or NULL. */
const char *holt_fp_sophos_sxl4_t14_cat_name(int productivity_cat_id);

/* Map a Sophos SXL4 UniversalCategory fallback ID (50, 52) to its T14 name, or NULL. */
const char *holt_fp_sophos_sxl4_t14_universal_name(int universal_cat_id);

/* Parse a Sophos SXL4 JSON/key-value lookup response carrying productivity/universal category IDs. */
int holt_fp_sophos_sxl4_t14_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_sophos_sxl4_t14_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/* Register the Sophos SXL4 T14 probe on eng. Returns 0 on success. */
int holt_fp_sophos_sxl4_t14_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SOPHOS_SXL4_T14_H */
