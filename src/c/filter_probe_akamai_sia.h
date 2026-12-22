/*
 * src/c/filter_probe_akamai_sia.h - Akamai Secure Internet Access (SIA / ETP)
 * category lookup probe.
 *
 * Dark unless credentials are set via:
 *   HOLT_AKAMAI_SIA_TOKEN + HOLT_AKAMAI_SIA_HOST
 *   (or HOLT_AKAMAI_SIA_CLIENT_TOKEN + HOLT_AKAMAI_SIA_HOST)
 */
#ifndef HOLT_FILTER_PROBE_AKAMAI_SIA_H
#define HOLT_FILTER_PROBE_AKAMAI_SIA_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_AKAMAI_SIA_SLUG         "akamai-sia"
#define HOLT_AKAMAI_SIA_DISPLAY_NAME "Akamai SIA"
#define HOLT_AKAMAI_SIA_SOURCE       "akamai-sia-api"

/* Return 1 if Akamai SIA credentials are configured, else 0. */
int holt_fp_akamai_sia_is_configured(void);

/* Map an Akamai SIA / ETP numeric category ID to its canonical name, or NULL if unmapped. */
const char *holt_fp_akamai_sia_cat_name(int cat_id);

/* Return 1 if an Akamai SIA numeric category ID is default-blocked, else 0. */
int holt_fp_akamai_sia_is_blocked_cat(int cat_id);

/* Parse an Akamai SIA JSON lookup response carrying category_id / categories into out. */
int holt_fp_akamai_sia_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_akamai_sia_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out);

/* Register the Akamai SIA probe on eng only when configured. Returns 0 on success, -1 if dark. */
int holt_fp_akamai_sia_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_AKAMAI_SIA_H */
