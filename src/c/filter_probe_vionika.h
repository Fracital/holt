/*
 * src/c/filter_probe_vionika.h - Vionika Web Filter URL classification probe.
 *
 * Route (POST JSON only):
 *   POST https://www.vionika.com/services/examine/domain
 *   Body: {"domainName":"<host>","key":"<key>","v":"1"}
 *
 * Uses the vendor-shipped extension key by default, overridable via HOLT_VIONIKA_KEY.
 * Category names come from the 46-entry categoriesList in the extension's options.js
 * (byte offset 13145). Unnamed numeric IDs are reported verbatim as numbers.
 */
#ifndef HOLT_FILTER_PROBE_VIONIKA_H
#define HOLT_FILTER_PROBE_VIONIKA_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_VIONIKA_SLUG        "vionika"
#define HOLT_VIONIKA_SOURCE      "vionika-api"
#define HOLT_VIONIKA_ENDPOINT    "https://www.vionika.com/services/examine/domain"
#define HOLT_VIONIKA_KEY_ENV     "HOLT_VIONIKA_KEY"
#define HOLT_VIONIKA_DEFAULT_KEY \
	"oz2erssx768cHfzDMOO1PsyIz2EaJsyDppqrwmHckoHsrGBOJ2tPkA=="

/* Look up a Vionika category title by numeric ID, or NULL if unnamed. */
const char *holt_fp_vionika_cat_name(int id);

/* Return the number of named categories in the Vionika options.js table (46). */
size_t holt_fp_vionika_cat_count(void);

/* Return 1 if id is in Vionika's prohibited set (1011, 1062, 10002, 10007, 1031, 1058). */
int holt_fp_vionika_is_prohibited(int id);

/*
 * Parse a Vionika /services/examine/domain JSON response into out.
 * resultCode 0 -> classify categories; -10 -> bad key error; -15 -> missing key error.
 * Returns 0 on success, -1 on error or non-zero resultCode.
 */
int holt_fp_vionika_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Probe callback matching holt_filter_provider_ops.check. */
int holt_fp_vionika_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);

/* Register the Vionika probe under slug "vionika". */
int holt_fp_vionika_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_VIONIKA_H */
