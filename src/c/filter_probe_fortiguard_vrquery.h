/*
 * src/c/filter_probe_fortiguard_vrquery.h - FortiGuard YouTube Video Rating API probe.
 *
 * Evidence: fortinet_forticlient_chromebook_webfilter/unpacked/service_worker.js
 *   - URL: https://wsfgd1.fortiguard.net:3400/service/vrquery
 *   - Params: protver=1.0&cltkey=<id>&clttype=chrome&type=vr&catver=10&vid=youtube:<video_id>
 *   - Response: JSON with status == 0 and data.category[0] (catver=10 numeric category ID)
 */
#ifndef HOLT_FILTER_PROBE_FORTIGUARD_VRQUERY_H
#define HOLT_FILTER_PROBE_FORTIGUARD_VRQUERY_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_FORTIGUARD_VRQUERY_SLUG         "fortiguard-vrquery"
#define HOLT_FORTIGUARD_VRQUERY_DISPLAY_NAME "FortiGuard Video Rating"
#define HOLT_FORTIGUARD_VRQUERY_SOURCE       "fortiguard-vrquery"
#define HOLT_FORTIGUARD_VRQUERY_URL          "https://wsfgd1.fortiguard.net:3400/service/vrquery"

/* Build a FortiGuard vrquery URL for a YouTube video ID. Returns 0 on success. */
int holt_fp_fortiguard_vrquery_build_url(const char *video_id, const char *cltkey,
                                         char *url_out, size_t cap);

/* Map a FortiGuard catver=10 numeric category ID to its canonical name, or NULL. */
const char *holt_fp_fortiguard_vr_cat_name(int cat_id);

/* Parse a FortiGuard vrquery JSON response (status + data.category[0]) into out. */
int holt_fp_fortiguard_vrquery_parse_response(const char *body, size_t len,
                                              holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_fortiguard_vrquery_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out);

/* Register the FortiGuard vrquery probe on eng. Returns 0 on success. */
int holt_fp_fortiguard_vrquery_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_FORTIGUARD_VRQUERY_H */
