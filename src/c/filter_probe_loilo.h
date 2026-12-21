/*
 * src/c/filter_probe_loilo.h - LoiLo Web Filters fallback categorization probe.
 *
 * Pure JSON parser + libcurl POST probe for the LoiLo fallback endpoint:
 *   POST https://n.loilo.tv/fallback_api/web_filtering/can_view
 *   Headers:
 *     Content-Type: application/json
 *   Body:
 *     {"url":"https://<host>/","language":"en","is_teacher":false}
 *
 * In student mode (is_teacher:false), LoiLo returns can:false both for real
 * blocked categories (e.g. ["Adult"], ["Gambling"]) and for uncategorized
 * domains (categories:["Uncategorized"] or categorizing:true). Only a
 * can:false reply that names at least one meaningful non-Uncategorized
 * category is treated as HOLT_VERDICT_BLOCK.
 */
#ifndef HOLT_FILTER_PROBE_LOILO_H
#define HOLT_FILTER_PROBE_LOILO_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_LOILO_SLUG         "loilo"
#define HOLT_LOILO_DISPLAY_NAME "LoiLo Web Filters"
#define HOLT_LOILO_ENDPOINT     "https://n.loilo.tv/fallback_api/web_filtering/can_view"
#define HOLT_LOILO_RESP_CAP     8192u

/*
 * Optional HTTP POST transport callback for deterministic unit testing.
 * Returns 0 on transport completion (setting *http_status_out and *resp_len_out),
 * or -1 on network error or timeout.
 */
typedef int (*holt_loilo_http_fn)(void *ud, const char *endpoint,
                                  const char *req_body, size_t req_len,
                                  char *resp_out, size_t resp_cap,
                                  size_t *resp_len_out, long *http_status_out);

/*
 * Parse a LoiLo fallback_api/web_filtering/can_view JSON response.
 *
 * Returns 0 on a valid LoiLo reply (populating out->verdict and out->category),
 * or -1 on NULL/empty/non-JSON/missing-can input (setting out->verdict to
 * HOLT_VERDICT_ERROR, never HOLT_VERDICT_BLOCK).
 */
int holt_fp_loilo_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe check with an injectable HTTP transport (NULL uses libcurl).
 * Returns 0 on success, -1 on invalid host, transport/timeout failure,
 * non-2xx HTTP status, empty body, or parse error.
 */
int holt_fp_loilo_probe_check_with_transport(holt_loilo_http_fn transport, void *transport_ud,
                                             const char *host, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 */
int holt_fp_loilo_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);

/*
 * Register the LoiLo probe with eng under slug "loilo".
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_loilo_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_LOILO_H */
