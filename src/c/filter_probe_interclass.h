/*
 * src/c/filter_probe_interclass.h - InterCLASS Filtering Service (ICFS) URL check probe.
 *
 * Pure JSON parser + libcurl POST probe for the InterCLASS extension API:
 *   POST https://wf.interclasscloud.com/url_check/v3
 *   Headers:
 *     Accept: application/json
 *     Cache-Control: no-cache
 *     Content-Type: application/json;charset=UTF-8
 *   Body:
 *     {"user_mailaddress":"probe@example.invalid","target_url":"https://<host>/",
 *      "category_list":"101,102,...,2403","alert_category_list":[],
 *      "org_id":-1,"group_id":-1,"parent_org_id":-1}
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_INTERCLASS_H
#define HOLT_FILTER_PROBE_INTERCLASS_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_INTERCLASS_SLUG         "interclass"
#define HOLT_INTERCLASS_DISPLAY_NAME "InterCLASS"
#define HOLT_INTERCLASS_ENDPOINT     "https://wf.interclasscloud.com/url_check/v3"
#define HOLT_INTERCLASS_RESP_CAP     4096u

/*
 * Parse an InterCLASS url_check/v3 JSON response.
 *
 * Expected shape:
 *   {"Category":["201"],"check_result":"BLOCK"}
 *   {"Category":[],"check_result":"PASS"}
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, API error statuses (INVALID_PARAM, NO_USER, DB_DEAD, etc.),
 * or malformed JSON.
 */
int holt_fp_interclass_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Map an InterCLASS numeric category ID (from filter_category.json) to an
 * English category name. Returns "Unknown" if the ID is out of range or not
 * in the table (never NULL).
 */
const char *holt_fp_interclass_cat_name(int id);

/*
 * Return 1 if the InterCLASS numeric category ID is in the default K-12
 * blocked category set, 0 otherwise.
 */
int holt_fp_interclass_cat_is_blocked(int id);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Performs the HTTP POST and feeds the response to holt_fp_interclass_parse_response().
 * Returns 0 on success, -1 on transport, HTTP, or parse error.
 */
int holt_fp_interclass_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Register the InterCLASS probe with eng under slug "interclass".
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_interclass_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_INTERCLASS_H */
