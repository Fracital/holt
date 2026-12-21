/*
 * src/c/filter_probe_deledao.h - Deledao GetCategory URL check probe.
 *
 * Pure JSON parser + libcurl POST probe for the Deledao extension API:
 *   POST https://cc.deledao.com/GetCategory
 *   Headers:
 *     Content-Type: application/json
 *   Body:
 *     {"version":"1.2","auth":"56afc0786f82c9e6fc4d49b5e63789dd","hostlist":["<host>"]}
 *
 * Exposed as a standalone header so the coordinator can wire it into
 * filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_DELEDAO_H
#define HOLT_FILTER_PROBE_DELEDAO_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DELEDAO_SLUG         "deledao"
#define HOLT_DELEDAO_DISPLAY_NAME "Deledao"
#define HOLT_DELEDAO_ENDPOINT     "https://cc.deledao.com/GetCategory"
/*
 * Vendor-wide public API key shared by all Deledao deployments, not a per-tenant
 * secret. Verified 2026-12-20: the exact 32-hex literal appears independently in
 * three public repositories with no district context (shayderrr/idk
 * filters/deledao.js, zaka13alt/zakalinkbot checkers/filtercheck/check_filters.js,
 * and Sablinova/Sablinova-Cogs filtercheck/checker.py). Server-side validation
 * rejects empty, random 32-hex, and UUID-formatted tokens with HTTP 403; only
 * this shared client constant is accepted (also works on
 * POST https://tx.deledao.com/GetTextCategory).
 */
#define HOLT_DELEDAO_DEFAULT_AUTH "56afc0786f82c9e6fc4d49b5e63789dd"
#define HOLT_DELEDAO_RESP_CAP     65536u

/*
 * Map a Deledao numeric category ID to an English category name and set
 * *is_blocked to 1 if the category is blocked under K-12 policy, 0 otherwise.
 * Returns NULL if the ID is not in the table.
 */
const char *holt_fp_deledao_cat_name(int id, int *is_blocked);

/*
 * Parse a Deledao GetCategory JSON response.
 *
 * Expected shapes:
 *   {"Version":"1.2","DomainCategoryList":[]}
 *   {"Version":"1.2","DomainCategoryList":[{"Domain":"porn.com","Cats":[105],"Exp":"1d"}]}
 *   {"Cats":[51]}
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input or malformed JSON (setting out->verdict to HOLT_VERDICT_ERROR).
 */
int holt_fp_deledao_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Performs the HTTP POST and feeds the response to holt_fp_deledao_parse_response().
 * Returns 0 on success, -1 on transport, HTTP, or parse error.
 */
int holt_fp_deledao_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);

/*
 * Register the Deledao probe with eng under slug "deledao".
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_deledao_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DELEDAO_H */
