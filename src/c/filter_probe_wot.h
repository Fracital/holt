/*
 * src/c/filter_probe_wot.h - WOT (Web of Trust) URL classification probe.
 *
 * Step 1: GET https://user.api.mywot.com/v3/registerClient?nonce=...&lang=en-US&version=5.2.7
 * Step 2: POST https://score.mywot.com/scores with headers wid, iged (customEncode), dch: doef
 */
#ifndef HOLT_FILTER_PROBE_WOT_H
#define HOLT_FILTER_PROBE_WOT_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_WOT_SLUG         "wot"
#define HOLT_WOT_SOURCE       "wot-api"
#define HOLT_WOT_REGISTER_URL "https://user.api.mywot.com/v3/registerClient"
#define HOLT_WOT_SCORE_URL    "https://score.mywot.com/scores"

int holt_fp_wot_encode_iged(const char *host, char *out, size_t cap);
int holt_fp_wot_parse_response(const char *host, const char *body, size_t len,
                               holt_filter_result *out);
int holt_fp_wot_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out);
int holt_fp_wot_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_WOT_H */
