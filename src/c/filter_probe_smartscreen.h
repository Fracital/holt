/*
 * src/c/filter_probe_smartscreen.h - Microsoft Defender SmartScreen Navigate/1 probe.
 *
 * Route (POST JSON signed with PatentHash + shipped authId 6D2E7D9C-1334-4FC2-A549-5EC504F0E8F1):
 *   POST https://bf.smartscreen.microsoft.com/api/browser/Navigate/1
 *
 * Security-only classifier (Allowed, Untrusted, Phishing, Malicious).
 */
#ifndef HOLT_FILTER_PROBE_SMARTSCREEN_H
#define HOLT_FILTER_PROBE_SMARTSCREEN_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SMARTSCREEN_SLUG     "smartscreen"
#define HOLT_SMARTSCREEN_SOURCE   "ms-smartscreen"
#define HOLT_SMARTSCREEN_ENDPOINT "https://bf.smartscreen.microsoft.com/api/browser/Navigate/1"
#define HOLT_SMARTSCREEN_AUTH_ID  "6D2E7D9C-1334-4FC2-A549-5EC504F0E8F1"

/* Compute SmartScreen PatentHash Authorization header value ("SmartScreenHash <b64>"). */
int holt_fp_smartscreen_sign(const char *body, size_t body_len,
                             char *auth_hdr_out, size_t auth_cap);

int holt_fp_smartscreen_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_smartscreen_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);
int holt_fp_smartscreen_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SMARTSCREEN_H */
