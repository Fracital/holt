/*
 * src/c/filter_probe_kiddoware.h - Kiddoware Safe Browser URL classification probe.
 *
 * Route (GET with vendor-shipped firebaseId and key from CRX apenkcejfcelomfjdnmcokpihikjonmh):
 *   GET https://kpsbproxy.kiddoware.com/?url=<url>&firebaseId=...&key=...&deviceId=...
 */
#ifndef HOLT_FILTER_PROBE_KIDDOWARE_H
#define HOLT_FILTER_PROBE_KIDDOWARE_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_KIDDOWARE_SLUG        "kiddoware"
#define HOLT_KIDDOWARE_SOURCE      "kiddoware-api"
#define HOLT_KIDDOWARE_ENDPOINT    "https://kpsbproxy.kiddoware.com/"
#define HOLT_KIDDOWARE_FIREBASE_ID "pXsDvB2aH1W6VnDFSWUXNPlekPi2"
#define HOLT_KIDDOWARE_KEY         "pANbhAvLsUFs/hefbg7DV1MeCImmML8718baEzD"

int holt_fp_kiddoware_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_kiddoware_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);
int holt_fp_kiddoware_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_KIDDOWARE_H */
