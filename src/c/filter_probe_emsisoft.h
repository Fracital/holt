/*
 * src/c/filter_probe_emsisoft.h - Emsisoft Browser Security (Alomar) URL probe.
 *
 * Route (unauthenticated GET):
 *   GET https://alomar.emsisoft.com/api/v1/url/get/<UPPER_MD5("Kd3fIjAq" + lowercase_host)>
 *
 * Security-only (malicious/phishing/pup). Path-level matches on shared hosting or
 * URL shortener domains (github.com, drive.google.com, bit.ly, etc.) must not block
 * the bare host.
 */
#ifndef HOLT_FILTER_PROBE_EMSISOFT_H
#define HOLT_FILTER_PROBE_EMSISOFT_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_EMSISOFT_SLUG     "emsisoft"
#define HOLT_EMSISOFT_SOURCE   "emsisoft-alomar"
#define HOLT_EMSISOFT_ENDPOINT "https://alomar.emsisoft.com/api/v1/url/get"
#define HOLT_EMSISOFT_SALT     "Kd3fIjAq"

int holt_fp_emsisoft_hash_host(const char *host, char hex_out[33]);
int holt_fp_emsisoft_is_shared_host(const char *host);
int holt_fp_emsisoft_parse_response(const char *host, const char *body, size_t len,
                                    holt_filter_result *out);
int holt_fp_emsisoft_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out);
int holt_fp_emsisoft_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_EMSISOFT_H */
