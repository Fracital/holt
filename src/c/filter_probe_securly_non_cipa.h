/*
 * src/c/filter_probe_securly_non_cipa.h - Securly Non-CIPA SHA-1 + bitmask blocklist probe.
 *
 * Evidence: securly-for-chromebooks-legacy/unpacked/securly.min.js
 *   - URL: http://cdn1.securly.com/non-cipa-encode.txt (override: HOLT_SECURLY_NON_CIPA_URL / HOLT_SECURLY_NON_CIPA_FILE)
 *   - Format: "<40-hex-sha1>,<bitmask_int>\n"
 *   - Bitmask: bit 3 (8) = Pornography, bit 4 (16) = Drugs, bit 5 (32) = Gambling
 */
#ifndef HOLT_FILTER_PROBE_SECURLY_NON_CIPA_H
#define HOLT_FILTER_PROBE_SECURLY_NON_CIPA_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SECURLY_NON_CIPA_SLUG         "securly-non-cipa"
#define HOLT_SECURLY_NON_CIPA_DISPLAY_NAME "Securly Non-CIPA"
#define HOLT_SECURLY_NON_CIPA_SOURCE       "securly-non-cipa-list"
#define HOLT_SECURLY_NON_CIPA_URL          "http://cdn1.securly.com/non-cipa-encode.txt"

/* Compute lowercase 40-char SHA-1 hex of host after lowercasing and stripping leading "www.". */
int holt_fp_securly_sha1_host(const char *host, char hex_out[41]);

/* Decode Securly Non-CIPA bitmask into human-readable category names. Returns matched bit count. */
int holt_fp_securly_non_cipa_format_mask(unsigned int mask, char *out, size_t cap);

/* Match host against an in-memory non-cipa-encode.txt buffer. */
int holt_fp_securly_non_cipa_match_buf(const char *buf, size_t len, const char *host,
                                       holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_securly_non_cipa_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/* Register the Securly Non-CIPA probe on eng. Returns 0 on success. */
int holt_fp_securly_non_cipa_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SECURLY_NON_CIPA_H */
