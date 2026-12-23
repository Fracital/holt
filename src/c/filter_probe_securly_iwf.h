/*
 * src/c/filter_probe_securly_iwf.h - Securly IWF SHA-1 blocklist probe.
 *
 * Evidence: securly-for-chromebooks-legacy/unpacked/securly.min.js
 *   - URL: http://cdn1.securly.com/iwf-encode.txt (override: HOLT_SECURLY_IWF_FILE)
 *   - Format: newline-separated 40-char lowercase hex SHA-1 digests
 */
#ifndef HOLT_FILTER_PROBE_SECURLY_IWF_H
#define HOLT_FILTER_PROBE_SECURLY_IWF_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SECURLY_IWF_SLUG         "securly-iwf"
#define HOLT_SECURLY_IWF_DISPLAY_NAME "Securly IWF"
#define HOLT_SECURLY_IWF_SOURCE       "securly-iwf-list"
#define HOLT_SECURLY_IWF_URL          "http://cdn1.securly.com/iwf-encode.txt"
#define HOLT_SECURLY_IWF_DEFAULT_PATH "/opt/holt/extensions/securly/iwf-encode.txt"

/* Match host against an in-memory iwf-encode.txt buffer. */
int holt_fp_securly_iwf_match_buf(const char *buf, size_t len, const char *host,
                                  holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_securly_iwf_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);

/* Register the Securly IWF probe on eng. Returns 0 on success. */
int holt_fp_securly_iwf_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SECURLY_IWF_H */
