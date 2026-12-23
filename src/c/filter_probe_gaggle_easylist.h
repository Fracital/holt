/*
 * src/c/filter_probe_gaggle_easylist.h - Gaggle bundled EasyList probe.
 *
 * Evidence: gaggle/unpacked/vendor/easylist/engine.bin (2,071,165 bytes,
 * serialized @ghostery/adblocker FiltersEngine v878; rejected at runtime
 * unless exported to .idx or text domain rules).
 *
 * Live edge index (/opt/holt/extensions/gaggle/easylist.idx):
 *   - Source: https://easylist.to/easylist/easylist.txt (retrieved 2026-12-23,
 *     not extracted from the archive engine.bin).
 *   - Coverage: 53,152 pure host-block (||domain^) rules only. Path/regex/
 *     subdomain-pattern rules (3,299), cosmetic rules (24,965), exception rules
 *     (754), and domain=/csp=/redirect= scoped rules (176) are dropped.
 *   - Override env: HOLT_GAGGLE_EASYLIST_FILE.
 */
#ifndef HOLT_FILTER_PROBE_GAGGLE_EASYLIST_H
#define HOLT_FILTER_PROBE_GAGGLE_EASYLIST_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_GAGGLE_EASYLIST_SLUG         "gaggle-easylist"
#define HOLT_GAGGLE_EASYLIST_DISPLAY_NAME "Gaggle EasyList"
#define HOLT_GAGGLE_EASYLIST_SOURCE       "gaggle-easylist"
#define HOLT_GAGGLE_EASYLIST_DEFAULT_PATH "/opt/holt/extensions/gaggle/easylist.idx"

/* Validate a serialized @ghostery/adblocker engine.bin header. Returns 1 if valid, else 0. */
int holt_fp_gaggle_easylist_valid_engine_header(const uint8_t *buf, size_t len);

/* Match host against an EasyList / adblock line buffer (||domain^ or bare domain per line). */
int holt_fp_gaggle_easylist_match_buf(const char *buf, size_t len, const char *host,
                                      holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_gaggle_easylist_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/* Register the Gaggle EasyList probe on eng. Returns 0 on success. */
int holt_fp_gaggle_easylist_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_GAGGLE_EASYLIST_H */
