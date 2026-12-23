/*
 * src/c/filter_probe_gaggle_rules.h - Gaggle offline Chrome MV3 declarativeNetRequest
 * category ruleset probe (rules JSON files and domain-groups JSON files).
 */
#ifndef HOLT_FILTER_PROBE_GAGGLE_RULES_H
#define HOLT_FILTER_PROBE_GAGGLE_RULES_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_GAGGLE_RULES_SLUG         "gaggle-rules"
#define HOLT_GAGGLE_RULES_DISPLAY_NAME "Gaggle DNR Rules"
#define HOLT_GAGGLE_RULES_SOURCE       "gaggle-dnr-rules"
#define HOLT_GAGGLE_RULES_DEFAULT_DIR  "/opt/holt/extensions/gaggle/rules"

/* Check whether host matches any ||domain^ urlFilter inside a Gaggle DNR JSON buffer. */
int holt_fp_gaggle_rules_match_json(const char *json, size_t len, const char *host);

/* Check host against all rules and domain-groups JSON files in rules_dir. */
int holt_fp_gaggle_rules_check_dir(const char *rules_dir, const char *host,
                                   holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_gaggle_rules_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/* Register the Gaggle DNR rules probe on eng. Returns 0 on success. */
int holt_fp_gaggle_rules_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_GAGGLE_RULES_H */
