/*
 * src/c/filter_probe_extruntime.h - Chrome extension runtime filter probe & pure parser.
 *
 * Evaluates verdicts produced by holyWisp's C11 Chrome extension runtime
 * (hw_ext_install_dir_seeded + libhw_v8.so + hw_ext_match_url_ex / bench_ext_dnr --probe).
 *
 * Enforces the honest-error contract:
 *   1. Install failure / malformed probe JSON -> HOLT_VERDICT_ERROR
 *   2. V8 runtime not attached when JS is required -> HOLT_VERDICT_ERROR
 *   3. JS init exception in v8_init_err / err[] even when install rc == 0 -> HOLT_VERDICT_ERROR
 *   4. Non-deciding / unseeded extension (0 rules and 0 blocking listeners) -> HOLT_VERDICT_ERROR
 *   5. Hardcoded catch-all rule (blocks clean canary too) or missing target URL -> HOLT_VERDICT_ERROR
 *   6. Unproven ALLOW: the extension logged a host error (its policy fetch failed), or it
 *      returned no action and registered no blocking listener, so nothing decided. ALLOW
 *      would be the absence of a policy rather than a verdict -> HOLT_VERDICT_ERROR.
 *
 * Never reports HOLT_VERDICT_ALLOW on any runtime error or non-deciding bundle.
 * A BLOCK or REDIRECT survives every guard, because a matched rule is direct evidence.
 * Zero hard link dependency on libholywisp-server; tests run offline via fixtures.
 */
#ifndef HOLT_FILTER_PROBE_EXTRUNTIME_H
#define HOLT_FILTER_PROBE_EXTRUNTIME_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_EXTRUNTIME_SOURCE "ext-runtime"
#define HOLT_EXTRUNTIME_MAX_ERR 256u

typedef enum holt_extruntime_action {
	HOLT_EXT_ACT_NONE = 0,
	HOLT_EXT_ACT_ALLOW,
	HOLT_EXT_ACT_ALLOW_ALL,
	HOLT_EXT_ACT_BLOCK,
	HOLT_EXT_ACT_REDIRECT,
	HOLT_EXT_ACT_UPGRADE_SCHEME,
	HOLT_EXT_ACT_MODIFY_HEADERS,
	HOLT_EXT_ACT_UNKNOWN
} holt_extruntime_action;

/*
 * Structured snapshot of a single extension runtime evaluation for one URL.
 * Mirrors the fields emitted by bench_ext_dnr --probe / extprobe.mjs and the
 * direct hw_ext_install_dir_seeded + hw_ext_match_url_ex C API.
 */
typedef struct holt_extruntime_snapshot {
	int install_ok;            /* 1 if hw_ext_install_dir_seeded returned 0 */
	char install_err[256];     /* non-empty on install failure */
	int v8_attached;           /* 1 if libhw_v8.so attached */
	char v8_init_err[256];     /* non-empty if js_snap.init_ext failed (even when install_ok == 1) */
	size_t static_rule_count;
	size_t dynamic_rule_count;
	size_t session_rule_count;
	size_t wr_blocking_count;  /* blocking webRequest.onBeforeRequest listeners registered */
	size_t host_error_count;   /* host-side errors the extension logged (policy fetch failures) */
	size_t managed_schema_keys; /* managed-storage policy keys the bundle declares */
	size_t seeded_managed_keys; /* managed-storage policy keys actually seeded */
	int target_found;          /* 1 if target URL was present in matches[] */
	holt_extruntime_action action;
	int32_t rule_id;
	char redirect_url[256];
	int catch_all_detected;    /* 1 if a clean canary URL matched the exact same blocking/redirect rule */
} holt_extruntime_snapshot;

/*
 * Injectable runner callback for holt_fp_extruntime_probe_check().
 * Populates json_out[0..json_cap-1] with bench_ext_dnr --probe JSON output.
 * Returns 0 on success, -1 on transport/exec error.
 */
typedef int (*holt_extruntime_runner_fn)(void *ud, const char *bundle_dir,
                                         const char *canonical_url,
                                         char *json_out, size_t json_cap,
                                         size_t *json_len_out);

typedef struct holt_extruntime_probe_cfg {
	char slug[32];
	char bundle_dir[512];
	holt_extruntime_runner_fn runner;
	void *runner_ud;
} holt_extruntime_probe_cfg;

/*
 * Map a holyWisp DNR action name ("none", "allow", "allowAllRequests", "block",
 * "redirect", "upgradeScheme", "modifyHeaders") to holt_extruntime_action.
 */
holt_extruntime_action holt_fp_extruntime_parse_action(const char *action_name);

/*
 * Pure classifier: evaluate a populated holt_extruntime_snapshot into out.
 * Always returns 0 on valid out pointer (encoding runtime faults as HOLT_VERDICT_ERROR
 * with out->category = "Probe error: <reason>"), or -1 if snap or out is NULL.
 */
int holt_fp_extruntime_eval_snapshot(const holt_extruntime_snapshot *snap,
                                     holt_filter_result *out);

/*
 * Pure parser: parse JSON produced by bench_ext_dnr --probe / extprobe.mjs for target_url
 * (and optional clean canary URL detection when example.com is present in matches[]),
 * then classify into out via holt_fp_extruntime_eval_snapshot().
 *
 * Returns 0 when out is populated (including honest HOLT_VERDICT_ERROR verdicts for all
 * five runtime error cases), or -1 only when out is NULL.
 */
int holt_fp_extruntime_parse_probe_json(const char *json, size_t len,
                                        const char *target_url,
                                        holt_filter_result *out);

/*
 * Provider callback matching holt_filter_provider_ops.check.
 * ud must point to a holt_extruntime_probe_cfg with a non-NULL runner.
 */
int holt_fp_extruntime_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Register an extension-runtime probe with eng under cfg->slug.
 * Copies cfg internally. Returns 0 on success, -1 on invalid arguments or OOM.
 */
int holt_fp_extruntime_register(holt_filter_engine *eng,
                                const holt_extruntime_probe_cfg *cfg);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_EXTRUNTIME_H */
