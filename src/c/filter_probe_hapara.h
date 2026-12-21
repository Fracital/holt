/*
 * src/c/filter_probe_hapara.h - Hapara Filter (white-labeled Deledao) and
 * Hapara Highlights session state probe.
 *
 * Hapara Filter ships Deledao's extension (feahffpjnjlbbjjocajdmbbgbmplnpji,
 * referenced in Highlights v4.1.34 and v6.10.2, plus white-labeled extension
 * hpamladjhjimikgajbgjmcopoejbpnfp) talking to https://cc.deledao.com/GetCategory
 * with the vendor-global public demo constant. When HOLT_HAPARA_EMAIL is unset,
 * the hapara probe checks URLs against that Deledao endpoint with no credentials.
 *
 * When HOLT_HAPARA_EMAIL is set, the probe instead runs the Hapara Highlights
 * (aceopacgaepdcelohobicpffbbejnfac, v6.10.2) classroom session flow:
 *   1. POST https://api.hapara.com/admin/config/highlights
 *      Body: {"flags":[...],"emails":["<student_email>"]}
 *      Returns JSON array with ID, PrimaryEmail, HLBusURL, Valid, InvalidCode,
 *      Classes, WhiteList (array of regexes matched against the full URL).
 *
 *   2. POST https://api.hapara.com/hlstate/student/state
 *      Body: [{"ID":"<user_id>","Classes":[...]}]
 *      Returns {"Messages":[],"CurrentSessions":[...],"RecordingSessions":[]}.
 *
 *   3. WebSocket to HLBusURL (default wss://hl.hapara.com/watch/hl/student/):
 *      On open, sends:
 *        {"students":["<user_id>"],"instance_id":"<uuid>","domain":"<email_domain>"}
 *        {"type":"connection.ping"}
 *      Receives system.guidebrowsing (session.state.create / update / release)
 *      and system.pausesession (pausescreen.state.create / release).
 *
 * Optional environment variables:
 *   HOLT_HAPARA_EMAIL      Enrolled student email to switch to Highlights sessions.
 *   HOLT_HAPARA_API_BASE   Override Highlights API base URL (default "https://api.hapara.com").
 */
#ifndef HOLT_FILTER_PROBE_HAPARA_H
#define HOLT_FILTER_PROBE_HAPARA_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_HAPARA_SLUG              "hapara"
#define HOLT_HAPARA_DISPLAY_NAME      "Hapara"
#define HOLT_HAPARA_FILTER_SOURCE     "hapara-deledao"
#define HOLT_HAPARA_DELEDAO_EXT_ID    "feahffpjnjlbbjjocajdmbbgbmplnpji"
#define HOLT_HAPARA_WHITELABEL_EXT_ID "hpamladjhjimikgajbgjmcopoejbpnfp"
#define HOLT_HAPARA_DEFAULT_API_BASE  "https://api.hapara.com"
#define HOLT_HAPARA_DEFAULT_HLBUS    "wss://hl.hapara.com/watch/hl/student/"
#define HOLT_HAPARA_CONFIG_PATH      "/admin/config/highlights"
#define HOLT_HAPARA_STATE_PATH       "/hlstate/student/state"
#define HOLT_HAPARA_RESP_CAP         16384u

typedef struct holt_hapara_config {
	char user_id[128];
	char primary_email[256];
	char hl_bus_url[256];
	char invalid_code[64];
	char classes_json[1024];
	int valid;
	int whitelisted;
} holt_hapara_config;

/*
 * Return 1 if HOLT_HAPARA_EMAIL is set and non-empty, else 0.
 */
int holt_fp_hapara_is_configured(void);

/*
 * Match a Hapara WhiteList entry against canonical_url (regex, case-insensitive,
 * matching hlsessions J(e) new RegExp(entry.trim(), "ig").exec(url)). Falls back
 * to case-insensitive substring match against url/host if regex compilation fails.
 * Returns 1 on match, 0 otherwise.
 */
int holt_fp_hapara_match_whitelist(const char *pattern, const char *url, const char *host);

/*
 * Parse a POST /admin/config/highlights JSON response into out.
 * Checks WhiteList regex entries against canonical_url/host and sets out->whitelisted.
 * Returns 0 on success, -1 on invalid/empty input.
 */
int holt_fp_hapara_parse_config(const char *body, size_t len, const char *canonical_url,
                                const char *host, holt_hapara_config *out);

/*
 * Evaluate a /hlstate/student/state JSON body (with CurrentSessions[]) or a single
 * session object against canonical_url/host at timestamp now_ms (0 disables End
 * expiration checks). Populates out->verdict and out->category, and sets
 * *had_session_out to 1 if an active session was evaluated.
 * Returns 0 on success, -1 on invalid input.
 */
int holt_fp_hapara_eval_state(const char *body, size_t len, const char *canonical_url,
                              const char *host, int64_t now_ms, holt_filter_result *out,
                              int *had_session_out);

/*
 * Parse an HLBus WebSocket push frame (JSON). Handles:
 *   - type="system.guidebrowsing" with data.type="session.state.create" /
 *     "session.state.update" (evaluates data.Session) or "session.state.release"
 *   - type="system.pausesession" with data.type="pausescreen.state.create"
 *     (HOLT_VERDICT_WARN) or "pausescreen.state.release"
 *   - Raw CurrentSessions payload (delegates to holt_fp_hapara_eval_state)
 * Sets *handled_out to 1 if the frame carried a session decision, 0 for control
 * frames (connection.successful, connection.pong, etc.).
 * Returns 0 on valid JSON frame, -1 on invalid input.
 */
int holt_fp_hapara_parse_ws_message(const char *msg, size_t len, const char *canonical_url,
                                    const char *host, int64_t now_ms, holt_filter_result *out,
                                    int *handled_out);

/*
 * Build the HLBus WebSocket open handshake JSON:
 *   {"students":["<user_id>"],"instance_id":"<instance_id>","domain":"<domain>"}
 * Derives domain from email (part after '@') if email contains '@'.
 * Returns 0 on success, -1 on invalid input or buffer overflow.
 */
int holt_fp_hapara_build_ws_handshake(const char *user_id, const char *instance_id,
                                      const char *email, char *out, size_t cap);

/*
 * Evaluate an HTTP status and JSON body from Hapara Filter's Deledao
 * cc.deledao.com/GetCategory endpoint into out. Non-200 HTTP codes (including
 * 0 for transport failure and 401/403) and parse failures set HOLT_VERDICT_ERROR
 * and return -1.
 */
int holt_fp_hapara_eval_filter_http(long http_status, const char *body, size_t len,
                                    holt_filter_result *out);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * By default (when HOLT_HAPARA_EMAIL is unset), delegates to Hapara Filter's
 * Deledao cc.deledao.com/GetCategory endpoint using the vendor-global demo
 * constant. When HOLT_HAPARA_EMAIL is set, queries Highlights config/state and
 * HLBusURL instead. Returns 0 on success, -1 on error (with HOLT_VERDICT_ERROR).
 */
int holt_fp_hapara_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/*
 * Register the Hapara probe with eng under slug "hapara" when libcurl is
 * available. Uses zero-key Hapara Filter (Deledao) mode by default, or
 * Highlights session mode when HOLT_HAPARA_EMAIL is set.
 * Returns 0 if registered, 1 if skipped (no libcurl), or -1 on error.
 */
int holt_fp_hapara_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_HAPARA_H */
