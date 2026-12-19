/*
 * holt/client_guard.h - Holt client verification, extension-to-vendor mapping,
 * bot/automation scoring, fixed-length AEAD _cv cookies, signed challenge and pass tokens,
 * sticky daily cover pages, crawler rDNS verification, masked protobuf wire codec,
 * proof-of-work, replay/hold/pin/crowding/velocity state, and stateless Wisp handshake tickets.
 */
#ifndef HOLT_CLIENT_GUARD_H
#define HOLT_CLIENT_GUARD_H

#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_GUARD_WIRE_VER            2u
#define HOLT_GUARD_DOM_START_REQ       1u
#define HOLT_GUARD_DOM_START_RES       2u
#define HOLT_GUARD_DOM_FINISH_REQ      3u
#define HOLT_GUARD_DOM_FINISH_RES      4u
#define HOLT_GUARD_DOM_EXT_CORE        5u
#define HOLT_GUARD_DOM_EXT_DEEP        6u
#define HOLT_GUARD_DOM_WISP_REQ        7u
#define HOLT_GUARD_DOM_WISP_RES        8u

#define HOLT_GUARD_COOKIE_VERSION      0x03u
#define HOLT_GUARD_COOKIE_KIND_PASS    0x01u
#define HOLT_GUARD_COOKIE_KIND_DTEMP   0x02u
#define HOLT_GUARD_COOKIE_KIND_DPERM   0x03u
#define HOLT_GUARD_COOKIE_PLAIN_LEN    32u
#define HOLT_GUARD_PERM_DECOY_MAX_AGE  (400u * 24u * 3600u)
#define HOLT_GUARD_TEMP_DECOY_MAX_AGE  (7u * 24u * 3600u)

#define HOLT_GUARD_CHALLENGE_TTL_SEC   300
#define HOLT_GUARD_PASS_TTL_SEC        600
#define HOLT_GUARD_MIN_GATE_MS         180

#define HOLT_GUARD_WISP_DEFAULT_TTL    1800u
#define HOLT_GUARD_WISP_MIN_TTL        60u
#define HOLT_GUARD_WISP_MAX_TTL        86400u

#define HOLT_GUARD_HOLD_THRESHOLD      5u
#define HOLT_GUARD_HOLD_WINDOW_SEC     (30 * 60)
#define HOLT_GUARD_HOLD_DURATION_SEC   (2 * 60 * 60)
#define HOLT_GUARD_CROWDING_LIMIT      10u
#define HOLT_GUARD_NONCE_RING_CAP      2048u
#define HOLT_GUARD_IP_TABLE_CAP        1024u
#define HOLT_GUARD_PIN_TABLE_CAP       1024u
#define HOLT_GUARD_CROWD_TABLE_CAP     1024u
#define HOLT_GUARD_VEL_TABLE_CAP       512u
#define HOLT_GUARD_VEL_RING_CAP        32u
#define HOLT_GUARD_CRAWLER_CACHE_CAP   512u
#define HOLT_GUARD_CRAWLER_POS_TTL_SEC (6 * 3600)
#define HOLT_GUARD_CRAWLER_NEG_TTL_SEC (10 * 60)

// Bot detection bitmask flags.
#define HOLT_GBOT_WEBDRIVER            (1u << 0)
#define HOLT_GBOT_HEADLESS_UA          (1u << 1)
#define HOLT_GBOT_AUTOMATION_GLOBALS   (1u << 2)
#define HOLT_GBOT_MISSING_CHROME_OBJ   (1u << 3)
#define HOLT_GBOT_ZERO_PLUGINS_LANGS   (1u << 4)
#define HOLT_GBOT_SOFTWARE_WEBGL       (1u << 5)
#define HOLT_GBOT_ZERO_VIEWPORT        (1u << 6)
#define HOLT_GBOT_TAMPERED_PROTOTYPE   (1u << 7)
#define HOLT_GBOT_PERMISSIONS_ANOMALY  (1u << 8)
#define HOLT_GBOT_TIMING_ANOMALY       (1u << 9)

enum holt_guard_purpose {
	HOLT_GPURP_GATE = 0,
	HOLT_GPURP_WISP,
	HOLT_GPURP_SIGNUP,
	HOLT_GPURP_LOGIN,
	HOLT_GPURP_SYNC,
	HOLT_GPURP_DAILY
};

typedef struct holt_guard_ext_entry {
	const char *ext_id;      // 32-char Chrome Web Store extension ID
	const char *probe_path;  // Resource path probed via chrome-extension://<id>/<path>
	const char *vendor_slug; // Holt vendor slug (or informational vendor name)
	const char *label;       // Human-readable name
	int is_teacher;          // 1 if teacher/admin extension triggers cover pin
	int has_live_probe;      // 1 if vendor_slug maps to a live Holt filter vendor
} holt_guard_ext_entry;

typedef struct holt_guard_ext_pair {
	char id[40];
	char path[128];
} holt_guard_ext_pair;

typedef struct holt_guard_edu_cover {
	const char *slug;
	const char *title;
	const char *subject;
	const char *description;
	const char *objectives[3];
	const char *sec1_heading;
	const char *sec1_body;
	const char *sec2_heading;
	const char *sec2_body;
	const char *vocab_term[3];
	const char *vocab_def[3];
	const char *questions[2];
} holt_guard_edu_cover;

typedef struct holt_guard_wisp_verify_result {
	int ok;
	char reason[16];
	char nonce[16];
	int64_t exp_ms;
	int ip_match;
} holt_guard_wisp_verify_result;

typedef struct holt_guard_detect_result {
	char vendors[24][32];
	size_t vendor_count;
	char detected_exts[32][33];
	size_t detected_ext_count;
	int teacher_detected;
	int filter_vendor_referer;
	int permanent_decoy_referer;
	int scraper_ua;
	int header_anomaly;
	int decoy_recommended;
	uint32_t bot_flags;
	int bot_score;
	const char *risk_level;         // "low", "medium", "high", "critical"
	const char *recommended_action; // "allow", "challenge", "cover"
} holt_guard_detect_result;

typedef struct holt_guard_crawler_result {
	int matched_ua;
	int verified;
	char crawler_name[32];
	char ptr_host[256];
	char reason[32];
} holt_guard_crawler_result;

// Optional resolver override for deterministic crawler rDNS/fDNS unit tests.
typedef struct holt_guard_dns_ops {
	int (*ptr_lookup)(void *ud, const char *ip, char *host_out, size_t host_cap);
	int (*fwd_match)(void *ud, const char *hostname, const char *expected_ip);
	void *ud;
} holt_guard_dns_ops;

typedef struct holt_guard_stats {
	uint64_t gate_starts;
	uint64_t gate_passes;
	uint64_t gate_fails;
	uint64_t decoy_serves;
	uint64_t decoy_pins;
	uint64_t ip_holds;
	uint64_t crawler_checks;
	uint64_t crawler_verified;
	uint64_t wisp_tickets_minted;
	uint64_t wisp_tickets_verified;
	uint64_t detect_calls;
	uint64_t unblocked_calls;
} holt_guard_stats;

typedef struct holt_guard_state holt_guard_state;

// ---- Purpose and challenge intensity helpers --------------------------------------------------

const char *holt_guard_purpose_name(enum holt_guard_purpose p);
int holt_guard_purpose_parse(const char *s, enum holt_guard_purpose *out);
uint32_t holt_guard_challenge_rounds(int intensity);

// ---- State lifecycle, durable backends, replay, holds, pins, crowding, velocity, telemetry ----

holt_guard_state *holt_guard_state_new(void);
void holt_guard_state_free(holt_guard_state *st);
// Attaches borrowed Redis and Postgres handles. Caller retains ownership.
void holt_guard_state_set_backends(holt_guard_state *st, hw_redis_client *redis, hw_pg_pool *pg);
void holt_guard_reset(holt_guard_state *st);

// Returns 1 if nonce was freshly recorded, 0 if replayed.
int holt_guard_nonce_consume(holt_guard_state *st, const char *nonce, int64_t now_sec,
                             int64_t ttl_sec);

// Records an automated failure for ip. Returns 1 if the IP is now held (5 strikes / 30 min).
int holt_guard_record_failure(holt_guard_state *st, const char *ip, int is_fleet,
                              int64_t now_sec);
int holt_guard_is_ip_held(holt_guard_state *st, const char *ip, int64_t now_sec);

// Pins an IP or device bind to serve educational cover pages (permanent=1 for 400d, else 7d).
void holt_guard_pin_decoy(holt_guard_state *st, const char *key, int permanent, int64_t now_sec);
// Returns 0 if not pinned, 1 if temp-pinned, 2 if permanently pinned.
int holt_guard_is_pinned(holt_guard_state *st, const char *key, int64_t now_sec);

// Records a principal/session for fingerprint tm. Returns 1 if crowded (>10 distinct principals).
int holt_guard_crowd_record(holt_guard_state *st, const char *tm, const char *principal,
                            int64_t now_sec, size_t *distinct_out);

// Records a request timestamp and path for per-IP velocity tracking.
// Computes inter-arrival coefficient of variation (stddev/mean) and distinct path count.
int holt_guard_velocity_record(holt_guard_state *st, const char *ip, const char *path,
                               int64_t now_ms, double *cv_out, size_t *distinct_paths_out);

void holt_guard_stat_inc(holt_guard_state *st, int which);
void holt_guard_stats_snapshot(holt_guard_state *st, holt_guard_stats *out);
int holt_guard_stats_to_json(holt_guard_state *st, char *out, size_t out_cap);

// Profile/device correlation helpers backed by hw_pg_pool when attached.
int holt_guard_profile_key(const char *secret, const char *tm, const char *gpu, char out[33]);
int holt_guard_device_key(const char *secret, const char *ip_net, const char *ua_fam,
                          const char *tm, char out[33]);
int holt_guard_record_check(holt_guard_state *st, const char *user_id, const char *ip_net,
                            const char *ua_fam, const char *purpose, const char *status,
                            const char *source, const char *profile_k, const char *device_k,
                            uint32_t bot_flags, int64_t now_sec);
int holt_guard_related(holt_guard_state *st, const char *profile_k, const char *device_k,
                       char *out_json, size_t out_cap);
int holt_guard_same_profile(holt_guard_state *st, const char *profile_k,
                            char *out_json, size_t out_cap);
int holt_guard_for_user(holt_guard_state *st, const char *user_id,
                        char *out_json, size_t out_cap);
int holt_guard_gate_sources(holt_guard_state *st, char *out_json, size_t out_cap);

enum holt_guard_stat_id {
	HOLT_GSTAT_GATE_STARTS = 0,
	HOLT_GSTAT_GATE_PASSES,
	HOLT_GSTAT_GATE_FAILS,
	HOLT_GSTAT_DECOY_SERVES,
	HOLT_GSTAT_DECOY_PINS,
	HOLT_GSTAT_IP_HOLDS,
	HOLT_GSTAT_CRAWLER_CHECKS,
	HOLT_GSTAT_CRAWLER_VERIFIED,
	HOLT_GSTAT_WISP_MINTED,
	HOLT_GSTAT_WISP_VERIFIED,
	HOLT_GSTAT_DETECT_CALLS,
	HOLT_GSTAT_UNBLOCKED_CALLS
};

// ---- Extension-to-vendor catalog --------------------------------------------------------------

const holt_guard_ext_entry *holt_guard_ext_catalog(size_t *count_out);
const holt_guard_ext_entry *holt_guard_ext_lookup(const char *ext_id);
const char *holt_guard_ext_catalog_version(void);
int holt_guard_ext_hash_entries(const holt_guard_ext_entry *entries, size_t count, char out[13]);
size_t holt_guard_ext_list_parts(int deep,
                                 const holt_guard_ext_pair **primary_out, size_t *primary_count_out,
                                 const holt_guard_ext_pair **timed_out, size_t *timed_count_out);
int holt_guard_is_teacher_ext(const char *ext_id);

size_t holt_guard_map_extensions(const char *const *ext_ids, size_t ext_count,
                                 int live_only,
                                 char vendors_out[][32], size_t max_vendors,
                                 int *teacher_detected_out);

// ---- Referrer, UA, header anomaly, and bot-flag classifiers -----------------------------------

int holt_guard_is_filter_vendor_referer(const char *referer);
int holt_guard_is_permanent_decoy_referer(const char *referer);
int holt_guard_is_obvious_scraper_ua(const char *ua);
int holt_guard_ua_family(const char *ua, char *out, size_t cap);
int holt_guard_bot_score(uint32_t mask);
const char *holt_guard_risk_level(int score, int teacher_or_ref);
size_t holt_guard_bot_flag_names(uint32_t mask, const char **names_out, size_t cap);

void holt_guard_evaluate_detection(const char *const *ext_ids, size_t ext_count,
                                   uint32_t bot_flags,
                                   const char *referer,
                                   const char *user_agent,
                                   const char *accept_language,
                                   const char *sec_fetch_mode,
                                   holt_guard_detect_result *out);

// ---- Verified crawler rDNS + fDNS check -------------------------------------------------------

int holt_guard_is_private_or_reserved_ip(const char *raw_ip);
void holt_guard_verify_crawler(const char *ua, const char *ip,
                               const holt_guard_dns_ops *dns_ops,
                               holt_guard_crawler_result *out);
void holt_guard_verify_crawler_cached(holt_guard_state *st, const char *ua, const char *ip,
                                      const holt_guard_dns_ops *dns_ops, int64_t now_sec,
                                      holt_guard_crawler_result *out);

// ---- Deterministic JS execution proof-of-work -------------------------------------------------

int holt_guard_compute_proof(const char *nonce, const char *salt, uint32_t rounds,
                             const char *tm, uint32_t bot_mask, const char *build_salt,
                             char out_hex[33]);

// ---- Masked Protobuf wire codec (ACTIVE / LEGACY dual-key) ------------------------------------

void holt_guard_wire_mask(const uint8_t *in, uint8_t *out, size_t len,
                          const uint8_t salt[16], uint32_t domain, int legacy);
uint32_t holt_guard_wire_tag32(const uint8_t *plain, size_t len,
                               const uint8_t salt[16], uint32_t domain, int legacy);
int holt_guard_wire_wrap(const uint8_t *plain, size_t plain_len,
                         uint32_t domain, int legacy,
                         const uint8_t salt[16], const uint8_t *pad, size_t pad_len,
                         uint64_t ts_ms,
                         uint8_t *out, size_t out_cap);
int holt_guard_wire_unwrap(const uint8_t *raw, size_t raw_len,
                           uint32_t domain, int legacy,
                           uint8_t *plain_out, size_t plain_cap);
// Tries active key then legacy key (domains 7 and 8 always use legacy key).
int holt_guard_wire_decode_auto(const uint8_t *raw, size_t raw_len,
                                uint32_t domain,
                                uint8_t *plain_out, size_t plain_cap,
                                int *legacy_out);

// Inner payload codecs for domains 1 to 8.
int holt_guard_wire_encode_json(const char *json, uint32_t domain, int legacy,
                                size_t min_pad, size_t max_pad, uint64_t ts_ms,
                                uint8_t *out, size_t out_cap);
int holt_guard_wire_decode_json(const uint8_t *raw, size_t raw_len, uint32_t domain,
                                char *json_out, size_t json_cap, int *legacy_out);

int holt_guard_wire_encode_ext_list(const holt_guard_ext_pair *primary, size_t primary_count,
                                    const holt_guard_ext_pair *timed, size_t timed_count,
                                    int deep, int legacy, uint64_t ts_ms,
                                    uint8_t *out, size_t out_cap);
int holt_guard_wire_decode_ext_list(const uint8_t *raw, size_t raw_len, int deep, int legacy,
                                    holt_guard_ext_pair *primary_out, size_t max_primary,
                                    size_t *primary_count_out,
                                    holt_guard_ext_pair *timed_out, size_t max_timed,
                                    size_t *timed_count_out);

// Domains 7 and 8 always use the legacy wire key.
int holt_guard_wire_encode_wisp_req(const char *pass, const char *d, uint64_t ts_ms,
                                    uint8_t *out, size_t out_cap);
int holt_guard_wire_decode_wisp_req(const uint8_t *raw, size_t raw_len,
                                    char *pass_out, size_t pass_cap,
                                    char *d_out, size_t d_cap);
int holt_guard_wire_encode_wisp_res(int code, const char *token, uint64_t exp_ms,
                                    uint64_t ts_ms, uint8_t *out, size_t out_cap);
int holt_guard_wire_decode_wisp_res(const uint8_t *raw, size_t raw_len,
                                    int *code_out, char *token_out, size_t token_cap,
                                    uint64_t *exp_ms_out);

// ---- AEAD tokens (ChaCha20-Poly1305, dot-free base64url) --------------------------------------

int holt_guard_seal_token(const char *secret, const char *domain, const char *payload_json,
                          char *out, size_t out_cap);
int holt_guard_open_token(const char *secret, const char *domain, const char *token,
                          char *payload_out, size_t payload_cap);
int holt_guard_verify_pass(const char *secret, const char *token,
                           const char *user_agent, int64_t now_sec,
                           enum holt_guard_purpose *purpose_out, int64_t *exp_sec_out);

// ---- AEAD _cv cookies (ChaCha20-Poly1305, holt-cv-v3) -----------------------------------------

int holt_guard_seal_cv_cookie(const char *secret, uint8_t kind, uint32_t exp_sec,
                              const char *user_agent, char *val_out, size_t val_cap);
int holt_guard_open_cv_cookie(const char *secret, const char *val,
                              const char *user_agent, int64_t now_sec,
                              uint8_t *kind_out, uint32_t *exp_sec_out);
// Opens a _cv cookie without checking the UA binding so decoy cookies count after a UA change.
int holt_guard_inspect_cv_cookie(const char *secret, const char *val, int64_t now_sec,
                                 uint8_t *kind_out, uint32_t *exp_sec_out);
int holt_guard_format_pass_cookie(const char *secret, const char *user_agent,
                                  uint32_t hours, int64_t now_sec,
                                  char *hdr_out, size_t hdr_cap);
int holt_guard_format_decoy_cookie(const char *secret, const char *user_agent,
                                   int permanent, int64_t now_sec,
                                   char *hdr_out, size_t hdr_cap);
int holt_guard_read_cv_cookie(const char *cookie_header, char *val_out, size_t val_cap);

// ---- Sticky daily educational cover, gate HTML, and iframe host page --------------------------

const holt_guard_edu_cover *holt_guard_pick_sticky_cover(const char *host, const char *day_utc);
int holt_guard_render_decoy_html(const char *host, const char *day_utc,
                                 char *out, size_t out_cap);
int holt_guard_render_gate_html(const char *host, const char *day_utc,
                                const char *mount_prefix,
                                char *out, size_t out_cap);
int holt_guard_render_iframe_html(const char *mount_prefix, char *out, size_t out_cap);

// ---- Stateless HMAC-SHA256 Wisp handshake tickets (holt-wisp-v1) ------------------------------

int holt_guard_normalize_wisp_net(const char *raw_ip, char *out, size_t cap);
int holt_guard_mint_wisp_ticket(const char *secret, const char *user_agent,
                                const char *ip, uint32_t ttl_sec, int64_t now_ms,
                                char *token_out, size_t token_cap,
                                int64_t *exp_ms_out, char *nonce_out, size_t nonce_cap);
void holt_guard_verify_wisp_ticket(const char *raw_token, const char *secret,
                                   const char *user_agent, const char *ip,
                                   int check_ip, int64_t now_ms,
                                   holt_guard_wisp_verify_result *out);
void holt_guard_verify_wisp_ticket_multi(const char *raw_token,
                                         const char *const *secrets, size_t secret_count,
                                         const char *user_agent, const char *ip,
                                         int check_ip, int64_t now_ms,
                                         holt_guard_wisp_verify_result *out);
int holt_guard_extract_wisp_ticket(const char *uri, char *token_out, size_t token_cap);

// ---- Embeddable browser runtime JS (window.HoltClient) ----------------------------------------

int holt_guard_build_detect_js(char *out, size_t out_cap);

// ---- JSON catalog serializer ------------------------------------------------------------------

int holt_guard_catalog_to_json(char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_CLIENT_GUARD_H */
