/*
 * holt/holt.h - Holt C11 backend static library (libholt.a) and shared holyWisp App/Module ABI.
 *
 * Designed to run both standalone and bundled directly inside libholywisp-server without
 * duplicating Redis or Postgres connection pools and without colliding with holywisp/ws.h
 * symbols (all HTTP/WS carrier types use the holt_* prefix).
 *
 * Threading:
 *   - holt_new() / holt_free() run on the main thread during startup/shutdown.
 *   - holt_on_http(), holt_on_ws(), holt_byod_resolve(), holt_allow_domain() are thread-safe
 *     and safe to invoke concurrently from holyWisp worker threads.
 *   - Shared hw_redis_client and hw_pg_pool handles injected via hw_app_ctx are borrowed;
 *     holt_free() unsubscribes any pub/sub listeners and never destroys borrowed pools.
 */
#ifndef HOLT_HOLT_H
#define HOLT_HOLT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Constants -------------------------------------------------------------------------------

#define HOLT_ABI_VERSION          1
#define HOLT_MAX_DOMAIN_LEN       253
#define HOLT_MAX_DOMAIN_LABELS    10
#define HOLT_MAX_HEADERS          32
#define HOLT_MAX_HEADER_LINE      1024
#define HOLT_MAX_PLATFORMS        32
#define HOLT_MAX_REVOKED_LIDS     128
#define HOLT_MAX_REGISTERED_LIDS  16
#define HOLT_MAX_STATIC_DOMAINS   64
#define HOLT_MAX_ROOMS            256
#define HOLT_MAX_ROOM_MEMBERS     128
#define HOLT_MAX_LICENSE_CHARS    2048

// Site capability bitmask for holt_byod_config.sites_mask (matches link_routes.lua cfg.sites).
#define HOLT_SITE_BIT_ABSTRACT    (1u << 0)
#define HOLT_SITE_BIT_FRACITAL    (1u << 1)
#define HOLT_SITE_BIT_STOMP       (1u << 2)
#define HOLT_SITE_BIT_HOLY        (1u << 3)
#define HOLT_SITE_BIT_KRUNK       (1u << 4)
#define HOLT_SITE_BIT_HOLYWISP    (1u << 5)
#define HOLT_SITE_BIT_SPLASH      (1u << 6)
#define HOLT_SITE_MASK_ALL        0x7Fu

// ---- Shared Redis client ABI (mirrors holyWisp's hw_redis RESP2/RESP3 client) ----------------

typedef struct hw_redis_client hw_redis_client;

typedef void (*hw_redis_pubsub_cb)(const char *channel, const char *msg, size_t msg_len, void *ud);

/*
 * Pluggable Redis vtable. When bundled inside libholywisp-server, holyWisp supplies its native
 * RESP2/RESP3 hw_redis handle (connected to terp.db:6380, DB 0) through these callbacks so
 * Holt and holyWisp share one Redis transport and pub/sub lifecycle.
 */
typedef struct hw_redis_ops {
	// HMGET key fields[0..field_count-1].
	// Fills vals_out[i] (malloc'd NUL-terminated string, or NULL on miss) and lens_out[i].
	// Returns 0 on success (caller frees each non-NULL vals_out[i]), -1 on I/O or protocol error.
	int (*hmget)(void *impl, const char *key, const char *const *fields, size_t field_count,
	             char **vals_out, size_t *lens_out);

	// GET key. Returns 1 if found (malloc'd NUL-terminated in *val_out), 0 if missing, -1 on error.
	int (*get)(void *impl, const char *key, char **val_out, size_t *len_out);

	// SET key val [PX ttl_ms]. ttl_ms == 0 means no expiry. Returns 0 on success, -1 on error.
	int (*set)(void *impl, const char *key, const void *val, size_t len, uint64_t ttl_ms);

	// DEL key. Returns number of deleted keys (>= 0), or -1 on error.
	int (*del)(void *impl, const char *key);

	// PUBLISH channel msg. Returns subscriber count (>= 0), or -1 on error.
	int (*publish)(void *impl, const char *channel, const void *msg, size_t len);

	// Optional pub/sub registration returning an opaque subscription handle in *sub_out
	// so holt_free() can call unsubscribe() before freeing its state.
	int (*subscribe)(void *impl, const char *channel, hw_redis_pubsub_cb cb, void *ud,
	                 void **sub_out);
	void (*unsubscribe)(void *impl, void *sub);

	// Optional destructor called only if hw_redis_client owns `impl`.
	void (*destroy)(void *impl);
} hw_redis_ops;

struct hw_redis_client {
	void *impl;
	const hw_redis_ops *ops;
	int owns_impl;
};

// Create a standalone TCP RESP2/RESP3 Redis client (defaults to terp.db:6380, DB 0, 200ms timeout).
hw_redis_client *hw_redis_client_new_tcp(const char *host, uint16_t port, const char *password,
                                         int db, int timeout_ms);
// Wrap an injected external Redis backend (e.g. holyWisp's hw_redis or a test double).
hw_redis_client *hw_redis_client_wrap(void *impl, const hw_redis_ops *ops, int owns_impl);
void hw_redis_client_free(hw_redis_client *rc);

// ---- Shared Postgres pool ABI (bounded pool shared with holyWisp domain services) ------------

typedef struct hw_pg_pool hw_pg_pool;

typedef struct hw_pg_row {
	char **cols;
	size_t col_count;
} hw_pg_row;

typedef struct hw_pg_result {
	hw_pg_row *rows;
	size_t row_count;
	size_t col_count;
	char err[256];
} hw_pg_result;

void hw_pg_result_free(hw_pg_result *res);

typedef struct hw_pg_pool_ops {
	// Execute a parameterized SQL query ($1, $2, ...). Returns 0 on success, -1 on error.
	int (*exec_params)(void *impl, const char *sql, int nparams, const char *const *params,
	                   hw_pg_result *out);
	// Return active / idle / max connection counts for diagnostics.
	void (*stats)(void *impl, size_t *active_out, size_t *idle_out, size_t *max_out);
	// Optional destructor called only if hw_pg_pool owns `impl`.
	void (*destroy)(void *impl);
} hw_pg_pool_ops;

struct hw_pg_pool {
	void *impl;
	const hw_pg_pool_ops *ops;
	int owns_impl;
};

// Create a bounded libpq-backed Postgres pool (supports keyword/value and postgresql:// URIs).
// Returns NULL if libpq is unavailable or parameters are invalid.
hw_pg_pool *hw_pg_pool_new_libpq(const char *conninfo, size_t max_conns, int connect_timeout_s);
// Wrap an injected external Postgres pool (shared with holyWisp or a test double).
hw_pg_pool *hw_pg_pool_wrap(void *impl, const hw_pg_pool_ops *ops, int owns_impl);
void hw_pg_pool_free(hw_pg_pool *pool);

// ---- HTTP / WebSocket worker-loop ABI (collision-free with holywisp/ws.h) --------------------

typedef struct holt_http_header {
	const char *name;
	const char *value;
} holt_http_header;

typedef struct holt_http_req {
	const char *method;       // "GET", "POST", "OPTIONS", ...
	const char *path;         // request target without query string
	const char *query;        // query string without leading '?', or ""
	const char *host;         // Host header value
	const char *client_ip;    // Verified peer IP resolved by holyWisp (never spoofed X-Real-IP)
	const holt_http_header *headers;
	size_t header_count;
	const uint8_t *body;
	size_t body_len;
} holt_http_req;

typedef struct holt_http_resp {
	int status;
	char content_type[128];
	char extra_headers[HOLT_MAX_HEADERS][HOLT_MAX_HEADER_LINE];
	size_t extra_header_count;
	uint8_t *body;
	size_t body_len;
	size_t body_cap;
} holt_http_resp;

void holt_http_resp_init(holt_http_resp *resp);
void holt_http_resp_free(holt_http_resp *resp);
int holt_http_resp_set_header(holt_http_resp *resp, const char *name, const char *value);
int holt_http_resp_set_body(holt_http_resp *resp, const void *data, size_t len);
int holt_http_resp_set_json(holt_http_resp *resp, int status, const char *json);

// Case-insensitive lookup in req->headers. Returns NULL if absent.
const char *holt_http_req_header(const holt_http_req *req, const char *name);

enum holt_ws_opcode {
	HOLT_WS_OPEN = 0,
	HOLT_WS_TEXT = 1,
	HOLT_WS_BINARY = 2,
	HOLT_WS_CLOSE = 8,
	HOLT_WS_PING = 9,
	HOLT_WS_PONG = 10
};

typedef struct holt_ws_frame {
	enum holt_ws_opcode opcode;
	const uint8_t *data;
	size_t len;
} holt_ws_frame;

typedef struct holt_ws_conn holt_ws_conn;

// Send/close callbacks provided by holyWisp's worker loop (must be thread-safe for cross-worker
// dispatch, e.g. posting to the target connection's hw_loop).
typedef int (*holt_ws_send_fn)(holt_ws_conn *conn, enum holt_ws_opcode opcode,
                               const uint8_t *data, size_t len);
typedef void (*holt_ws_close_fn)(holt_ws_conn *conn, uint16_t code, const char *reason);

struct holt_ws_conn {
	uint64_t conn_id;
	const char *path;         // e.g. "/room/lobby" or "/systemya/_holt/api/rt"
	const char *query;        // Optional query string (e.g. "token=...")
	const char *client_ip;    // Verified peer IP resolved by holyWisp
	const char *bearer_token; // Optional Holt Bearer session token (never cookies)
	const char *license_hdr;  // Optional X-Holt-License header (proxy embedding)
	holt_ws_send_fn send;
	holt_ws_close_fn close;
	void *transport_ud;       // Opaque worker/transport state
	void *app_ud;             // Opaque per-connection Holt state
};

// ---- Shared App Context injected by holyWisp at module init ----------------------------------

typedef struct hw_app_ctx hw_app_ctx;

typedef int (*hw_app_http_fn)(void *module_state, const holt_http_req *req, holt_http_resp *resp);
typedef int (*hw_app_ws_fn)(void *module_state, holt_ws_conn *conn, const holt_ws_frame *frame);

struct hw_app_ctx {
	uint32_t abi_version;         // Must be HOLT_ABI_VERSION
	hw_redis_client *redis;       // Shared RESP2/RESP3 client (terp.db:6380, DB 0)
	hw_pg_pool *pg;               // Shared bounded Postgres pool (terp.db)
	// Optional monotonic clock override (ms) for TTL caches; NULL = CLOCK_MONOTONIC.
	uint64_t (*now_ms)(void *clock_ud);
	// Optional wall-clock Unix epoch override (seconds) for JWT iat/exp; NULL = time(NULL).
	int64_t (*wall_sec)(void *clock_ud);
	void *clock_ud;
	// Registered module callbacks populated by holt_bind_app().
	hw_app_http_fn on_http;
	hw_app_ws_fn on_ws;
	void *module_state;
};

// ---- BYOD Domain Routing (replaces link_routes.lua) ------------------------------------------

enum holt_byod_site {
	HOLT_SITE_ABSTRACT = 0,
	HOLT_SITE_FRACITAL,
	HOLT_SITE_STOMP,
	HOLT_SITE_HOLY,
	HOLT_SITE_KRUNK,
	HOLT_SITE_HOLYWISP, // Placeholder for unregistered domains
	HOLT_SITE_SPLASH
};

const char *holt_byod_site_name(enum holt_byod_site site);
// Parse stored site string ("abstract", "fracital", "stomp", "holy", "krunk").
// Returns 1 on valid stored site, 0 otherwise.
int holt_byod_site_parse(const char *name, enum holt_byod_site *out);

typedef struct holt_byod_config {
	uint32_t fresh_ttl_s;          // default 30
	uint32_t stale_ttl_s;          // default 86400 (24h)
	uint32_t retry_ttl_s;          // default 5
	uint32_t down_ttl_s;           // default 2
	size_t max_entries;            // default 4096
	uint32_t sites_mask;           // default HOLT_SITE_MASK_ALL (unavailable sites fall back to abstract)
	enum holt_byod_site default_site;     // default HOLT_SITE_HOLYWISP
	enum holt_byod_site unavailable_site; // default HOLT_SITE_ABSTRACT
	char redis_hash[64];           // default "linkroute:v1"
	char invalidation_channel[64]; // default "linkroute:invalidate" ("" = disabled)
} holt_byod_config;

// ---- On-demand TLS Domain Approval Gate (replaces 172.16.5.62:8822/ask) ----------------------

enum holt_domain_decision {
	HOLT_DOMAIN_DENY = 0,
	HOLT_DOMAIN_ALLOW = 1,
	HOLT_DOMAIN_ERROR = -1
};

typedef struct holt_domain_gate_config {
	uint32_t positive_ttl_s;      // default 300
	uint32_t negative_ttl_s;      // default 30
	size_t max_entries;           // default 4096
	char cert_key_pattern[128];   // default "auto-ssl:%s:latest"
	char acme_key_pattern[128];   // default "holywisp:acme:%s"
	// Optional static allowlist (mirrors edge nginx static names: krunkio, fracital, etc.).
	char static_allow_domains[HOLT_MAX_STATIC_DOMAINS][HOLT_MAX_DOMAIN_LEN + 1];
	size_t static_allow_count;
	// Optional live DNS A/AAAA check callback (returns 1 if domain points to edge LB, 0 if not, -1 on error).
	int (*dns_check)(const char *domain, void *ud);
	void *dns_ud;
	// Optional ACME order trigger invoked once per single-flight miss when a domain is approved
	// but has no cached cert yet. Returns 0 on success, -1 on error.
	int (*on_acme_order)(const char *domain, void *ud);
	void *acme_ud;
} holt_domain_gate_config;

// ---- Licensing, Platform & Auth Config -------------------------------------------------------

typedef struct holt_platform_config {
	char id[33];                  // slug: [a-z][a-z0-9-]{0,31}
	char name[64];
	char identity_namespace[33];
	int trusted;                  // 1 only for operator-run platforms (abulxt, abstract)
	int chat_enabled;
	char default_guild[32];
	// Optional registered license lids (mirrors bridge.<platform>.license register).
	// When registered_lid_count > 0, ONLY these lids are accepted for this platform.
	char registered_lids[HOLT_MAX_REGISTERED_LIDS][65];
	size_t registered_lid_count;
} holt_platform_config;

typedef struct holt_config {
	char byod_token[128];         // Expected X-BYOD-Token shared secret
	char session_secret[128];     // HS256 secret for Holt Bearer sessions (min 32 bytes)
	int licensing_enabled;        // 1 = enforce X-Holt-License on all embed/platform paths
	char license_secret[128];     // HS256 secret for X-Holt-License tokens (min 32 bytes)
	char revoked_lids[HOLT_MAX_REVOKED_LIDS][65];
	size_t revoked_lid_count;
	holt_platform_config platforms[HOLT_MAX_PLATFORMS];
	size_t platform_count;
	holt_byod_config byod;
	holt_domain_gate_config gate;
} holt_config;

void holt_config_defaults(holt_config *cfg);

// ---- License & Session Verification Results --------------------------------------------------

enum holt_license_status {
	HOLT_LIC_OK = 0,
	HOLT_LIC_MISSING,
	HOLT_LIC_INVALID,
	HOLT_LIC_WRONG_PLATFORM,
	HOLT_LIC_EXPIRED,
	HOLT_LIC_REVOKED
};

typedef struct holt_license_info {
	char lid[65];
	char platform[33];
	int64_t issued_at;
	int64_t expires_at;           // 0 when non-expiring
	char note[201];
} holt_license_info;

typedef struct holt_principal {
	char key[164];                // "<namespace(<=32)>:<subject(<=128)>"
	char platform_id[33];
	char name[84];                // NAME_MAX = 80
	int email_verified;
	char avatar[256];             // Approved avatar URL (trusted platforms only)
	char avatar_source[256];      // Untrusted partner avatar URL (never shown directly)
	char tier[64];
	char discord_id[24];          // /^\d{15,22}$/ (trusted platforms only)
	int admin;
	int64_t issued_at;
	int64_t expires_at;
} holt_principal;

// ---- Main Holt Module Handle -----------------------------------------------------------------

typedef struct holt_ctx holt_ctx;

// Initialize Holt with an injected shared hw_app_ctx (Redis + Postgres pools).
// Does NOT take ownership of app->redis or app->pg.
holt_ctx *holt_new(const holt_config *cfg, hw_app_ctx *app);
void holt_free(holt_ctx *h);

// Bind Holt's HTTP and WebSocket callbacks into `app` for direct holyWisp worker dispatch.
void holt_bind_app(holt_ctx *h, hw_app_ctx *app);

// Worker-loop entry points (also wired via holt_bind_app).
// Returns 1 if handled, 0 if path is not owned by Holt (fall through to holyWisp), -1 on internal error.
int holt_on_http(void *module_state, const holt_http_req *req, holt_http_resp *resp);
int holt_on_ws(void *module_state, holt_ws_conn *conn, const holt_ws_frame *frame);

// Direct C API for holyWisp's TLS/router hot path (zero HTTP hop).
int holt_normalize_host(const char *host, char *out, size_t out_cap);
int holt_normalize_sni(const char *sni, char *out, size_t out_cap);
enum holt_byod_site holt_byod_resolve(holt_ctx *h, const char *host);
void holt_byod_invalidate(holt_ctx *h, const char *domain);

// On-demand TLS SNI approval gate with positive/negative cache and single-flight coalescing.
enum holt_domain_decision holt_allow_domain(holt_ctx *h, const char *sni);
void holt_domain_gate_invalidate(holt_ctx *h, const char *sni);

// ACME HTTP-01 challenge token store backed by shared Redis (cfg.gate.acme_key_pattern).
// Returns 1 if found, 0 if missing, -1 on error or invalid RFC 8555 token.
int holt_acme_get_token(holt_ctx *h, const char *token, char *out, size_t out_cap);
int holt_acme_set_token(holt_ctx *h, const char *token, const char *key_auth, uint64_t ttl_ms);

// Validation & signing helpers.
int holt_verify_byod_token(const holt_ctx *h, const char *token);
enum holt_license_status holt_check_license(const holt_ctx *h, const char *platform_id,
                                            const char *token, holt_license_info *out);
int holt_issue_session(const holt_ctx *h, const holt_principal *p, uint32_t ttl_s,
                       char *out, size_t out_cap);
int holt_verify_session(const holt_ctx *h, const char *token, holt_principal *out);
int holt_sign_principal(const holt_ctx *h, const holt_principal *p, char *out, size_t out_cap);
int holt_verify_principal(const holt_ctx *h, const char *header_val, holt_principal *out);

// Distributed edge ban check via shared Redis ("holt:ban:ip:<ip>").
// Returns 1 if banned, 0 if not banned, -1 on error.
int holt_is_ip_banned(holt_ctx *h, const char *client_ip);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_HOLT_H */
