/*
 * holt/chat_service.h - Holt C11 chat service, Discord bridge ingestion, event bus,
 * per-key fixed-window rate limiter, SSRF-safe partner avatar URL validator, and
 * hook HMAC-SHA256 signing/verification.
 *
 * Mirrors:
 *   - main/src/server/hook-signature.ts (X-Holt-Signature: t=<sec>,v1=<b64url>)
 *   - main/src/server/rate-limit.ts (per-key rate limiting with Retry-After)
 *   - main/src/server/events.ts (in-process + cross-process pub/sub fan-out + event_log)
 *   - main/src/server/partner-avatars.ts (SSRF-safe avatar URL validation + /avatars/<64hex>.webp)
 *   - main/src/server/holt-account-api.ts (POST /api/platform/<id>/identities & /forget)
 *   - main/src/server/discord-platform-relay.ts (signed platform relay payloads)
 *
 * Borrowed hw_pg_pool and hw_redis_client handles are never destroyed by this module.
 */
#ifndef HOLT_CHAT_SERVICE_H
#define HOLT_CHAT_SERVICE_H

#include "holt/bridge_db.h"
#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Hook signing (matches main/src/server/hook-signature.ts) --------------------------------

#define HOLT_HOOK_SIGNATURE_HEADER "x-holt-signature"
#define HOLT_HOOK_MAX_SKEW_SEC     300

/*
 * Sign a request body for the private hook between holt and a platform:
 *   "t=<now_sec>,v1=<base64url(HMAC-SHA256(secret, "<now_sec>.<body>"))>"
 *
 * Returns the length written (excluding NUL) on success, or -1 on invalid arguments or overflow.
 */
int holt_hook_sign_body(const char *secret, const void *body, size_t body_len,
                        int64_t now_sec, char *out, size_t out_cap);

/*
 * Verify an X-Holt-Signature header against `body` using `secret` within +/-300s of `now_sec`.
 * Uses constant-time comparison for the base64url HMAC digest.
 *
 * Returns 1 if valid, 0 otherwise.
 */
int holt_hook_verify_body(const char *secret, const void *body, size_t body_len,
                          const char *header, int64_t now_sec);

// ---- Thread-safe fixed-window per-key rate limiter -------------------------------------------

typedef struct holt_rate_limiter holt_rate_limiter;

typedef struct holt_rate_limit_result {
	int allowed;            /* 1 if allowed, 0 if rate-limited */
	uint32_t retry_after_s; /* Seconds until the current window resets (0 when allowed) */
	uint32_t remaining;     /* Remaining requests in the current window */
} holt_rate_limit_result;

/*
 * Create a bounded, thread-safe fixed-window per-key rate limiter.
 * `max_keys`: maximum tracked keys (0 defaults to 4096).
 * `limit`: maximum requests allowed per window (must be > 0).
 * `window_ms`: fixed window duration in milliseconds (must be > 0).
 */
holt_rate_limiter *holt_rate_limiter_new(size_t max_keys, uint32_t limit, uint64_t window_ms);
void holt_rate_limiter_free(holt_rate_limiter *rl);

/*
 * Check and record a request for `key` at monotonic timestamp `now_ms`.
 * Returns 1 if allowed, 0 if rate-limited, or -1 on invalid arguments.
 */
int holt_rate_limiter_check(holt_rate_limiter *rl, const char *key, uint64_t now_ms,
                            holt_rate_limit_result *out);

// ---- Thread-safe event bus (in-process + Redis pub/sub + optional Postgres event_log) --------

#define HOLT_EVENT_BRIDGE_OWNER          "discord:bridge"
#define HOLT_EVENT_DEFAULT_REDIS_CHANNEL "holt:rt:events"

typedef struct holt_event_bus holt_event_bus;

typedef struct holt_event {
	uint64_t seq;
	const char *owner_key;
	const char *type;
	const char *payload_json;
} holt_event;

typedef void (*holt_event_cb)(const holt_event *ev, void *ud);

typedef struct holt_event_bus_config {
	hw_redis_client *redis;    /* Borrowed; optional cross-process pub/sub fan-out */
	hw_pg_pool *pg;            /* Borrowed; optional Postgres event_log persistence */
	const char *redis_channel; /* NULL defaults to HOLT_EVENT_DEFAULT_REDIS_CHANNEL */
	const char *origin_tag;    /* Optional per-instance dedup tag; NULL auto-generates */
	int persist_event_log;     /* Non-zero to INSERT INTO event_log when pg != NULL */
} holt_event_bus_config;

holt_event_bus *holt_event_bus_new(const holt_event_bus_config *cfg);
void holt_event_bus_free(holt_event_bus *bus);

/*
 * Subscribe `cb` to events for `owner_key`. Returns a non-zero subscription id, or 0 on error.
 */
uint64_t holt_event_bus_subscribe(holt_event_bus *bus, const char *owner_key,
                                  holt_event_cb cb, void *ud);

/*
 * Remove a subscription by id. Returns 1 if removed, 0 if not found, -1 on invalid arguments.
 */
int holt_event_bus_unsubscribe(holt_event_bus *bus, uint64_t sub_id);

/*
 * Emit an event for `owner_key`. Assigns a monotonic seq, optionally inserts into Postgres
 * `event_log`, fans out to local subscribers, and publishes to Redis with the bus origin tag.
 * `payload_json` must be valid JSON (NULL defaults to "{}").
 *
 * Returns 0 on success (writing assigned seq to *seq_out if non-NULL), or -1 on error.
 */
int holt_event_bus_emit(holt_event_bus *bus, const char *owner_key, const char *type,
                        const char *payload_json, uint64_t *seq_out);

// ---- SSRF-safe partner avatar URL validator --------------------------------------------------

/*
 * Validate an untrusted partner avatar source URL:
 *   - HTTPS scheme only (default port or explicit :443 only)
 *   - No credentials ('@'), no control characters or whitespace, max 2048 bytes
 *   - Rejects IPv4/IPv6/numeric IP literals, single-label hosts, localhost, .localhost,
 *     .local, .internal, .lan, .home.arpa
 *
 * Returns 1 if safe and valid, 0 otherwise.
 */
int holt_validate_partner_avatar_url(const char *url);

// ---- Chat HTTP service (holt-chat.service) ---------------------------------------------------

typedef struct holt_platform_hook {
	char platform_id[33];
	char identity_namespace[33];
	char hook_secret[128];
	int trusted; /* 1 only for operator-run platforms (abulxt, abstract) */
} holt_platform_hook;

typedef struct holt_chat_service_config {
	hw_pg_pool *pg;                /* Borrowed; required for DB-backed routes */
	hw_redis_client *redis;        /* Borrowed; optional */
	holt_event_bus *bus;           /* Borrowed; optional */
	holt_rate_limiter *limiter;    /* Borrowed; optional */
	uint64_t (*now_ms)(void *ud);  /* Optional monotonic clock override */
	int64_t (*wall_sec)(void *ud); /* Optional wall-clock Unix epoch override */
	void *clock_ud;
	const holt_platform_hook *platforms;
	size_t platform_count;
} holt_chat_service_config;

/*
 * Dispatch chat service HTTP requests:
 *   - GET /api/discord/bridge/channels
 *   - GET, POST /api/discord/bridge/messages
 *   - GET, POST /api/discord/bridge/presence
 *   - GET, HEAD /avatars/<64-lowercase-hex>.webp (approved partner_avatar_image rows only)
 *   - POST /api/platform/<id>/identities (enforces X-Holt-Signature + platform namespace)
 *   - POST /api/platform/<id>/forget (enforces X-Holt-Signature + platform namespace)
 *
 * Returns 1 if handled, 0 if the path does not belong to the chat service, or -1 on error.
 */
int holt_chat_handle_http(const holt_chat_service_config *svc, const holt_http_req *req,
                          holt_http_resp *resp);

// ---- Discord bridge ingestion & platform relay (holt-discord.service) ------------------------

enum holt_discord_event_kind {
	HOLT_DISCORD_EVENT_MESSAGE_CREATE = 0,
	HOLT_DISCORD_EVENT_MESSAGE_UPDATE = 1,
	HOLT_DISCORD_EVENT_MESSAGE_DELETE = 2,
	HOLT_DISCORD_EVENT_REACTION_ADD = 3,
	HOLT_DISCORD_EVENT_REACTION_REMOVE = 4
};

typedef struct holt_discord_gateway_event {
	enum holt_discord_event_kind kind;
	const char *guild_id;           /* Optional guild snowflake */
	const char *channel_id;         /* Required channel snowflake */
	const char *discord_message_id; /* Required Discord message snowflake */
	const char *author_id;          /* Required for CREATE (stored as "discord:<id>") */
	const char *author_name;        /* Required for CREATE */
	const char *author_avatar;      /* Optional */
	const char *author_color;       /* Optional */
	const char *author_role;        /* Optional */
	int author_bot;
	const char *content;            /* Text for CREATE/UPDATE */
	const char *reply_to;           /* Optional */
	int16_t message_type;
	int32_t flags;
	const char *emoji;              /* Required for REACTION_ADD / REACTION_REMOVE */
	const char *reactor_key;        /* Required for REACTION_ADD / REACTION_REMOVE */
} holt_discord_gateway_event;

typedef struct holt_discord_ingest_result {
	int64_t message_id; /* Local discord_bridge_message.id (0 if none) */
	uint64_t event_seq; /* Assigned holt_event_bus sequence (0 if bus is NULL) */
} holt_discord_ingest_result;

/*
 * Ingest a Discord gateway message, update, delete, or reaction event into Postgres
 * (`discord_bridge_message` / `discord_bridge_reaction`) and emit the corresponding
 * bridge.* event on `bus` (if non-NULL).
 *
 * Returns 0 on success, or -1 on invalid arguments or database/bus error.
 */
int holt_discord_ingest_event(hw_pg_pool *pg, holt_event_bus *bus,
                              const holt_discord_gateway_event *ev,
                              holt_discord_ingest_result *out);

typedef struct holt_relay_payload {
	char path[64];       /* "/interaction" or "/event" */
	char signature[128]; /* X-Holt-Signature value */
	char *body;          /* Heap-allocated JSON body; release with holt_relay_payload_free() */
	size_t body_len;
} holt_relay_payload;

void holt_relay_payload_free(holt_relay_payload *p);

/*
 * Format and sign a platform relay payload matching main/src/server/discord-platform-relay.ts:
 *   - is_interaction != 0: path = "/interaction", body = {"interaction":<raw_json>}
 *   - is_interaction == 0: path = "/event", body = {"t":"<event_type>","d":<raw_json>}
 *
 * Returns 0 on success, or -1 on invalid arguments or allocation failure.
 */
int holt_discord_format_relay_payload(const char *hook_secret, int is_interaction,
                                      const char *event_type, const char *raw_json,
                                      int64_t now_sec, holt_relay_payload *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_CHAT_SERVICE_H */
