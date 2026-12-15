/*
 * holt/bridge_db.h - Parameterized Postgres query helpers over the shared hw_pg_pool,
 * matching schema.sql 1:1 (chat_identity, chat_presence, discord_bridge_ban,
 * discord_bridge_channel, discord_bridge_message).
 *
 * All queries are parameterized ($1, $2, ...); no SQL string interpolation is performed.
 * Borrowed hw_pg_pool handles are never destroyed by these helpers.
 */
#ifndef HOLT_BRIDGE_DB_H
#define HOLT_BRIDGE_DB_H

#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DB_MAX_RECENT_LIMIT 100u

// ---- chat_identity (schema.sql: 002_holt_identity) -------------------------------------------

typedef struct holt_db_identity {
	char key[164];           // "<namespace(<=32)>:<subject(<=128)>"
	char platform[33];       // platform slug
	char name[84];           // display name (NAME_MAX = 80)
	char avatar[256];        // nullable in DB; "" when NULL
	char discord_id[24];     // nullable in DB; "" when NULL (trusted platforms only)
	int admin;               // 0 or 1
	int email_verified;      // 0 or 1
	char first_seen[64];     // timestamptz text (populated by holt_db_get_identity)
	char last_seen[64];      // timestamptz text (populated by holt_db_get_identity)
} holt_db_identity;

// Insert or update a chat_identity row. When ident->discord_id is non-empty, clears discord_id
// from any other identity holding it first.
// Returns 0 on success, -1 on invalid arguments or query error.
int holt_db_upsert_identity(hw_pg_pool *pool, const holt_db_identity *ident);

// Fetch a chat_identity row by primary key.
// Returns 1 if found (populates *out), 0 if not found, -1 on invalid arguments or query error.
int holt_db_get_identity(hw_pg_pool *pool, const char *key, holt_db_identity *out);

// ---- chat_presence (schema.sql: 002_holt_identity) -------------------------------------------

enum holt_presence_status {
	HOLT_PRESENCE_ONLINE = 0,
	HOLT_PRESENCE_IDLE = 1,
	HOLT_PRESENCE_DND = 2,
	HOLT_PRESENCE_INVISIBLE = 3
};

// Map enum to DB string ("online", "idle", "dnd", "invisible"), or NULL if out of range.
const char *holt_presence_status_name(enum holt_presence_status status);

// Parse exact DB status string into *out. Returns 1 on match, 0 otherwise.
int holt_presence_status_parse(const char *name, enum holt_presence_status *out);

// Upsert a chat_presence row for key.
// Returns 0 on success, -1 on invalid arguments or query error.
int holt_db_set_presence(hw_pg_pool *pool, const char *key, enum holt_presence_status status);

// Fetch persisted chat_presence status for key.
// Returns 1 if found (populates *out), 0 if not found, -1 on invalid arguments or query error.
int holt_db_get_presence(hw_pg_pool *pool, const char *key, enum holt_presence_status *out);

// ---- discord_bridge_ban (schema.sql: baseline + 003_site_subjects_to_ext) --------------------

enum holt_ban_subject_type {
	HOLT_BAN_SUBJECT_EXT = 0,
	HOLT_BAN_SUBJECT_IP = 1,
	HOLT_BAN_SUBJECT_DISCORD = 2
};

// Map enum to DB subject_type string ("ext", "ip", "discord"), or NULL if out of range.
const char *holt_ban_subject_type_name(enum holt_ban_subject_type subject_type);

// Parse exact subject_type string ("ext", "ip", "discord") into *out. Returns 1 on match, 0 otherwise.
int holt_ban_subject_type_parse(const char *name, enum holt_ban_subject_type *out);

// Check whether a subject has an active (non-revoked, non-expired) ban.
// `guild_id` may be NULL or "" for global-only checks (matches only rows with guild_id IS NULL);
// non-empty `guild_id` matches global rows plus rows scoped to that guild.
// If `reason_out` is non-NULL and `reason_cap > 0`, writes the ban reason (or default message
// when empty) when banned, and "" when not banned.
// Returns 1 if banned, 0 if not banned, -1 on invalid arguments or query error.
int holt_db_is_banned(hw_pg_pool *pool, enum holt_ban_subject_type subject_type,
                      const char *subject, const char *guild_id,
                      char *reason_out, size_t reason_cap);

// ---- discord_bridge_channel (schema.sql: baseline) -------------------------------------------

typedef struct holt_db_channel {
	int64_t id;
	char guild_id[32];
	char channel_id[32];
	char name[128];
	char topic[1024];
	int32_t position;
	int enabled;
	int locked;
	char parent_id[32];      // nullable in DB; "" when NULL
	int everyone_can_view;
	int16_t type;
	int32_t flags;
	int32_t rate_limit_per_user;
} holt_db_channel;

// List enabled bridged channels ordered by position ASC, id ASC.
// `guild_id` may be NULL or "" to list enabled channels across all guilds.
// Allocates *out_channels (NULL when count is 0); caller frees with holt_db_channels_free().
// Returns 0 on success, -1 on invalid arguments or query error.
int holt_db_list_channels(hw_pg_pool *pool, const char *guild_id,
                          holt_db_channel **out_channels, size_t *out_count);
void holt_db_channels_free(holt_db_channel *channels);

// ---- discord_bridge_message (schema.sql: baseline) -------------------------------------------

typedef struct holt_db_message {
	int64_t id;
	char channel_id[32];
	char direction[16];          // "discord" or "web"
	char discord_message_id[32]; // nullable in DB; "" when NULL
	char author_key[164];
	char author_name[128];
	char author_avatar[256];     // nullable in DB; "" when NULL
	char author_color[32];       // nullable in DB; "" when NULL
	char author_role[64];        // nullable in DB; "" when NULL
	int author_bot;
	char *content;               // heap-allocated NUL-terminated text
	char reply_to[64];           // nullable in DB; "" when NULL
	char client_id[64];          // nullable in DB; "" when NULL
	int reply_mention;
	int16_t message_type;
	int32_t flags;
	char created_at[64];
	char edited_at[64];          // nullable in DB; "" when NULL
} holt_db_message;

// Fetch recent non-deleted messages for channel_id ordered by id DESC LIMIT $2.
// `limit` is clamped to [1, HOLT_DB_MAX_RECENT_LIMIT].
// Allocates *out_messages (NULL when count is 0); caller frees with holt_db_messages_free().
// Returns 0 on success, -1 on invalid arguments or query error.
int holt_db_recent_messages(hw_pg_pool *pool, const char *channel_id, size_t limit,
                            holt_db_message **out_messages, size_t *out_count);
void holt_db_messages_free(holt_db_message *messages, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_BRIDGE_DB_H */
