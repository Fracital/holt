/*
 * src/c/bridge_db.c - Parameterized Postgres query helpers over the shared hw_pg_pool,
 * matching schema.sql 1:1.
 *
 * Deliberately does not manage pool lifecycle or run DDL migrations; callers pass a borrowed
 * hw_pg_pool (standalone libpq or shared holyWisp pool).
 */
#include "holt/bridge_db.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pool_ready(const hw_pg_pool *pool) {
	return pool != NULL && pool->ops != NULL && pool->ops->exec_params != NULL;
}

static void copy_col(const char *src, char *dst, size_t dst_cap) {
	if (!dst || dst_cap == 0) return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	snprintf(dst, dst_cap, "%s", src);
}

static char *dup_col(const char *src) {
	const char *v = src ? src : "";
	size_t len = strlen(v);
	char *p = malloc(len + 1u);
	if (!p) return NULL;
	memcpy(p, v, len + 1u);
	return p;
}

static int parse_pg_bool(const char *s) {
	if (!s) return 0;
	return (strcmp(s, "t") == 0 || strcmp(s, "true") == 0 ||
	        strcmp(s, "TRUE") == 0 || strcmp(s, "1") == 0) ? 1 : 0;
}

static int parse_pg_i64(const char *s, int64_t *out) {
	if (!s || !*s || !out) return 0;
	errno = 0;
	char *end = NULL;
	long long v = strtoll(s, &end, 10);
	if (errno == ERANGE || end == s || *end != '\0') return 0;
	*out = (int64_t)v;
	return 1;
}

static int parse_pg_i32(const char *s, int32_t *out) {
	int64_t v = 0;
	if (!parse_pg_i64(s, &v) || v < INT32_MIN || v > INT32_MAX) return 0;
	*out = (int32_t)v;
	return 1;
}

static int parse_pg_i16(const char *s, int16_t *out) {
	int64_t v = 0;
	if (!parse_pg_i64(s, &v) || v < INT16_MIN || v > INT16_MAX) return 0;
	*out = (int16_t)v;
	return 1;
}

// ---- chat_identity ---------------------------------------------------------------------------

int holt_db_upsert_identity(hw_pg_pool *pool, const holt_db_identity *ident) {
	if (!pool_ready(pool) || !ident) return -1;
	if (!ident->key[0] || !ident->platform[0] || !ident->name[0]) return -1;

	hw_pg_result res;
	memset(&res, 0, sizeof(res));

	const char *params[7] = {
		ident->key,
		ident->platform,
		ident->name,
		ident->avatar,
		ident->discord_id,
		ident->admin ? "true" : "false",
		ident->email_verified ? "true" : "false",
	};
	// Single atomic CTE: clears discord_id from any previous owner and upserts in one statement.
	static const char *const UPSERT_SQL =
		"WITH cleared AS ("
		"  UPDATE chat_identity SET discord_id = NULL "
		"  WHERE $5 <> '' AND discord_id = $5 AND key <> $1"
		") "
		"INSERT INTO chat_identity "
		"(key, platform, name, avatar, discord_id, admin, email_verified) "
		"VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6::boolean, $7::boolean) "
		"ON CONFLICT (key) DO UPDATE SET "
		"platform = EXCLUDED.platform, "
		"name = EXCLUDED.name, "
		"avatar = EXCLUDED.avatar, "
		"discord_id = EXCLUDED.discord_id, "
		"admin = EXCLUDED.admin, "
		"email_verified = EXCLUDED.email_verified, "
		"last_seen = NOW()";

	int rc = pool->ops->exec_params(pool->impl, UPSERT_SQL, 7, params, &res);
	hw_pg_result_free(&res);
	return rc == 0 ? 0 : -1;
}

int holt_db_get_identity(hw_pg_pool *pool, const char *key, holt_db_identity *out) {
	if (!pool_ready(pool) || !key || !*key || !out) return -1;
	memset(out, 0, sizeof(*out));

	const char *params[1] = { key };
	static const char *const SQL =
		"SELECT key, platform, name, avatar, discord_id, admin, email_verified, "
		"first_seen, last_seen "
		"FROM chat_identity WHERE key = $1";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pool->ops->exec_params(pool->impl, SQL, 1, params, &res) != 0) {
		hw_pg_result_free(&res);
		return -1;
	}
	if (res.row_count == 0) {
		hw_pg_result_free(&res);
		return 0;
	}
	const hw_pg_row *row = &res.rows[0];
	if (!row->cols || row->col_count < 9) {
		hw_pg_result_free(&res);
		return -1;
	}

	copy_col(row->cols[0], out->key, sizeof(out->key));
	copy_col(row->cols[1], out->platform, sizeof(out->platform));
	copy_col(row->cols[2], out->name, sizeof(out->name));
	copy_col(row->cols[3], out->avatar, sizeof(out->avatar));
	copy_col(row->cols[4], out->discord_id, sizeof(out->discord_id));
	out->admin = parse_pg_bool(row->cols[5]);
	out->email_verified = parse_pg_bool(row->cols[6]);
	copy_col(row->cols[7], out->first_seen, sizeof(out->first_seen));
	copy_col(row->cols[8], out->last_seen, sizeof(out->last_seen));

	hw_pg_result_free(&res);
	return 1;
}

// ---- chat_presence ---------------------------------------------------------------------------

const char *holt_presence_status_name(enum holt_presence_status status) {
	switch (status) {
	case HOLT_PRESENCE_ONLINE:    return "online";
	case HOLT_PRESENCE_IDLE:      return "idle";
	case HOLT_PRESENCE_DND:       return "dnd";
	case HOLT_PRESENCE_INVISIBLE: return "invisible";
	}
	return NULL;
}

int holt_presence_status_parse(const char *name, enum holt_presence_status *out) {
	if (!name || !out) return 0;
	if (strcmp(name, "online") == 0) {
		*out = HOLT_PRESENCE_ONLINE;
		return 1;
	}
	if (strcmp(name, "idle") == 0) {
		*out = HOLT_PRESENCE_IDLE;
		return 1;
	}
	if (strcmp(name, "dnd") == 0) {
		*out = HOLT_PRESENCE_DND;
		return 1;
	}
	if (strcmp(name, "invisible") == 0) {
		*out = HOLT_PRESENCE_INVISIBLE;
		return 1;
	}
	return 0;
}

int holt_db_set_presence(hw_pg_pool *pool, const char *key, enum holt_presence_status status) {
	const char *status_str = holt_presence_status_name(status);
	if (!pool_ready(pool) || !key || !*key || !status_str) return -1;

	const char *params[2] = { key, status_str };
	static const char *const SQL =
		"INSERT INTO chat_presence (key, status) VALUES ($1, $2) "
		"ON CONFLICT (key) DO UPDATE SET status = EXCLUDED.status, updated = NOW()";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	int rc = pool->ops->exec_params(pool->impl, SQL, 2, params, &res);
	hw_pg_result_free(&res);
	return rc == 0 ? 0 : -1;
}

int holt_db_get_presence(hw_pg_pool *pool, const char *key, enum holt_presence_status *out) {
	if (!pool_ready(pool) || !key || !*key || !out) return -1;

	const char *params[1] = { key };
	static const char *const SQL = "SELECT status FROM chat_presence WHERE key = $1";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pool->ops->exec_params(pool->impl, SQL, 1, params, &res) != 0) {
		hw_pg_result_free(&res);
		return -1;
	}
	if (res.row_count == 0) {
		hw_pg_result_free(&res);
		return 0;
	}
	const hw_pg_row *row = &res.rows[0];
	if (!row->cols || row->col_count < 1 || !row->cols[0]) {
		hw_pg_result_free(&res);
		return -1;
	}
	int ok = holt_presence_status_parse(row->cols[0], out);
	hw_pg_result_free(&res);
	return ok ? 1 : -1;
}

// ---- discord_bridge_ban ----------------------------------------------------------------------

const char *holt_ban_subject_type_name(enum holt_ban_subject_type subject_type) {
	switch (subject_type) {
	case HOLT_BAN_SUBJECT_EXT:     return "ext";
	case HOLT_BAN_SUBJECT_IP:      return "ip";
	case HOLT_BAN_SUBJECT_DISCORD: return "discord";
	}
	return NULL;
}

int holt_ban_subject_type_parse(const char *name, enum holt_ban_subject_type *out) {
	if (!name || !out) return 0;
	if (strcmp(name, "ext") == 0) {
		*out = HOLT_BAN_SUBJECT_EXT;
		return 1;
	}
	if (strcmp(name, "ip") == 0) {
		*out = HOLT_BAN_SUBJECT_IP;
		return 1;
	}
	if (strcmp(name, "discord") == 0) {
		*out = HOLT_BAN_SUBJECT_DISCORD;
		return 1;
	}
	return 0;
}

int holt_db_is_banned(hw_pg_pool *pool, enum holt_ban_subject_type subject_type,
                      const char *subject, const char *guild_id,
                      char *reason_out, size_t reason_cap) {
	const char *type_str = holt_ban_subject_type_name(subject_type);
	if (!pool_ready(pool) || !type_str || !subject || !*subject) return -1;
	if (reason_out && reason_cap > 0) reason_out[0] = '\0';

	const char *params[3] = {
		type_str,
		subject,
		guild_id ? guild_id : "",
	};
	static const char *const SQL =
		"SELECT reason FROM discord_bridge_ban "
		"WHERE subject_type = $1 AND subject = $2 AND revoked_at IS NULL "
		"AND (expires_at IS NULL OR expires_at > NOW()) "
		"AND (guild_id IS NULL OR ($3 <> '' AND guild_id = $3)) "
		"ORDER BY id DESC LIMIT 1";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pool->ops->exec_params(pool->impl, SQL, 3, params, &res) != 0) {
		hw_pg_result_free(&res);
		return -1;
	}
	if (res.row_count == 0) {
		hw_pg_result_free(&res);
		return 0;
	}
	if (reason_out && reason_cap > 0) {
		const hw_pg_row *row = &res.rows[0];
		const char *reason = (row->cols && row->col_count >= 1 && row->cols[0] && row->cols[0][0])
			? row->cols[0]
			: "Banned from the community chat.";
		copy_col(reason, reason_out, reason_cap);
	}
	hw_pg_result_free(&res);
	return 1;
}

// ---- discord_bridge_channel ------------------------------------------------------------------

int holt_db_list_channels(hw_pg_pool *pool, const char *guild_id,
                          holt_db_channel **out_channels, size_t *out_count) {
	if (!pool_ready(pool) || !out_channels || !out_count) return -1;
	*out_channels = NULL;
	*out_count = 0;

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	int rc;
	if (guild_id && *guild_id) {
		const char *params[1] = { guild_id };
		static const char *const SQL_GUILD =
			"SELECT id, guild_id, channel_id, name, topic, \"position\", enabled, locked, "
			"parent_id, everyone_can_view, type, flags, rate_limit_per_user "
			"FROM discord_bridge_channel "
			"WHERE enabled = TRUE AND guild_id = $1 "
			"ORDER BY \"position\" ASC, id ASC";
		rc = pool->ops->exec_params(pool->impl, SQL_GUILD, 1, params, &res);
	} else {
		static const char *const SQL_ALL =
			"SELECT id, guild_id, channel_id, name, topic, \"position\", enabled, locked, "
			"parent_id, everyone_can_view, type, flags, rate_limit_per_user "
			"FROM discord_bridge_channel "
			"WHERE enabled = TRUE "
			"ORDER BY \"position\" ASC, id ASC";
		rc = pool->ops->exec_params(pool->impl, SQL_ALL, 0, NULL, &res);
	}
	if (rc != 0) {
		hw_pg_result_free(&res);
		return -1;
	}
	if (res.row_count == 0) {
		hw_pg_result_free(&res);
		return 0;
	}

	holt_db_channel *list = calloc(res.row_count, sizeof(*list));
	if (!list) {
		hw_pg_result_free(&res);
		return -1;
	}

	for (size_t i = 0; i < res.row_count; i++) {
		const hw_pg_row *row = &res.rows[i];
		if (!row->cols || row->col_count < 13) {
			free(list);
			hw_pg_result_free(&res);
			return -1;
		}
		holt_db_channel *ch = &list[i];
		if (!parse_pg_i64(row->cols[0], &ch->id) ||
		    !parse_pg_i32(row->cols[5], &ch->position) ||
		    !parse_pg_i16(row->cols[10], &ch->type) ||
		    !parse_pg_i32(row->cols[11], &ch->flags) ||
		    !parse_pg_i32(row->cols[12], &ch->rate_limit_per_user)) {
			free(list);
			hw_pg_result_free(&res);
			return -1;
		}
		copy_col(row->cols[1], ch->guild_id, sizeof(ch->guild_id));
		copy_col(row->cols[2], ch->channel_id, sizeof(ch->channel_id));
		copy_col(row->cols[3], ch->name, sizeof(ch->name));
		copy_col(row->cols[4], ch->topic, sizeof(ch->topic));
		ch->enabled = parse_pg_bool(row->cols[6]);
		ch->locked = parse_pg_bool(row->cols[7]);
		copy_col(row->cols[8], ch->parent_id, sizeof(ch->parent_id));
		ch->everyone_can_view = parse_pg_bool(row->cols[9]);
	}

	*out_channels = list;
	*out_count = res.row_count;
	hw_pg_result_free(&res);
	return 0;
}

void holt_db_channels_free(holt_db_channel *channels) {
	free(channels);
}

// ---- discord_bridge_message ------------------------------------------------------------------

int holt_db_recent_messages(hw_pg_pool *pool, const char *channel_id, size_t limit,
                            holt_db_message **out_messages, size_t *out_count) {
	if (!pool_ready(pool) || !channel_id || !*channel_id || !out_messages || !out_count) {
		return -1;
	}
	*out_messages = NULL;
	*out_count = 0;

	if (limit == 0) limit = 1;
	if (limit > HOLT_DB_MAX_RECENT_LIMIT) limit = HOLT_DB_MAX_RECENT_LIMIT;

	char limit_buf[32];
	snprintf(limit_buf, sizeof(limit_buf), "%zu", limit);
	const char *params[2] = { channel_id, limit_buf };
	static const char *const SQL =
		"SELECT id, channel_id, direction, discord_message_id, author_key, author_name, "
		"author_avatar, author_color, author_role, author_bot, content, "
		"reply_to, client_id, reply_mention, message_type, flags, created_at, edited_at "
		"FROM discord_bridge_message "
		"WHERE channel_id = $1 AND deleted_at IS NULL "
		"ORDER BY id DESC LIMIT $2";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pool->ops->exec_params(pool->impl, SQL, 2, params, &res) != 0) {
		hw_pg_result_free(&res);
		return -1;
	}
	if (res.row_count == 0) {
		hw_pg_result_free(&res);
		return 0;
	}

	holt_db_message *list = calloc(res.row_count, sizeof(*list));
	if (!list) {
		hw_pg_result_free(&res);
		return -1;
	}

	for (size_t i = 0; i < res.row_count; i++) {
		const hw_pg_row *row = &res.rows[i];
		if (!row->cols || row->col_count < 18) {
			holt_db_messages_free(list, i);
			hw_pg_result_free(&res);
			return -1;
		}
		holt_db_message *m = &list[i];
		if (!parse_pg_i64(row->cols[0], &m->id) ||
		    !parse_pg_i16(row->cols[14], &m->message_type) ||
		    !parse_pg_i32(row->cols[15], &m->flags)) {
			holt_db_messages_free(list, i);
			hw_pg_result_free(&res);
			return -1;
		}
		copy_col(row->cols[1], m->channel_id, sizeof(m->channel_id));
		copy_col(row->cols[2], m->direction, sizeof(m->direction));
		copy_col(row->cols[3], m->discord_message_id, sizeof(m->discord_message_id));
		copy_col(row->cols[4], m->author_key, sizeof(m->author_key));
		copy_col(row->cols[5], m->author_name, sizeof(m->author_name));
		copy_col(row->cols[6], m->author_avatar, sizeof(m->author_avatar));
		copy_col(row->cols[7], m->author_color, sizeof(m->author_color));
		copy_col(row->cols[8], m->author_role, sizeof(m->author_role));
		m->author_bot = parse_pg_bool(row->cols[9]);
		m->content = dup_col(row->cols[10]);
		if (!m->content) {
			holt_db_messages_free(list, i);
			hw_pg_result_free(&res);
			return -1;
		}
		copy_col(row->cols[11], m->reply_to, sizeof(m->reply_to));
		copy_col(row->cols[12], m->client_id, sizeof(m->client_id));
		m->reply_mention = parse_pg_bool(row->cols[13]);
		copy_col(row->cols[16], m->created_at, sizeof(m->created_at));
		copy_col(row->cols[17], m->edited_at, sizeof(m->edited_at));
	}

	*out_messages = list;
	*out_count = res.row_count;
	hw_pg_result_free(&res);
	return 0;
}

void holt_db_messages_free(holt_db_message *messages, size_t count) {
	if (!messages) return;
	for (size_t i = 0; i < count; i++) {
		free(messages[i].content);
	}
	free(messages);
}
