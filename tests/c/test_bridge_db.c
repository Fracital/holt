/*
 * tests/c/test_bridge_db.c - Unit tests for holt/bridge_db.h using a mock hw_pg_pool.
 */
#include "holt/bridge_db.h"
#include "test.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOCK_MAX_CALLS  16
#define MOCK_MAX_PARAMS 16
#define MOCK_MAX_ROWS   8
#define MOCK_MAX_COLS   20

typedef struct mock_call {
	char sql[1024];
	int nparams;
	char params[MOCK_MAX_PARAMS][256];
} mock_call;

typedef struct mock_response {
	int rc;
	size_t row_count;
	size_t col_count;
	size_t row_cols[MOCK_MAX_ROWS];
	int is_null[MOCK_MAX_ROWS][MOCK_MAX_COLS];
	char cells[MOCK_MAX_ROWS][MOCK_MAX_COLS][256];
	char err[256];
} mock_response;

typedef struct mock_pg {
	mock_call calls[MOCK_MAX_CALLS];
	size_t call_count;
	mock_response responses[MOCK_MAX_CALLS];
	size_t response_count;
	size_t response_cursor;
} mock_pg;

static char *mock_strdup(const char *s) {
	size_t len = strlen(s);
	char *p = malloc(len + 1u);
	CHECK(p != NULL, "oom");
	memcpy(p, s, len + 1u);
	return p;
}

static int mock_exec_params(void *impl, const char *sql, int nparams, const char *const *params,
                            hw_pg_result *out) {
	mock_pg *m = (mock_pg *)impl;
	CHECK(m != NULL && sql != NULL && out != NULL, "invalid mock args");
	memset(out, 0, sizeof(*out));

	CHECK(m->call_count < MOCK_MAX_CALLS, "too many mock calls");
	mock_call *c = &m->calls[m->call_count++];
	snprintf(c->sql, sizeof(c->sql), "%s", sql);
	c->nparams = nparams;
	CHECK(nparams >= 0 && nparams <= MOCK_MAX_PARAMS, "nparams out of range: %d", nparams);
	for (int i = 0; i < nparams; i++) {
		snprintf(c->params[i], sizeof(c->params[i]), "%s", params[i] ? params[i] : "<NULL>");
	}

	if (m->response_cursor >= m->response_count) {
		return 0;
	}
	const mock_response *r = &m->responses[m->response_cursor++];
	if (r->rc != 0) {
		snprintf(out->err, sizeof(out->err), "%s", r->err[0] ? r->err : "mock error");
		return r->rc;
	}

	out->col_count = r->col_count;
	if (r->row_count > 0) {
		out->rows = calloc(r->row_count, sizeof(*out->rows));
		CHECK(out->rows != NULL, "oom");
		out->row_count = r->row_count;
		for (size_t row = 0; row < r->row_count; row++) {
			size_t ncols = r->row_cols[row];
			out->rows[row].cols = calloc(ncols, sizeof(char *));
			CHECK(out->rows[row].cols != NULL, "oom");
			out->rows[row].col_count = ncols;
			for (size_t col = 0; col < ncols; col++) {
				if (!r->is_null[row][col]) {
					out->rows[row].cols[col] = mock_strdup(r->cells[row][col]);
				}
			}
		}
	}
	return 0;
}

static const hw_pg_pool_ops MOCK_PG_OPS = {
	.exec_params = mock_exec_params,
	.stats = NULL,
	.destroy = NULL,
};

static void mock_push_row(mock_response *r, size_t ncols, const char *const *vals) {
	CHECK(r->row_count < MOCK_MAX_ROWS, "too many rows");
	CHECK(ncols <= MOCK_MAX_COLS, "too many cols");
	size_t idx = r->row_count++;
	r->col_count = ncols;
	r->row_cols[idx] = ncols;
	for (size_t i = 0; i < ncols; i++) {
		if (!vals[i]) {
			r->is_null[idx][i] = 1;
		} else {
			r->is_null[idx][i] = 0;
			snprintf(r->cells[idx][i], sizeof(r->cells[idx][i]), "%s", vals[i]);
		}
	}
}

static void test_identity_upsert_and_get(void) {
	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 3;
	// 0: atomic CTE upsert with discord_id, 1: atomic CTE upsert without discord_id, 2: get
	const char *row_vals[9] = {
		"abulxt:42", "abulxt", "vida", "https://cdn.example/a.webp",
		"123456789012345678", "t", "f",
		"2026-12-15 00:00:00+00", "2026-12-15 01:00:00+00"
	};
	mock_push_row(&m.responses[2], 9, row_vals);

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);
	CHECK(pool != NULL, "wrap failed");

	holt_db_identity ident;
	memset(&ident, 0, sizeof(ident));
	snprintf(ident.key, sizeof(ident.key), "abulxt:42");
	snprintf(ident.platform, sizeof(ident.platform), "abulxt");
	snprintf(ident.name, sizeof(ident.name), "vida");
	snprintf(ident.avatar, sizeof(ident.avatar), "https://cdn.example/a.webp");
	snprintf(ident.discord_id, sizeof(ident.discord_id), "123456789012345678");
	ident.admin = 1;
	ident.email_verified = 0;

	CHECK_EQ(holt_db_upsert_identity(pool, &ident), 0);
	CHECK_EQ(m.call_count, 1);
	CHECK(strstr(m.calls[0].sql, "UPDATE chat_identity SET discord_id = NULL") != NULL,
	      "expected atomic CTE discord_id clear");
	CHECK(strstr(m.calls[0].sql, "INSERT INTO chat_identity") != NULL, "expected upsert query");
	CHECK(strstr(m.calls[0].sql, "ON CONFLICT (key) DO UPDATE") != NULL, "expected upsert conflict");
	CHECK_EQ(m.calls[0].nparams, 7);
	CHECK_STR(m.calls[0].params[0], "abulxt:42");
	CHECK_STR(m.calls[0].params[1], "abulxt");
	CHECK_STR(m.calls[0].params[2], "vida");
	CHECK_STR(m.calls[0].params[3], "https://cdn.example/a.webp");
	CHECK_STR(m.calls[0].params[4], "123456789012345678");
	CHECK_STR(m.calls[0].params[5], "true");
	CHECK_STR(m.calls[0].params[6], "false");

	// Upsert without discord_id runs the same atomic CTE with empty $5.
	ident.discord_id[0] = '\0';
	ident.avatar[0] = '\0';
	CHECK_EQ(holt_db_upsert_identity(pool, &ident), 0);
	CHECK_EQ(m.call_count, 2);
	CHECK(strstr(m.calls[1].sql, "INSERT INTO chat_identity") != NULL, "expected direct upsert");
	CHECK_STR(m.calls[1].params[3], "");
	CHECK_STR(m.calls[1].params[4], "");

	holt_db_identity got;
	CHECK_EQ(holt_db_get_identity(pool, "abulxt:42", &got), 1);
	CHECK_STR(got.key, "abulxt:42");
	CHECK_STR(got.platform, "abulxt");
	CHECK_STR(got.name, "vida");
	CHECK_STR(got.avatar, "https://cdn.example/a.webp");
	CHECK_STR(got.discord_id, "123456789012345678");
	CHECK_EQ(got.admin, 1);
	CHECK_EQ(got.email_verified, 0);
	CHECK_STR(got.first_seen, "2026-12-15 00:00:00+00");
	CHECK_STR(got.last_seen, "2026-12-15 01:00:00+00");

	// Not found (default empty response).
	CHECK_EQ(holt_db_get_identity(pool, "abulxt:999", &got), 0);
	CHECK_STR(got.key, "");

	hw_pg_pool_free(pool);
}

static void test_identity_null_cols_and_errors(void) {
	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 3;
	const char *null_row[9] = {
		"partner:1", "partner", "alice", NULL, NULL, "false", "true",
		"2026-12-15T00:00:00Z", "2026-12-15T00:00:00Z"
	};
	mock_push_row(&m.responses[0], 9, null_row);
	const char *short_row[3] = { "a", "b", "c" };
	mock_push_row(&m.responses[1], 3, short_row);
	m.responses[2].rc = -1;

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);
	holt_db_identity got;

	CHECK_EQ(holt_db_get_identity(pool, "partner:1", &got), 1);
	CHECK_STR(got.avatar, "");
	CHECK_STR(got.discord_id, "");
	CHECK_EQ(got.admin, 0);
	CHECK_EQ(got.email_verified, 1);

	CHECK_EQ(holt_db_get_identity(pool, "partner:short", &got), -1);
	CHECK_EQ(holt_db_get_identity(pool, "partner:err", &got), -1);

	// Invalid arguments.
	holt_db_identity bad;
	memset(&bad, 0, sizeof(bad));
	CHECK_EQ(holt_db_upsert_identity(NULL, &bad), -1);
	CHECK_EQ(holt_db_upsert_identity(pool, NULL), -1);
	CHECK_EQ(holt_db_upsert_identity(pool, &bad), -1);
	CHECK_EQ(holt_db_get_identity(pool, "", &got), -1);
	CHECK_EQ(holt_db_get_identity(pool, "x", NULL), -1);

	hw_pg_pool_free(pool);
}

static void test_presence_roundtrip(void) {
	enum holt_presence_status parsed = HOLT_PRESENCE_ONLINE;
	CHECK_STR(holt_presence_status_name(HOLT_PRESENCE_ONLINE), "online");
	CHECK_STR(holt_presence_status_name(HOLT_PRESENCE_IDLE), "idle");
	CHECK_STR(holt_presence_status_name(HOLT_PRESENCE_DND), "dnd");
	CHECK_STR(holt_presence_status_name(HOLT_PRESENCE_INVISIBLE), "invisible");
	CHECK(holt_presence_status_name((enum holt_presence_status)99) == NULL, "invalid status");

	CHECK_EQ(holt_presence_status_parse("online", &parsed), 1);
	CHECK_EQ(parsed, HOLT_PRESENCE_ONLINE);
	CHECK_EQ(holt_presence_status_parse("idle", &parsed), 1);
	CHECK_EQ(parsed, HOLT_PRESENCE_IDLE);
	CHECK_EQ(holt_presence_status_parse("dnd", &parsed), 1);
	CHECK_EQ(parsed, HOLT_PRESENCE_DND);
	CHECK_EQ(holt_presence_status_parse("invisible", &parsed), 1);
	CHECK_EQ(parsed, HOLT_PRESENCE_INVISIBLE);
	CHECK_EQ(holt_presence_status_parse("offline", &parsed), 0);

	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 4;
	const char *r1[1] = { "dnd" };
	mock_push_row(&m.responses[1], 1, r1);
	// response 2: empty (not found)
	const char *r3[1] = { "bogus" };
	mock_push_row(&m.responses[3], 1, r3);

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);

	CHECK_EQ(holt_db_set_presence(pool, "abulxt:42", HOLT_PRESENCE_DND), 0);
	CHECK(strstr(m.calls[0].sql, "INSERT INTO chat_presence") != NULL, "expected presence upsert");
	CHECK_EQ(m.calls[0].nparams, 2);
	CHECK_STR(m.calls[0].params[0], "abulxt:42");
	CHECK_STR(m.calls[0].params[1], "dnd");

	enum holt_presence_status st = HOLT_PRESENCE_ONLINE;
	CHECK_EQ(holt_db_get_presence(pool, "abulxt:42", &st), 1);
	CHECK_EQ(st, HOLT_PRESENCE_DND);

	CHECK_EQ(holt_db_get_presence(pool, "abulxt:404", &st), 0);
	CHECK_EQ(holt_db_get_presence(pool, "abulxt:bad", &st), -1);

	CHECK_EQ(holt_db_set_presence(pool, "", HOLT_PRESENCE_ONLINE), -1);
	CHECK_EQ(holt_db_set_presence(pool, "a:1", (enum holt_presence_status)42), -1);
	CHECK_EQ(holt_db_get_presence(pool, "a:1", NULL), -1);

	hw_pg_pool_free(pool);
}

static void test_is_banned(void) {
	enum holt_ban_subject_type st = HOLT_BAN_SUBJECT_EXT;
	CHECK_STR(holt_ban_subject_type_name(HOLT_BAN_SUBJECT_EXT), "ext");
	CHECK_STR(holt_ban_subject_type_name(HOLT_BAN_SUBJECT_IP), "ip");
	CHECK_STR(holt_ban_subject_type_name(HOLT_BAN_SUBJECT_DISCORD), "discord");
	CHECK(holt_ban_subject_type_name((enum holt_ban_subject_type)7) == NULL, "invalid subject type");
	CHECK_EQ(holt_ban_subject_type_parse("ext", &st), 1);
	CHECK_EQ(st, HOLT_BAN_SUBJECT_EXT);
	CHECK_EQ(holt_ban_subject_type_parse("ip", &st), 1);
	CHECK_EQ(st, HOLT_BAN_SUBJECT_IP);
	CHECK_EQ(holt_ban_subject_type_parse("discord", &st), 1);
	CHECK_EQ(st, HOLT_BAN_SUBJECT_DISCORD);
	CHECK_EQ(holt_ban_subject_type_parse("user", &st), 0);

	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 4;
	const char *b0[1] = { "spamming links" };
	mock_push_row(&m.responses[0], 1, b0);
	const char *b1[1] = { "" };
	mock_push_row(&m.responses[1], 1, b1);
	// response 2: not banned
	m.responses[3].rc = -1;

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);
	char reason[128];

	CHECK_EQ(holt_db_is_banned(pool, HOLT_BAN_SUBJECT_EXT, "abulxt:42", "111222333",
	                           reason, sizeof(reason)), 1);
	CHECK_STR(reason, "spamming links");
	CHECK(strstr(m.calls[0].sql, "revoked_at IS NULL") != NULL, "must filter revoked_at");
	CHECK(strstr(m.calls[0].sql, "expires_at IS NULL OR expires_at > NOW()") != NULL,
	      "must filter expires_at");
	CHECK_EQ(m.calls[0].nparams, 3);
	CHECK_STR(m.calls[0].params[0], "ext");
	CHECK_STR(m.calls[0].params[1], "abulxt:42");
	CHECK_STR(m.calls[0].params[2], "111222333");

	// Empty reason falls back to default message; NULL guild_id passes "".
	CHECK_EQ(holt_db_is_banned(pool, HOLT_BAN_SUBJECT_IP, "203.0.113.5", NULL,
	                           reason, sizeof(reason)), 1);
	CHECK_STR(reason, "Banned from the community chat.");
	CHECK_STR(m.calls[1].params[0], "ip");
	CHECK_STR(m.calls[1].params[1], "203.0.113.5");
	CHECK_STR(m.calls[1].params[2], "");

	// Not banned clears reason_out.
	CHECK_EQ(holt_db_is_banned(pool, HOLT_BAN_SUBJECT_DISCORD, "99999999999999999", "111222333",
	                           reason, sizeof(reason)), 0);
	CHECK_STR(reason, "");

	// Query error returns -1; NULL reason_out is allowed.
	CHECK_EQ(holt_db_is_banned(pool, HOLT_BAN_SUBJECT_EXT, "abulxt:1", NULL, NULL, 0), -1);

	// Invalid arguments.
	CHECK_EQ(holt_db_is_banned(pool, HOLT_BAN_SUBJECT_EXT, "", NULL, NULL, 0), -1);
	CHECK_EQ(holt_db_is_banned(pool, (enum holt_ban_subject_type)9, "x", NULL, NULL, 0), -1);

	hw_pg_pool_free(pool);
}

static void test_list_channels(void) {
	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 4;

	const char *c0[13] = {
		"1", "100", "200", "announcements", "news", "0", "t", "t", NULL, "t", "5", "0", "0"
	};
	const char *c1[13] = {
		"2", "100", "201", "general", "talk here", "3", "t", "f", "199", "t", "0", "4", "10"
	};
	mock_push_row(&m.responses[0], 13, c0);
	mock_push_row(&m.responses[0], 13, c1);
	// response 1: empty list for all-guilds query
	const char *bad_int[13] = {
		"notanint", "100", "202", "bad", "", "0", "t", "f", NULL, "f", "0", "0", "0"
	};
	mock_push_row(&m.responses[2], 13, bad_int);
	m.responses[3].rc = -1;

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);
	holt_db_channel *chs = NULL;
	size_t count = 99;

	CHECK_EQ(holt_db_list_channels(pool, "100", &chs, &count), 0);
	CHECK_EQ(count, 2);
	CHECK(chs != NULL, "channels expected");
	CHECK(strstr(m.calls[0].sql, "enabled = TRUE AND guild_id = $1") != NULL,
	      "expected guild filter");
	CHECK(strstr(m.calls[0].sql, "ORDER BY \"position\" ASC, id ASC") != NULL,
	      "expected position ordering");
	CHECK_EQ(m.calls[0].nparams, 1);
	CHECK_STR(m.calls[0].params[0], "100");

	CHECK_EQ(chs[0].id, 1);
	CHECK_STR(chs[0].name, "announcements");
	CHECK_EQ(chs[0].position, 0);
	CHECK_EQ(chs[0].locked, 1);
	CHECK_STR(chs[0].parent_id, "");
	CHECK_EQ(chs[0].type, 5);

	CHECK_EQ(chs[1].id, 2);
	CHECK_STR(chs[1].name, "general");
	CHECK_EQ(chs[1].position, 3);
	CHECK_EQ(chs[1].locked, 0);
	CHECK_STR(chs[1].parent_id, "199");
	CHECK_EQ(chs[1].flags, 4);
	CHECK_EQ(chs[1].rate_limit_per_user, 10);
	holt_db_channels_free(chs);

	// All guilds (NULL guild_id), empty result.
	chs = (holt_db_channel *)(uintptr_t)1;
	count = 5;
	CHECK_EQ(holt_db_list_channels(pool, NULL, &chs, &count), 0);
	CHECK(chs == NULL, "expected NULL on empty result");
	CHECK_EQ(count, 0);
	CHECK_EQ(m.calls[1].nparams, 0);
	CHECK(strstr(m.calls[1].sql, "WHERE enabled = TRUE ") != NULL, "expected enabled-only query");

	// Bad integer fails cleanly without leaking.
	CHECK_EQ(holt_db_list_channels(pool, NULL, &chs, &count), -1);
	CHECK_EQ(holt_db_list_channels(pool, NULL, &chs, &count), -1);
	CHECK_EQ(holt_db_list_channels(NULL, NULL, &chs, &count), -1);

	hw_pg_pool_free(pool);
}

static void test_recent_messages(void) {
	mock_pg m;
	memset(&m, 0, sizeof(m));
	m.response_count = 4;

	const char *m0[18] = {
		"502", "201", "discord", "9002", "discord:77", "bob", "https://cdn.example/b.png",
		"#00ff00", "mod", "f", "second message", "501", NULL, "t", "0", "0",
		"2026-12-15T02:01:00Z", "2026-12-15T02:02:00Z"
	};
	const char *m1[18] = {
		"501", "201", "web", NULL, "abulxt:42", "vida", NULL,
		NULL, NULL, "f", "first message", NULL, "cid-501", "f", "19", "2",
		"2026-12-15T02:00:00Z", NULL
	};
	mock_push_row(&m.responses[0], 18, m0);
	mock_push_row(&m.responses[0], 18, m1);
	// response 1: empty (tests limit 0 -> 1)
	// response 2: short row after 1 valid row (tests partial cleanup)
	mock_push_row(&m.responses[2], 18, m0);
	const char *short_msg[4] = { "500", "201", "web", NULL };
	mock_push_row(&m.responses[2], 4, short_msg);
	m.responses[3].rc = -1;

	hw_pg_pool *pool = hw_pg_pool_wrap(&m, &MOCK_PG_OPS, 0);
	holt_db_message *msgs = NULL;
	size_t count = 0;

	// Limit 500 clamps to HOLT_DB_MAX_RECENT_LIMIT (100).
	CHECK_EQ(holt_db_recent_messages(pool, "201", 500, &msgs, &count), 0);
	CHECK_EQ(count, 2);
	CHECK(msgs != NULL, "messages expected");
	CHECK(strstr(m.calls[0].sql, "deleted_at IS NULL") != NULL, "must exclude deleted messages");
	CHECK(strstr(m.calls[0].sql, "ORDER BY id DESC LIMIT $2") != NULL, "expected DESC LIMIT $2");
	CHECK_EQ(m.calls[0].nparams, 2);
	CHECK_STR(m.calls[0].params[0], "201");
	CHECK_STR(m.calls[0].params[1], "100");

	CHECK_EQ(msgs[0].id, 502);
	CHECK_STR(msgs[0].direction, "discord");
	CHECK_STR(msgs[0].discord_message_id, "9002");
	CHECK_STR(msgs[0].author_key, "discord:77");
	CHECK_STR(msgs[0].author_name, "bob");
	CHECK_STR(msgs[0].content, "second message");
	CHECK_STR(msgs[0].reply_to, "501");
	CHECK_STR(msgs[0].client_id, "");
	CHECK_EQ(msgs[0].reply_mention, 1);
	CHECK_STR(msgs[0].edited_at, "2026-12-15T02:02:00Z");

	CHECK_EQ(msgs[1].id, 501);
	CHECK_STR(msgs[1].direction, "web");
	CHECK_STR(msgs[1].discord_message_id, "");
	CHECK_STR(msgs[1].content, "first message");
	CHECK_STR(msgs[1].client_id, "cid-501");
	CHECK_EQ(msgs[1].reply_mention, 0);
	CHECK_EQ(msgs[1].message_type, 19);
	CHECK_EQ(msgs[1].flags, 2);
	CHECK_STR(msgs[1].edited_at, "");
	holt_db_messages_free(msgs, count);

	// Limit 0 clamps to 1.
	CHECK_EQ(holt_db_recent_messages(pool, "201", 0, &msgs, &count), 0);
	CHECK(msgs == NULL, "expected NULL on empty result");
	CHECK_EQ(count, 0);
	CHECK_STR(m.calls[1].params[1], "1");

	// Short row on second item frees first item cleanly without leaking.
	CHECK_EQ(holt_db_recent_messages(pool, "201", 25, &msgs, &count), -1);
	CHECK(msgs == NULL, "out_messages remains NULL on error");
	CHECK_EQ(count, 0);

	// Query error and invalid args.
	CHECK_EQ(holt_db_recent_messages(pool, "201", 25, &msgs, &count), -1);
	CHECK_EQ(holt_db_recent_messages(pool, "", 25, &msgs, &count), -1);
	CHECK_EQ(holt_db_recent_messages(pool, "201", 25, NULL, &count), -1);

	hw_pg_pool_free(pool);
}

int main(void) {
	RUN_CASE(test_identity_upsert_and_get);
	RUN_CASE(test_identity_null_cols_and_errors);
	RUN_CASE(test_presence_roundtrip);
	RUN_CASE(test_is_banned);
	RUN_CASE(test_list_channels);
	RUN_CASE(test_recent_messages);
	printf("all %d checks passed\n", g_checks);
	return 0;
}
