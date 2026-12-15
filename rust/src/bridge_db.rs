//! Parameterized Postgres query helpers over the shared `PgPool` trait,
//! matching `schema.sql` and `src/c/bridge_db.c` 1:1.

use crate::pg_pool::{PgError, PgPool, PgRow};

pub const HOLT_DB_MAX_RECENT_LIMIT: usize = 100;

// ---- Helpers ---------------------------------------------------------------------------------

fn col_str(row: &PgRow, idx: usize) -> &str {
    row.cols
        .get(idx)
        .and_then(|c| c.as_deref())
        .unwrap_or("")
}

fn col_opt_string(row: &PgRow, idx: usize) -> Option<String> {
    row.cols
        .get(idx)
        .and_then(|c| c.as_deref())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_pg_bool(s: &str) -> bool {
    matches!(s, "t" | "true" | "TRUE" | "1")
}

fn parse_pg_i64(s: &str) -> Result<i64, PgError> {
    s.parse::<i64>()
        .map_err(|_| PgError(format!("invalid int64 column value: {s}")))
}

fn parse_pg_i32(s: &str) -> Result<i32, PgError> {
    s.parse::<i32>()
        .map_err(|_| PgError(format!("invalid int32 column value: {s}")))
}

fn parse_pg_i16(s: &str) -> Result<i16, PgError> {
    s.parse::<i16>()
        .map_err(|_| PgError(format!("invalid int16 column value: {s}")))
}

// ---- chat_identity ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DbIdentity {
    pub key: String,
    pub platform: String,
    pub name: String,
    pub avatar: Option<String>,
    pub discord_id: Option<String>,
    pub admin: bool,
    pub email_verified: bool,
    pub first_seen: String,
    pub last_seen: String,
}

pub fn upsert_identity(pool: &dyn PgPool, ident: &DbIdentity) -> Result<(), PgError> {
    if ident.key.is_empty() || ident.platform.is_empty() || ident.name.is_empty() {
        return Err(PgError("invalid identity arguments".to_owned()));
    }

    if let Some(discord_id) = ident.discord_id.as_deref().filter(|s| !s.is_empty()) {
        const CLEAR_SQL: &str =
            "UPDATE chat_identity SET discord_id = NULL WHERE discord_id = $1 AND key <> $2";
        pool.exec_params(CLEAR_SQL, &[discord_id, ident.key.as_str()])?;
    }

    const UPSERT_SQL: &str = "INSERT INTO chat_identity \
        (key, platform, name, avatar, discord_id, admin, email_verified) \
        VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6::boolean, $7::boolean) \
        ON CONFLICT (key) DO UPDATE SET \
        platform = EXCLUDED.platform, \
        name = EXCLUDED.name, \
        avatar = EXCLUDED.avatar, \
        discord_id = EXCLUDED.discord_id, \
        admin = EXCLUDED.admin, \
        email_verified = EXCLUDED.email_verified, \
        last_seen = NOW()";

    let avatar = ident.avatar.as_deref().unwrap_or("");
    let discord_id = ident.discord_id.as_deref().unwrap_or("");
    let admin = if ident.admin { "true" } else { "false" };
    let email_verified = if ident.email_verified { "true" } else { "false" };

    pool.exec_params(
        UPSERT_SQL,
        &[
            ident.key.as_str(),
            ident.platform.as_str(),
            ident.name.as_str(),
            avatar,
            discord_id,
            admin,
            email_verified,
        ],
    )?;
    Ok(())
}

pub fn get_identity(pool: &dyn PgPool, key: &str) -> Result<Option<DbIdentity>, PgError> {
    if key.is_empty() {
        return Err(PgError("invalid identity key".to_owned()));
    }

    const SQL: &str = "SELECT key, platform, name, avatar, discord_id, admin, email_verified, \
        first_seen, last_seen FROM chat_identity WHERE key = $1";

    let res = pool.exec_params(SQL, &[key])?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    if row.cols.len() < 9 {
        return Err(PgError("short chat_identity row".to_owned()));
    }

    Ok(Some(DbIdentity {
        key: col_str(row, 0).to_owned(),
        platform: col_str(row, 1).to_owned(),
        name: col_str(row, 2).to_owned(),
        avatar: col_opt_string(row, 3),
        discord_id: col_opt_string(row, 4),
        admin: parse_pg_bool(col_str(row, 5)),
        email_verified: parse_pg_bool(col_str(row, 6)),
        first_seen: col_str(row, 7).to_owned(),
        last_seen: col_str(row, 8).to_owned(),
    }))
}

// ---- chat_presence ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresenceStatus {
    Online = 0,
    Idle = 1,
    Dnd = 2,
    Invisible = 3,
}

impl PresenceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PresenceStatus::Online => "online",
            PresenceStatus::Idle => "idle",
            PresenceStatus::Dnd => "dnd",
            PresenceStatus::Invisible => "invisible",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "online" => Some(PresenceStatus::Online),
            "idle" => Some(PresenceStatus::Idle),
            "dnd" => Some(PresenceStatus::Dnd),
            "invisible" => Some(PresenceStatus::Invisible),
            _ => None,
        }
    }
}

pub fn set_presence(
    pool: &dyn PgPool,
    key: &str,
    status: PresenceStatus,
) -> Result<(), PgError> {
    if key.is_empty() {
        return Err(PgError("invalid presence key".to_owned()));
    }

    const SQL: &str = "INSERT INTO chat_presence (key, status) VALUES ($1, $2) \
        ON CONFLICT (key) DO UPDATE SET status = EXCLUDED.status, updated = NOW()";
    pool.exec_params(SQL, &[key, status.as_str()])?;
    Ok(())
}

pub fn get_presence(pool: &dyn PgPool, key: &str) -> Result<Option<PresenceStatus>, PgError> {
    if key.is_empty() {
        return Err(PgError("invalid presence key".to_owned()));
    }

    const SQL: &str = "SELECT status FROM chat_presence WHERE key = $1";
    let res = pool.exec_params(SQL, &[key])?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let Some(raw) = row.cols.first().and_then(|c| c.as_deref()) else {
        return Err(PgError("missing status column".to_owned()));
    };
    PresenceStatus::parse(raw)
        .map(Some)
        .ok_or_else(|| PgError(format!("unknown presence status: {raw}")))
}

// ---- discord_bridge_ban ----------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BanSubjectType {
    Ext = 0,
    Ip = 1,
    Discord = 2,
}

impl BanSubjectType {
    pub fn as_str(self) -> &'static str {
        match self {
            BanSubjectType::Ext => "ext",
            BanSubjectType::Ip => "ip",
            BanSubjectType::Discord => "discord",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ext" => Some(BanSubjectType::Ext),
            "ip" => Some(BanSubjectType::Ip),
            "discord" => Some(BanSubjectType::Discord),
            _ => None,
        }
    }
}

pub fn is_banned(
    pool: &dyn PgPool,
    subject_type: BanSubjectType,
    subject: &str,
    guild_id: Option<&str>,
) -> Result<Option<String>, PgError> {
    if subject.is_empty() {
        return Err(PgError("invalid ban subject".to_owned()));
    }

    const SQL: &str = "SELECT reason FROM discord_bridge_ban \
        WHERE subject_type = $1 AND subject = $2 AND revoked_at IS NULL \
        AND (expires_at IS NULL OR expires_at > NOW()) \
        AND (guild_id IS NULL OR ($3 <> '' AND guild_id = $3)) \
        ORDER BY id DESC LIMIT 1";

    let guild = guild_id.unwrap_or("");
    let res = pool.exec_params(SQL, &[subject_type.as_str(), subject, guild])?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let reason = col_str(row, 0);
    if reason.is_empty() {
        Ok(Some("Banned from the community chat.".to_owned()))
    } else {
        Ok(Some(reason.to_owned()))
    }
}

// ---- discord_bridge_channel ------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DbChannel {
    pub id: i64,
    pub guild_id: String,
    pub channel_id: String,
    pub name: String,
    pub topic: String,
    pub position: i32,
    pub enabled: bool,
    pub locked: bool,
    pub parent_id: Option<String>,
    pub everyone_can_view: bool,
    pub channel_type: i16,
    pub flags: i32,
    pub rate_limit_per_user: i32,
}

pub fn list_channels(pool: &dyn PgPool, guild_id: Option<&str>) -> Result<Vec<DbChannel>, PgError> {
    let res = match guild_id.filter(|s| !s.is_empty()) {
        Some(gid) => {
            const SQL_GUILD: &str = "SELECT id, guild_id, channel_id, name, topic, \"position\", \
                enabled, locked, parent_id, everyone_can_view, type, flags, rate_limit_per_user \
                FROM discord_bridge_channel \
                WHERE enabled = TRUE AND guild_id = $1 \
                ORDER BY \"position\" ASC, id ASC";
            pool.exec_params(SQL_GUILD, &[gid])?
        }
        None => {
            const SQL_ALL: &str = "SELECT id, guild_id, channel_id, name, topic, \"position\", \
                enabled, locked, parent_id, everyone_can_view, type, flags, rate_limit_per_user \
                FROM discord_bridge_channel \
                WHERE enabled = TRUE \
                ORDER BY \"position\" ASC, id ASC";
            pool.exec_params(SQL_ALL, &[])?
        }
    };

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        if row.cols.len() < 13 {
            return Err(PgError("short discord_bridge_channel row".to_owned()));
        }
        out.push(DbChannel {
            id: parse_pg_i64(col_str(row, 0))?,
            guild_id: col_str(row, 1).to_owned(),
            channel_id: col_str(row, 2).to_owned(),
            name: col_str(row, 3).to_owned(),
            topic: col_str(row, 4).to_owned(),
            position: parse_pg_i32(col_str(row, 5))?,
            enabled: parse_pg_bool(col_str(row, 6)),
            locked: parse_pg_bool(col_str(row, 7)),
            parent_id: col_opt_string(row, 8),
            everyone_can_view: parse_pg_bool(col_str(row, 9)),
            channel_type: parse_pg_i16(col_str(row, 10))?,
            flags: parse_pg_i32(col_str(row, 11))?,
            rate_limit_per_user: parse_pg_i32(col_str(row, 12))?,
        });
    }
    Ok(out)
}

// ---- discord_bridge_message ------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DbMessage {
    pub id: i64,
    pub channel_id: String,
    pub direction: String,
    pub discord_message_id: Option<String>,
    pub author_key: String,
    pub author_name: String,
    pub author_avatar: Option<String>,
    pub author_color: Option<String>,
    pub author_role: Option<String>,
    pub author_bot: bool,
    pub content: String,
    pub reply_to: Option<String>,
    pub client_id: Option<String>,
    pub reply_mention: bool,
    pub message_type: i16,
    pub flags: i32,
    pub created_at: String,
    pub edited_at: Option<String>,
}

pub fn recent_messages(
    pool: &dyn PgPool,
    channel_id: &str,
    limit: usize,
) -> Result<Vec<DbMessage>, PgError> {
    if channel_id.is_empty() {
        return Err(PgError("invalid channel_id".to_owned()));
    }

    let clamped = limit.clamp(1, HOLT_DB_MAX_RECENT_LIMIT);
    let limit_str = clamped.to_string();

    const SQL: &str = "SELECT id, channel_id, direction, discord_message_id, author_key, \
        author_name, author_avatar, author_color, author_role, author_bot, content, \
        reply_to, client_id, reply_mention, message_type, flags, created_at, edited_at \
        FROM discord_bridge_message \
        WHERE channel_id = $1 AND deleted_at IS NULL \
        ORDER BY id DESC LIMIT $2";

    let res = pool.exec_params(SQL, &[channel_id, limit_str.as_str()])?;
    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        if row.cols.len() < 18 {
            return Err(PgError("short discord_bridge_message row".to_owned()));
        }
        out.push(DbMessage {
            id: parse_pg_i64(col_str(row, 0))?,
            channel_id: col_str(row, 1).to_owned(),
            direction: col_str(row, 2).to_owned(),
            discord_message_id: col_opt_string(row, 3),
            author_key: col_str(row, 4).to_owned(),
            author_name: col_str(row, 5).to_owned(),
            author_avatar: col_opt_string(row, 6),
            author_color: col_opt_string(row, 7),
            author_role: col_opt_string(row, 8),
            author_bot: parse_pg_bool(col_str(row, 9)),
            content: col_str(row, 10).to_owned(),
            reply_to: col_opt_string(row, 11),
            client_id: col_opt_string(row, 12),
            reply_mention: parse_pg_bool(col_str(row, 13)),
            message_type: parse_pg_i16(col_str(row, 14))?,
            flags: parse_pg_i32(col_str(row, 15))?,
            created_at: col_str(row, 16).to_owned(),
            edited_at: col_opt_string(row, 17),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pg_pool::PgResult;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct Call {
        sql: String,
        params: Vec<String>,
    }

    struct MockPool {
        calls: Mutex<Vec<Call>>,
        responses: Mutex<VecDeque<Result<PgResult, PgError>>>,
    }

    impl MockPool {
        fn new(responses: Vec<Result<PgResult, PgError>>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| Call {
                    sql: c.sql.clone(),
                    params: c.params.clone(),
                })
                .collect()
        }
    }

    impl PgPool for MockPool {
        fn exec_params(&self, sql: &str, params: &[&str]) -> Result<PgResult, PgError> {
            self.calls.lock().unwrap().push(Call {
                sql: sql.to_owned(),
                params: params.iter().map(|s| (*s).to_owned()).collect(),
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(PgResult::default()))
        }
    }

    fn row(cols: &[Option<&str>]) -> PgRow {
        PgRow {
            cols: cols.iter().map(|c| c.map(str::to_owned)).collect(),
        }
    }

    #[test]
    fn identity_upsert_and_get() {
        let pool = MockPool::new(vec![
            Ok(PgResult::default()),
            Ok(PgResult::default()),
            Ok(PgResult {
                rows: vec![row(&[
                    Some("abulxt:42"),
                    Some("abulxt"),
                    Some("vida"),
                    Some("https://cdn.example/a.webp"),
                    Some("123456789012345678"),
                    Some("t"),
                    Some("t"),
                    Some("2026-12-15T00:00:00Z"),
                    Some("2026-12-15T01:00:00Z"),
                ])],
                col_count: 9,
            }),
        ]);

        let ident = DbIdentity {
            key: "abulxt:42".to_owned(),
            platform: "abulxt".to_owned(),
            name: "vida".to_owned(),
            avatar: Some("https://cdn.example/a.webp".to_owned()),
            discord_id: Some("123456789012345678".to_owned()),
            admin: true,
            email_verified: true,
            ..DbIdentity::default()
        };
        upsert_identity(&pool, &ident).unwrap();
        let got = get_identity(&pool, "abulxt:42").unwrap().unwrap();
        assert_eq!(got.key, "abulxt:42");
        assert_eq!(got.discord_id.as_deref(), Some("123456789012345678"));
        assert!(got.admin);
        assert!(got.email_verified);

        let calls = pool.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].sql.contains("UPDATE chat_identity SET discord_id = NULL"));
        assert_eq!(calls[0].params, vec!["123456789012345678", "abulxt:42"]);
        assert!(calls[1].sql.contains("INSERT INTO chat_identity"));
        assert_eq!(calls[1].params[5], "true");
    }

    #[test]
    fn presence_roundtrip() {
        let pool = MockPool::new(vec![
            Ok(PgResult::default()),
            Ok(PgResult {
                rows: vec![row(&[Some("dnd")])],
                col_count: 1,
            }),
            Ok(PgResult::default()),
        ]);

        set_presence(&pool, "abulxt:42", PresenceStatus::Dnd).unwrap();
        assert_eq!(
            get_presence(&pool, "abulxt:42").unwrap(),
            Some(PresenceStatus::Dnd)
        );
        assert_eq!(get_presence(&pool, "abulxt:99").unwrap(), None);
    }

    #[test]
    fn ban_check_scopes() {
        let pool = MockPool::new(vec![
            Ok(PgResult {
                rows: vec![row(&[Some("spam")])],
                col_count: 1,
            }),
            Ok(PgResult {
                rows: vec![row(&[Some("")])],
                col_count: 1,
            }),
            Ok(PgResult::default()),
        ]);

        assert_eq!(
            is_banned(&pool, BanSubjectType::Ext, "abulxt:42", Some("111")).unwrap(),
            Some("spam".to_owned())
        );
        assert_eq!(
            is_banned(&pool, BanSubjectType::Ip, "198.51.100.7", None).unwrap(),
            Some("Banned from the community chat.".to_owned())
        );
        assert_eq!(
            is_banned(&pool, BanSubjectType::Discord, "99999999999999999", Some("111")).unwrap(),
            None
        );

        let calls = pool.calls();
        assert_eq!(calls[0].params, vec!["ext", "abulxt:42", "111"]);
        assert_eq!(calls[1].params, vec!["ip", "198.51.100.7", ""]);
        assert_eq!(calls[2].params, vec!["discord", "99999999999999999", "111"]);
    }

    #[test]
    fn list_channels_and_recent_messages() {
        let pool = MockPool::new(vec![
            Ok(PgResult {
                rows: vec![row(&[
                    Some("10"),
                    Some("100"),
                    Some("200"),
                    Some("general"),
                    Some("main chat"),
                    Some("2"),
                    Some("t"),
                    Some("f"),
                    None,
                    Some("t"),
                    Some("0"),
                    Some("0"),
                    Some("5"),
                ])],
                col_count: 13,
            }),
            Ok(PgResult {
                rows: vec![row(&[
                    Some("501"),
                    Some("200"),
                    Some("web"),
                    Some("9001"),
                    Some("abulxt:42"),
                    Some("vida"),
                    None,
                    Some("#ff00ff"),
                    Some("admin"),
                    Some("f"),
                    Some("hello world"),
                    None,
                    Some("cid-1"),
                    Some("t"),
                    Some("0"),
                    Some("0"),
                    Some("2026-12-15T02:00:00Z"),
                    None,
                ])],
                col_count: 18,
            }),
        ]);

        let chs = list_channels(&pool, Some("100")).unwrap();
        assert_eq!(chs.len(), 1);
        assert_eq!(chs[0].name, "general");
        assert_eq!(chs[0].position, 2);
        assert!(chs[0].everyone_can_view);

        let msgs = recent_messages(&pool, "200", 500).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].id, 501);
        assert_eq!(msgs[0].content, "hello world");

        let calls = pool.calls();
        assert_eq!(calls[1].params, vec!["200", "100"]);
    }
}
