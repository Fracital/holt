//! Holt backend 1:1 Rust skeleton mirroring `include/holt/holt.h` and `src/c/*.c`.

pub mod auth;
pub mod bridge_db;
pub mod byod_route;
pub mod crypto;
pub mod domain_gate;
pub mod embed_policy;
pub mod http;
pub mod identity_token;
pub mod pg_pool;
pub mod redis_client;
pub mod room;

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use auth::{LicenseInfo, LicenseStatus, Principal};
use byod_route::{ByodConfig, ByodRouter, ByodSite};
use crypto::{json_escape, json_get_string};
use domain_gate::{DomainDecision, DomainGate, DomainGateConfig};
use http::{HttpReq, HttpResp, WsConn, WsFrame, WsOpcode};
use pg_pool::PgPool;
use redis_client::RedisClient;
use room::RoomMgr;

pub const HOLT_ABI_VERSION: u32 = 1;
pub const HOLT_MAX_DOMAIN_LEN: usize = 253;
pub const HOLT_MAX_DOMAIN_LABELS: usize = 10;
pub const HOLT_MAX_HEADERS: usize = 32;
pub const HOLT_MAX_PLATFORMS: usize = 32;
pub const HOLT_MAX_REVOKED_LIDS: usize = 128;
pub const HOLT_MAX_ROOMS: usize = 256;
pub const HOLT_MAX_ROOM_MEMBERS: usize = 128;
pub const HOLT_MAX_LICENSE_CHARS: usize = 2048;

pub const HOLT_SITE_BIT_ABSTRACT: u32 = 1 << 0;
pub const HOLT_SITE_BIT_FRACITAL: u32 = 1 << 1;
pub const HOLT_SITE_BIT_STOMP: u32 = 1 << 2;
pub const HOLT_SITE_BIT_HOLY: u32 = 1 << 3;
pub const HOLT_SITE_BIT_KRUNK: u32 = 1 << 4;
pub const HOLT_SITE_BIT_HOLYWISP: u32 = 1 << 5;
pub const HOLT_SITE_BIT_SPLASH: u32 = 1 << 6;
pub const HOLT_SITE_MASK_ALL: u32 = 0x7F;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoltError {
    AbiMismatch,
    InvalidArg,
    InvalidToken,
    Backend,
    Internal,
}

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
    fn wall_sec(&self) -> i64;
}

pub struct SystemClock {
    boot: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        self.boot.elapsed().as_millis() as u64
    }

    fn wall_sec(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

pub struct AppCtx {
    pub abi_version: u32,
    pub redis: Option<Arc<dyn RedisClient>>,
    pub pg: Option<Arc<dyn PgPool>>,
    pub clock: Arc<dyn Clock>,
}

#[derive(Clone, Debug, Default)]
pub struct PlatformConfig {
    pub id: String,
    pub name: String,
    pub identity_namespace: String,
    pub trusted: bool,
    pub chat_enabled: bool,
    pub default_guild: String,
    pub registered_lids: Vec<String>,
}

#[derive(Clone)]
pub struct HoltConfig {
    pub byod_token: String,
    pub session_secret: String,
    pub licensing_enabled: bool,
    pub license_secret: String,
    pub revoked_lids: Vec<String>,
    pub platforms: Vec<PlatformConfig>,
    pub byod: ByodConfig,
    pub gate: DomainGateConfig,
}

impl Default for HoltConfig {
    fn default() -> Self {
        Self {
            byod_token: String::new(),
            session_secret: String::new(),
            licensing_enabled: true,
            license_secret: String::new(),
            revoked_lids: Vec::new(),
            platforms: Vec::new(),
            byod: ByodConfig::default(),
            gate: DomainGateConfig::default(),
        }
    }
}

pub struct HoltCtx {
    pub cfg: HoltConfig,
    pub app: Arc<AppCtx>,
    byod: Arc<ByodRouter>,
    gate: DomainGate,
    rooms: RoomMgr,
}

impl HoltCtx {
    pub fn new(cfg: HoltConfig, app: Arc<AppCtx>) -> Result<Self, HoltError> {
        if app.abi_version != HOLT_ABI_VERSION {
            return Err(HoltError::AbiMismatch);
        }
        let byod_hash = if cfg.byod.redis_hash.is_empty() {
            "linkroute:v1".to_string()
        } else {
            cfg.byod.redis_hash.clone()
        };
        let byod = ByodRouter::new(cfg.byod.clone(), Arc::clone(&app));
        let gate = DomainGate::new(cfg.gate.clone(), byod_hash, Arc::clone(&app));
        let rooms = RoomMgr::new();
        Ok(Self {
            cfg,
            app,
            byod,
            gate,
            rooms,
        })
    }

    pub fn wall_sec(&self) -> i64 {
        self.app.clock.wall_sec()
    }

    pub fn find_platform(&self, id: &str) -> Option<&PlatformConfig> {
        self.cfg.platforms.iter().find(|p| p.id == id)
    }

    pub fn byod_resolve(&self, host: &str) -> ByodSite {
        self.byod.resolve(host)
    }

    pub fn byod_invalidate(&self, domain: Option<&str>) {
        self.byod.invalidate(domain);
    }

    pub fn allow_domain(&self, sni: &str) -> DomainDecision {
        self.gate.allow(sni)
    }

    pub fn domain_gate_invalidate(&self, sni: Option<&str>) {
        self.gate.invalidate(sni);
    }

    pub fn acme_get_token(&self, token: &str) -> Result<Option<String>, HoltError> {
        if !valid_acme_token(token) {
            return Err(HoltError::InvalidArg);
        }
        let redis = self.app.redis.as_ref().ok_or(HoltError::Backend)?;
        let key = self.cfg.gate.acme_key_pattern.replace("%s", token);
        redis.get(&key).map_err(|_| HoltError::Backend)
    }

    pub fn acme_set_token(&self, token: &str, key_auth: &str, ttl_ms: u64) -> Result<(), HoltError> {
        if !valid_acme_token(token) {
            return Err(HoltError::InvalidArg);
        }
        let redis = self.app.redis.as_ref().ok_or(HoltError::Backend)?;
        let key = self.cfg.gate.acme_key_pattern.replace("%s", token);
        let ttl = if ttl_ms == 0 { 300_000 } else { ttl_ms };
        redis
            .set(&key, key_auth.as_bytes(), ttl)
            .map_err(|_| HoltError::Backend)
    }

    pub fn verify_byod_token(&self, token: Option<&str>) -> bool {
        auth::verify_byod_token(self, token)
    }

    pub fn check_license(
        &self,
        platform_id: &str,
        token: Option<&str>,
    ) -> Result<Option<LicenseInfo>, LicenseStatus> {
        auth::check_license(self, platform_id, token)
    }

    pub fn issue_session(&self, p: &Principal, ttl_s: u32) -> Result<String, HoltError> {
        auth::issue_session(self, p, ttl_s)
    }

    pub fn verify_session(&self, token: &str) -> Result<Principal, HoltError> {
        auth::verify_session(self, token)
    }

    pub fn sign_principal(&self, p: &Principal) -> Result<String, HoltError> {
        auth::sign_principal(self, p)
    }

    pub fn verify_principal(&self, header_val: &str) -> Result<Principal, HoltError> {
        auth::verify_principal(self, header_val)
    }

    pub fn is_ip_banned(&self, client_ip: &str) -> Result<bool, HoltError> {
        auth::is_ip_banned(self, client_ip)
    }

    pub fn on_http(&self, req: &HttpReq<'_>, resp: &mut HttpResp) -> Result<bool, HoltError> {
        let path = req.path;
        let method = req.method;

        if path == "/healthz" {
            resp.status = 200;
            resp.content_type = "text/plain; charset=utf-8".to_string();
            resp.set_body(b"ok");
            return Ok(true);
        }

        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            if method == "GET" {
                if !valid_acme_token(token) {
                    resp.set_json(400, "{\"error\":\"invalid token\"}");
                    return Ok(true);
                }
                match self.acme_get_token(token) {
                    Ok(Some(val)) => {
                        resp.status = 200;
                        resp.content_type = "text/plain; charset=utf-8".to_string();
                        resp.set_body(val.as_bytes());
                    }
                    _ => resp.set_json(404, "{\"error\":\"challenge not found\"}"),
                }
                return Ok(true);
            }
        }

        if (path == "/ask" || path == "/internal/ask") && method == "GET" {
            if !self.verify_byod_token(req.header("X-BYOD-Token")) {
                resp.set_json(403, "{\"error\":\"invalid byod token\"}");
                return Ok(true);
            }
            let Some(domain) = query_param(req.query, "domain") else {
                resp.set_json(400, "{\"error\":\"missing domain\"}");
                return Ok(true);
            };
            match self.allow_domain(&domain) {
                DomainDecision::Allow => {
                    if path == "/ask" {
                        resp.status = 204;
                        resp.set_body(b"");
                    } else {
                        resp.set_json(200, "{\"allow\":true}");
                    }
                }
                DomainDecision::Deny => resp.set_json(403, "{\"allow\":false}"),
                DomainDecision::Error => resp.set_json(503, "{\"error\":\"gate unavailable\"}"),
            }
            return Ok(true);
        }

        if path.starts_with("/room/") {
            if self.is_ip_banned(req.client_ip).unwrap_or(false) {
                resp.set_json(403, "{\"error\":\"banned\"}");
                return Ok(true);
            }
            if path == "/room/session" && method == "POST" {
                if !self.verify_byod_token(req.header("X-BYOD-Token")) {
                    resp.set_json(403, "{\"error\":\"invalid byod token\"}");
                    return Ok(true);
                }
                let name = std::str::from_utf8(req.body)
                    .ok()
                    .and_then(|b| json_get_string(b, "name"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "guest".to_string());
                let key = format!(
                    "room:{}",
                    if req.client_ip.is_empty() { "anon" } else { req.client_ip }
                );
                let p = Principal {
                    key: key.clone(),
                    platform_id: "room".to_string(),
                    name,
                    ..Default::default()
                };
                match self.issue_session(&p, 900) {
                    Ok(tok) => {
                        let json = format!(
                            "{{\"session\":\"{}\",\"key\":\"{}\",\"client_ip\":\"{}\"}}",
                            tok,
                            json_escape(&key),
                            json_escape(req.client_ip)
                        );
                        resp.set_json(200, &json);
                    }
                    Err(_) => resp.set_json(500, "{\"error\":\"session issue failed\"}"),
                }
                return Ok(true);
            }
            if method == "GET" {
                if let Some(room_id) = path
                    .strip_prefix("/room/")
                    .and_then(|r| r.strip_suffix("/state"))
                {
                    if !valid_room_id(room_id) {
                        resp.set_json(400, "{\"error\":\"invalid room\"}");
                        return Ok(true);
                    }
                    self.rooms.http_state(room_id, resp);
                    return Ok(true);
                }
            }
            resp.set_json(404, "{\"error\":\"not found\"}");
            return Ok(true);
        }

        if let Some((plat_id, rest)) = split_platform_path(path) {
            let pconf = self.find_platform(plat_id);
            if pconf.is_none() && plat_id != "systemya" {
                return Ok(false);
            }
            if self.is_ip_banned(req.client_ip).unwrap_or(false) {
                resp.set_json(403, "{\"error\":\"banned\"}");
                return Ok(true);
            }
            if self
                .check_license(plat_id, req.header("X-Holt-License"))
                .is_err()
            {
                if rest == "/_holt/me" || rest == "/_holt/session" {
                    resp.set_json(403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
                } else {
                    resp.status = 403;
                    resp.content_type = "text/plain; charset=utf-8".to_string();
                    resp.set_body(
                        b"This site is not licensed to embed this chat, or its license has expired or been revoked.",
                    );
                }
                return Ok(true);
            }

            if rest.is_empty() {
                resp.status = 308;
                resp.set_header("Location", &format!("/{plat_id}/"));
                resp.set_body(b"");
                return Ok(true);
            }

            if rest == "/_holt/session" {
                if method != "POST" {
                    resp.set_json(405, "{\"error\":\"method not allowed\"}");
                    return Ok(true);
                }
                if req.header("X-Holt") != Some("1") {
                    resp.set_json(403, "{\"error\":\"missing X-Holt header\"}");
                    return Ok(true);
                }
                resp.set_header("Vary", "Cookie, Authorization");
                let ns = pconf
                    .filter(|c| !c.identity_namespace.is_empty())
                    .map(|c| c.identity_namespace.as_str())
                    .unwrap_or(plat_id);
                let key = format!(
                    "{}:{}",
                    ns,
                    if req.client_ip.is_empty() { "anon" } else { req.client_ip }
                );
                let name = format!("{plat_id}-user");
                let p = Principal {
                    key: key.clone(),
                    platform_id: plat_id.to_string(),
                    name: name.clone(),
                    ..Default::default()
                };
                match self.issue_session(&p, 900) {
                    Ok(tok) => {
                        let exp_ms = (self.wall_sec() + 900) * 1000;
                        let json = format!(
                            "{{\"session\":\"{}\",\"expiresAt\":{},\"principal\":{{\"key\":\"{}\",\"platform\":\"{}\",\"name\":\"{}\",\"emailVerified\":false,\"avatar\":null,\"tier\":null,\"admin\":false}},\"links\":{{}}}}",
                            tok,
                            exp_ms,
                            json_escape(&key),
                            plat_id,
                            json_escape(&name)
                        );
                        resp.set_json(200, &json);
                    }
                    Err(_) => resp.set_json(500, "{\"error\":\"session issue failed\"}"),
                }
                return Ok(true);
            }

            if rest == "/_holt/me" || rest == "/_holt/api/auth/me" {
                if method != "GET" {
                    resp.set_json(405, "{\"error\":\"method not allowed\"}");
                    return Ok(true);
                }
                if rest == "/_holt/me" && req.header("X-Holt") != Some("1") {
                    resp.set_json(403, "{\"error\":\"missing X-Holt header\"}");
                    return Ok(true);
                }
                resp.set_header("Vary", "Cookie, Authorization");
                let principal = extract_bearer(req)
                    .and_then(|t| self.verify_session(t).ok())
                    .filter(|p| p.platform_id == plat_id);
                match principal {
                    Some(p) => {
                        let json = format!(
                            "{{\"principal\":{{\"key\":\"{}\",\"platform\":\"{}\",\"name\":\"{}\",\"emailVerified\":{},\"admin\":{}}},\"links\":{{}}}}",
                            json_escape(&p.key),
                            json_escape(&p.platform_id),
                            json_escape(&p.name),
                            if p.email_verified { "true" } else { "false" },
                            if p.admin { "true" } else { "false" }
                        );
                        resp.set_json(200, &json);
                    }
                    None => resp.set_json(200, "{\"principal\":null,\"links\":{}}"),
                }
                return Ok(true);
            }

            if rest == "/state" && method == "GET" {
                self.rooms.http_state(plat_id, resp);
                return Ok(true);
            }

            resp.set_json(404, "{\"error\":\"not found\"}");
            return Ok(true);
        }

        Ok(false)
    }

    pub fn on_ws(&self, conn: &Arc<dyn WsConn>, frame: &WsFrame<'_>) -> Result<bool, HoltError> {
        if let Some(room_id) = conn.path().strip_prefix("/room/") {
            if !valid_room_id(room_id) {
                conn.close(1008, "invalid room");
                return Ok(true);
            }
            return self
                .rooms
                .on_ws(self, room_id, Some("room"), false, conn, frame);
        }
        if let Some((plat_id, rest)) = split_platform_path(conn.path()) {
            if rest == "/_holt/api/rt" {
                if self.find_platform(plat_id).is_none() && plat_id != "systemya" {
                    return Ok(false);
                }
                if frame.opcode == WsOpcode::Open
                    && self.check_license(plat_id, conn.license_hdr()).is_err()
                {
                    conn.close(4003, "unlicensed");
                    return Ok(true);
                }
                return self
                    .rooms
                    .on_ws(self, plat_id, Some(plat_id), true, conn, frame);
            }
        }
        Ok(false)
    }
}

fn valid_acme_token(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_room_id(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn split_platform_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix('/')?;
    let (slug, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let b = slug.as_bytes();
    if !(1..=32).contains(&b.len())
        || !b[0].is_ascii_lowercase()
        || !b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return None;
    }
    Some((slug, tail))
}

fn extract_bearer<'a>(req: &HttpReq<'a>) -> Option<&'a str> {
    let auth = req.header("Authorization")?;
    let rest = auth.strip_prefix("Bearer")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let tok = rest.trim_start_matches([' ', '\t']);
    if tok.is_empty() || tok.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
        return None;
    }
    Some(tok)
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for seg in query.split('&') {
        if let Some((k, v)) = seg.split_once('=') {
            if k == key {
                return Some(v.replace('+', " "));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byod_route::{normalize_host, normalize_sni};
    use crate::crypto::jwt_sign_hs256;
    use crate::http::HttpHeader;
    use crate::pg_pool::{PgError, PgResult, PgRow};
    use crate::redis_client::{RedisError, RedisPubSubCb};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    struct FakeClock {
        ms: AtomicU64,
        wall: AtomicI64,
    }
    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.ms.load(Ordering::Relaxed)
        }
        fn wall_sec(&self) -> i64 {
            self.wall.load(Ordering::Relaxed)
        }
    }

    struct MockRedis {
        routes: Mutex<HashMap<String, String>>,
        kv: Mutex<HashMap<String, String>>,
        down: Mutex<bool>,
        hmget_calls: AtomicUsize,
        sub_cb: Mutex<Option<RedisPubSubCb>>,
    }
    impl RedisClient for MockRedis {
        fn hmget(&self, _key: &str, fields: &[&str]) -> Result<Vec<Option<String>>, RedisError> {
            self.hmget_calls.fetch_add(1, Ordering::Relaxed);
            if *self.down.lock().unwrap() {
                return Err(RedisError("down".into()));
            }
            let routes = self.routes.lock().unwrap();
            let mut out = Vec::with_capacity(fields.len());
            for &f in fields {
                if f == "__ready" {
                    out.push(Some("1765000000".into()));
                } else {
                    out.push(routes.get(f).cloned());
                }
            }
            Ok(out)
        }
        fn get(&self, key: &str) -> Result<Option<String>, RedisError> {
            Ok(self.kv.lock().unwrap().get(key).cloned())
        }
        fn set(&self, key: &str, val: &[u8], _ttl_ms: u64) -> Result<(), RedisError> {
            self.kv
                .lock()
                .unwrap()
                .insert(key.into(), String::from_utf8_lossy(val).into());
            Ok(())
        }
        fn del(&self, key: &str) -> Result<usize, RedisError> {
            Ok(usize::from(self.kv.lock().unwrap().remove(key).is_some()))
        }
        fn publish(&self, _ch: &str, _msg: &[u8]) -> Result<usize, RedisError> {
            Ok(1)
        }
        fn subscribe(&self, _ch: &str, cb: RedisPubSubCb) -> Result<u64, RedisError> {
            *self.sub_cb.lock().unwrap() = Some(cb);
            Ok(1)
        }
    }

    struct MockPg {
        queries: AtomicUsize,
        approved: String,
    }
    impl PgPool for MockPg {
        fn exec_params(&self, sql: &str, params: &[&str]) -> Result<PgResult, PgError> {
            assert!(sql.contains("link_route"));
            self.queries.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(30));
            if params.iter().any(|&p| p == self.approved) {
                Ok(PgResult {
                    rows: vec![PgRow {
                        cols: vec![Some("1".into())],
                    }],
                    col_count: 1,
                })
            } else {
                Ok(PgResult::default())
            }
        }
    }

    #[test]
    fn parity_byod_routing_and_pubsub() {
        assert_eq!(normalize_host("WWW.Example.COM:443").as_deref(), Some("example.com"));
        assert_eq!(normalize_sni("WWW.Example.COM.").as_deref(), Some("www.example.com"));
        assert!(normalize_sni("1.2.3.4.5").is_none());

        let redis = Arc::new(MockRedis {
            routes: Mutex::new(HashMap::from([
                ("example.com".into(), "fracital".into()),
                ("sub.example.com".into(), "stomp".into()),
                ("krunk.custom".into(), "krunk".into()),
            ])),
            kv: Mutex::new(HashMap::new()),
            down: Mutex::new(false),
            hmget_calls: AtomicUsize::new(0),
            sub_cb: Mutex::new(None),
        });
        let clock = Arc::new(FakeClock {
            ms: AtomicU64::new(1_000_000),
            wall: AtomicI64::new(1_765_000_000),
        });
        let app = Arc::new(AppCtx {
            abi_version: HOLT_ABI_VERSION,
            redis: Some(redis.clone()),
            pg: None,
            clock: clock.clone(),
        });
        let ctx = HoltCtx::new(HoltConfig::default(), app).unwrap();

        assert_eq!(ctx.byod_resolve("deep.sub.example.com"), ByodSite::Stomp);
        assert_eq!(ctx.byod_resolve("other.example.com"), ByodSite::Fracital);
        assert_eq!(ctx.byod_resolve("WWW.KRUNK.CUSTOM:443"), ByodSite::Krunk);
        assert_eq!(ctx.byod_resolve("unregistered.invalid"), ByodSite::HolyWisp);

        // Fresh cache hit + stale survival across invalidation during outage.
        ctx.byod_invalidate(Some("krunk.custom"));
        *redis.down.lock().unwrap() = true;
        assert_eq!(ctx.byod_resolve("krunk.custom"), ByodSite::Krunk);
    }

    #[test]
    fn parity_domain_gate_single_flight() {
        let pg = Arc::new(MockPg {
            queries: AtomicUsize::new(0),
            approved: "fresh-sni.example".into(),
        });
        let acme_orders = Arc::new(AtomicUsize::new(0));
        let acme_last = Arc::new(Mutex::new(String::new()));
        let acme_orders_c = acme_orders.clone();
        let acme_last_c = acme_last.clone();

        let mut cfg = HoltConfig::default();
        cfg.gate.on_acme_order = Some(Arc::new(move |dom| {
            *acme_last_c.lock().unwrap() = dom.to_string();
            acme_orders_c.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));

        let app = Arc::new(AppCtx {
            abi_version: HOLT_ABI_VERSION,
            redis: None,
            pg: Some(pg.clone()),
            clock: Arc::new(SystemClock::default()),
        });
        let ctx = Arc::new(HoltCtx::new(cfg, app).unwrap());

        let mut handles = Vec::new();
        for _ in 0..16 {
            let c = ctx.clone();
            handles.push(thread::spawn(move || c.allow_domain("WWW.FRESH-SNI.EXAMPLE")));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), DomainDecision::Allow);
        }
        assert_eq!(pg.queries.load(Ordering::Relaxed), 1);
        assert_eq!(acme_orders.load(Ordering::Relaxed), 1);
        assert_eq!(*acme_last.lock().unwrap(), "www.fresh-sni.example");
    }

    #[test]
    fn parity_license_session_and_http() {
        let clock = Arc::new(FakeClock {
            ms: AtomicU64::new(1_000_000),
            wall: AtomicI64::new(1_765_000_000),
        });
        let mut cfg = HoltConfig::default();
        cfg.byod_token = "byod-secret".into();
        cfg.license_secret = "license-secret-at-least-32-chars-0001".into();
        cfg.session_secret = "session-secret-at-least-32-chars-0001".into();

        let app = Arc::new(AppCtx {
            abi_version: HOLT_ABI_VERSION,
            redis: None,
            pg: None,
            clock,
        });
        let ctx = HoltCtx::new(cfg.clone(), app).unwrap();

        // Malformed exp must be rejected as Invalid, never non-expiring.
        let bad_exp = jwt_sign_hs256(
            "{\"typ\":\"holt-license\",\"lid\":\"valid_lid_12345\",\"platform\":\"systemya\",\"iat\":1764999000,\"exp\":\"bad\"}",
            &cfg.license_secret,
        )
        .unwrap();
        assert_eq!(
            ctx.check_license("systemya", Some(&bad_exp)),
            Err(LicenseStatus::Invalid)
        );

        let good_lic = jwt_sign_hs256(
            "{\"typ\":\"holt-license\",\"lid\":\"valid_lid_12345\",\"platform\":\"systemya\",\"iat\":1764999000}",
            &cfg.license_secret,
        )
        .unwrap();
        let hdrs = [
            HttpHeader { name: "X-Holt-License", value: &good_lic },
            HttpHeader { name: "X-Holt", value: "1" },
        ];
        let req = HttpReq {
            method: "POST",
            path: "/systemya/_holt/session",
            query: "",
            host: "holt.example",
            client_ip: "198.51.100.77",
            headers: &hdrs,
            body: b"",
        };
        let mut resp = HttpResp::new();
        assert_eq!(ctx.on_http(&req, &mut resp).unwrap(), true);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert!(body.contains("systemya:198.51.100.77"));
    }
}
