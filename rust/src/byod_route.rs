//! Native BYOD domain router mirroring `src/c/byod_route.c` and `link_routes.lua` 1:1.

use std::sync::{Arc, Mutex};

use crate::{
    AppCtx, HOLT_MAX_DOMAIN_LABELS, HOLT_MAX_DOMAIN_LEN, HOLT_SITE_BIT_ABSTRACT,
    HOLT_SITE_MASK_ALL,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ByodSite {
    Abstract = 0,
    Fracital = 1,
    Stomp = 2,
    Holy = 3,
    Krunk = 4,
    HolyWisp = 5,
    Splash = 6,
}

impl ByodSite {
    pub fn as_str(self) -> &'static str {
        match self {
            ByodSite::Abstract => "abstract",
            ByodSite::Fracital => "fracital",
            ByodSite::Stomp => "stomp",
            ByodSite::Holy => "holy",
            ByodSite::Krunk => "krunk",
            ByodSite::HolyWisp => "holywisp",
            ByodSite::Splash => "splash",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "abstract" => Some(ByodSite::Abstract),
            "fracital" => Some(ByodSite::Fracital),
            "stomp" => Some(ByodSite::Stomp),
            "holy" => Some(ByodSite::Holy),
            "krunk" => Some(ByodSite::Krunk),
            "splash" => Some(ByodSite::Splash),
            _ => None,
        }
    }

    fn usable(self, mask: u32) -> Self {
        if (mask & (1u32 << (self as u32))) != 0 {
            self
        } else {
            ByodSite::Abstract
        }
    }
}

#[derive(Clone, Debug)]
pub struct ByodConfig {
    pub fresh_ttl_s: u32,
    pub stale_ttl_s: u32,
    pub retry_ttl_s: u32,
    pub down_ttl_s: u32,
    pub max_entries: usize,
    pub sites_mask: u32,
    pub default_site: ByodSite,
    pub unavailable_site: ByodSite,
    pub redis_hash: String,
    pub invalidation_channel: String,
}

impl Default for ByodConfig {
    fn default() -> Self {
        Self {
            fresh_ttl_s: 30,
            stale_ttl_s: 86400,
            retry_ttl_s: 5,
            down_ttl_s: 2,
            max_entries: 4096,
            sites_mask: HOLT_SITE_MASK_ALL,
            default_site: ByodSite::HolyWisp,
            unavailable_site: ByodSite::Abstract,
            redis_hash: "linkroute:v1".to_string(),
            invalidation_channel: "linkroute:invalidate".to_string(),
        }
    }
}

pub fn normalize_host(host: &str) -> Option<String> {
    let base = if let Some((h, port)) = host.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        host
    };
    let trimmed = base.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > HOLT_MAX_DOMAIN_LEN + 4 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let stripped = lower.strip_prefix("www.").unwrap_or(&lower);
    if stripped.is_empty()
        || stripped.len() > HOLT_MAX_DOMAIN_LEN
        || stripped.starts_with('.')
        || stripped.contains("..")
    {
        return None;
    }
    Some(stripped.to_string())
}

pub fn normalize_sni(sni: &str) -> Option<String> {
    let trimmed = sni.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > HOLT_MAX_DOMAIN_LEN {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    if labels.last()?.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

pub fn domain_candidates(norm_host: &str) -> Vec<String> {
    let mut out = Vec::new();
    if norm_host.is_empty() {
        return out;
    }
    out.push(norm_host.to_string());
    let mut rest = norm_host;
    while out.len() < HOLT_MAX_DOMAIN_LABELS {
        let Some((_, after)) = rest.split_once('.') else {
            break;
        };
        if !after.contains('.') {
            break;
        }
        out.push(after.to_string());
        rest = after;
    }
    out
}

#[derive(Clone, Debug)]
struct ByodEntry {
    host: String,
    fresh_site: ByodSite,
    fresh_until_ms: u64,
    stale_site: ByodSite,
    stale_until_ms: u64,
    has_stale: bool,
    last_access_ms: u64,
}

struct ByodState {
    entries: Vec<ByodEntry>,
    redis_down_until_ms: u64,
    sub_id: Option<u64>,
}

pub struct ByodRouter {
    cfg: ByodConfig,
    app: Arc<AppCtx>,
    state: Mutex<ByodState>,
}

impl ByodRouter {
    pub fn new(mut cfg: ByodConfig, app: Arc<AppCtx>) -> Arc<Self> {
        if cfg.fresh_ttl_s == 0 {
            cfg.fresh_ttl_s = 30;
        }
        if cfg.stale_ttl_s == 0 {
            cfg.stale_ttl_s = 86400;
        }
        if cfg.retry_ttl_s == 0 {
            cfg.retry_ttl_s = 5;
        }
        if cfg.down_ttl_s == 0 {
            cfg.down_ttl_s = 2;
        }
        if cfg.max_entries == 0 {
            cfg.max_entries = 4096;
        }
        if cfg.sites_mask == 0 {
            cfg.sites_mask = HOLT_SITE_MASK_ALL;
        }
        cfg.sites_mask |= HOLT_SITE_BIT_ABSTRACT;
        if cfg.redis_hash.is_empty() {
            cfg.redis_hash = "linkroute:v1".to_string();
        }

        let router = Arc::new(Self {
            cfg: cfg.clone(),
            app: Arc::clone(&app),
            state: Mutex::new(ByodState {
                entries: Vec::new(),
                redis_down_until_ms: 0,
                sub_id: None,
            }),
        });

        if !cfg.invalidation_channel.is_empty() {
            if let Some(redis) = &app.redis {
                let weak = Arc::downgrade(&router);
                if let Ok(sub_id) = redis.subscribe(
                    &cfg.invalidation_channel,
                    Arc::new(move |_ch, msg| {
                        let Some(r) = weak.upgrade() else { return };
                        if msg.is_empty() || msg == b"*" {
                            r.invalidate(None);
                            return;
                        }
                        if msg.len() > HOLT_MAX_DOMAIN_LEN {
                            return;
                        }
                        if let Ok(s) = std::str::from_utf8(msg) {
                            r.invalidate(Some(s));
                        }
                    }),
                ) {
                    router.state.lock().unwrap().sub_id = Some(sub_id);
                }
            }
        }
        router
    }

    pub fn invalidate(&self, domain: Option<&str>) {
        let mut st = self.state.lock().unwrap();
        let Some(dom) = domain.filter(|d| !d.is_empty() && *d != "*") else {
            for e in &mut st.entries {
                e.fresh_until_ms = 0;
            }
            return;
        };
        let Some(norm) = normalize_host(dom) else {
            return;
        };
        let dot_suffix = format!(".{norm}");
        for e in &mut st.entries {
            if e.host == norm || e.host.ends_with(&dot_suffix) {
                e.fresh_until_ms = 0;
            }
        }
    }

    pub fn resolve(&self, host: &str) -> ByodSite {
        let Some(norm) = normalize_host(host) else {
            return self.cfg.default_site.usable(self.cfg.sites_mask);
        };
        let now_ms = self.app.clock.now_ms();
        let redis_down;
        {
            let mut st = self.state.lock().unwrap();
            if let Some(e) = st.entries.iter_mut().find(|e| e.host == norm) {
                if now_ms < e.fresh_until_ms {
                    e.last_access_ms = now_ms;
                    return e.fresh_site.usable(self.cfg.sites_mask);
                }
            }
            redis_down = now_ms < st.redis_down_until_ms;
        }

        let mut answered = false;
        let mut got_valid = false;
        let mut resolved = self.cfg.default_site;

        if !redis_down {
            if let Some(redis) = &self.app.redis {
                let cands = domain_candidates(&norm);
                let mut fields: Vec<&str> = Vec::with_capacity(cands.len() + 1);
                fields.push("__ready");
                for c in &cands {
                    fields.push(c.as_str());
                }
                if let Ok(vals) = redis.hmget(&self.cfg.redis_hash, &fields) {
                    answered = true;
                    if vals.first().and_then(|v| v.as_deref()).is_some() {
                        got_valid = true;
                        resolved = self.cfg.default_site;
                        for v in vals.iter().skip(1) {
                            if let Some(parsed) = v.as_deref().and_then(ByodSite::parse) {
                                resolved = parsed;
                                break;
                            }
                        }
                    }
                }
            }
        }

        let now_ms = self.app.clock.now_ms();
        let mut st = self.state.lock().unwrap();
        let idx = if let Some(i) = st.entries.iter().position(|e| e.host == norm) {
            st.entries[i].last_access_ms = now_ms;
            i
        } else if st.entries.len() < self.cfg.max_entries {
            st.entries.push(ByodEntry {
                host: norm,
                fresh_site: self.cfg.default_site,
                fresh_until_ms: 0,
                stale_site: self.cfg.default_site,
                stale_until_ms: 0,
                has_stale: false,
                last_access_ms: now_ms,
            });
            st.entries.len() - 1
        } else {
            let victim = st
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_access_ms)
                .map(|(i, _)| i)
                .unwrap_or(0);
            st.entries[victim] = ByodEntry {
                host: norm,
                fresh_site: self.cfg.default_site,
                fresh_until_ms: 0,
                stale_site: self.cfg.default_site,
                stale_until_ms: 0,
                has_stale: false,
                last_access_ms: now_ms,
            };
            victim
        };

        if got_valid {
            let e = &mut st.entries[idx];
            e.fresh_site = resolved;
            e.fresh_until_ms = now_ms + (self.cfg.fresh_ttl_s as u64) * 1000;
            e.stale_site = resolved;
            e.stale_until_ms = now_ms + (self.cfg.stale_ttl_s as u64) * 1000;
            e.has_stale = true;
            return resolved.usable(self.cfg.sites_mask);
        }

        if !redis_down && !answered {
            st.redis_down_until_ms = now_ms + (self.cfg.down_ttl_s as u64) * 1000;
        }
        let e = &mut st.entries[idx];
        let fallback = if e.has_stale && now_ms < e.stale_until_ms {
            e.stale_site
        } else {
            self.cfg.unavailable_site
        };
        e.fresh_site = fallback;
        e.fresh_until_ms = now_ms + (self.cfg.retry_ttl_s as u64) * 1000;
        fallback.usable(self.cfg.sites_mask)
    }
}

impl Drop for ByodRouter {
    fn drop(&mut self) {
        if let Some(sub_id) = self.state.get_mut().ok().and_then(|s| s.sub_id.take()) {
            if let Some(redis) = &self.app.redis {
                redis.unsubscribe(sub_id);
            }
        }
    }
}
