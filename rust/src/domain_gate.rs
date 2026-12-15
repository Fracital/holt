//! On-demand TLS SNI domain approval gate with positive/negative cache and per-SNI
//! single-flight coalescing. Mirrors `src/c/domain_gate.c` 1:1.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

use crate::byod_route::{domain_candidates, normalize_host, normalize_sni, ByodSite};
use crate::{AppCtx, HoltError};

#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainDecision {
    Error = -1,
    Deny = 0,
    Allow = 1,
}

pub type DnsCheckCb = Arc<dyn Fn(&str) -> Result<bool, HoltError> + Send + Sync>;
pub type AcmeOrderCb = Arc<dyn Fn(&str) -> Result<(), HoltError> + Send + Sync>;

#[derive(Clone)]
pub struct DomainGateConfig {
    pub positive_ttl_s: u32,
    pub negative_ttl_s: u32,
    pub max_entries: usize,
    pub cert_key_pattern: String,
    pub acme_key_pattern: String,
    pub static_allow_domains: Vec<String>,
    pub dns_check: Option<DnsCheckCb>,
    pub on_acme_order: Option<AcmeOrderCb>,
}

impl Default for DomainGateConfig {
    fn default() -> Self {
        Self {
            positive_ttl_s: 300,
            negative_ttl_s: 30,
            max_entries: 4096,
            cert_key_pattern: "auto-ssl:%s:latest".to_string(),
            acme_key_pattern: "holywisp:acme:%s".to_string(),
            static_allow_domains: Vec::new(),
            dns_check: None,
            on_acme_order: None,
        }
    }
}

struct GateCacheEntry {
    sni: String,
    decision: DomainDecision,
    expires_at_ms: u64,
    last_access_ms: u64,
}

struct Flight {
    state: Mutex<Option<DomainDecision>>,
    cv: Condvar,
}

struct GateState {
    entries: Vec<GateCacheEntry>,
    inflight: HashMap<String, Arc<Flight>>,
}

pub struct DomainGate {
    cfg: DomainGateConfig,
    byod_hash: String,
    app: Arc<AppCtx>,
    state: Mutex<GateState>,
}

impl DomainGate {
    pub fn new(mut cfg: DomainGateConfig, byod_hash: String, app: Arc<AppCtx>) -> Self {
        if cfg.positive_ttl_s == 0 {
            cfg.positive_ttl_s = 300;
        }
        if cfg.negative_ttl_s == 0 {
            cfg.negative_ttl_s = 30;
        }
        if cfg.max_entries == 0 {
            cfg.max_entries = 4096;
        }
        if cfg.cert_key_pattern.is_empty() {
            cfg.cert_key_pattern = "auto-ssl:%s:latest".to_string();
        }
        if cfg.acme_key_pattern.is_empty() {
            cfg.acme_key_pattern = "holywisp:acme:%s".to_string();
        }
        Self {
            cfg,
            byod_hash,
            app,
            state: Mutex::new(GateState {
                entries: Vec::new(),
                inflight: HashMap::new(),
            }),
        }
    }

    pub fn invalidate(&self, sni: Option<&str>) {
        let mut st = self.state.lock().unwrap();
        let Some(s) = sni.filter(|x| !x.is_empty() && *x != "*") else {
            st.entries.clear();
            return;
        };
        if let Some(norm) = normalize_sni(s) {
            st.entries.retain(|e| e.sni != norm);
        }
    }

    fn static_allow_match(&self, exact_sni: &str) -> bool {
        for pat in &self.cfg.static_allow_domains {
            if pat == exact_sni {
                return true;
            }
            if let Some(suffix) = pat.strip_prefix('*') {
                if exact_sni.len() > suffix.len() && exact_sni.ends_with(suffix) {
                    return true;
                }
            }
        }
        false
    }

    fn lookup_backend(&self, exact_sni: &str) -> DomainDecision {
        let mut approved = false;
        let mut has_cert = false;
        let mut any_ok = false;
        let mut any_err = false;

        let cands = normalize_host(exact_sni)
            .map(|h| domain_candidates(&h))
            .unwrap_or_default();

        if self.static_allow_match(exact_sni) {
            approved = true;
            any_ok = true;
        }

        if let Some(redis) = &self.app.redis {
            if !approved && !cands.is_empty() {
                let mut fields: Vec<&str> = Vec::with_capacity(cands.len() + 1);
                fields.push("__ready");
                for c in &cands {
                    fields.push(c.as_str());
                }
                match redis.hmget(&self.byod_hash, &fields) {
                    Ok(vals) => {
                        if vals.first().and_then(|v| v.as_deref()).is_some() {
                            any_ok = true;
                            for v in vals.iter().skip(1) {
                                if v.as_deref().and_then(ByodSite::parse).is_some() {
                                    approved = true;
                                    break;
                                }
                            }
                        } else {
                            any_err = true;
                        }
                    }
                    Err(_) => any_err = true,
                }
            }

            let cert_key = self.cfg.cert_key_pattern.replace("%s", exact_sni);
            if let Ok(Some(v)) = redis.get(&cert_key) {
                if !v.is_empty() {
                    has_cert = true;
                }
            }
        }

        if !approved && !cands.is_empty() {
            if let Some(pg) = &self.app.pg {
                let placeholders: Vec<String> =
                    (1..=cands.len()).map(|i| format!("${i}")).collect();
                let sql = format!(
                    "SELECT 1 FROM link_route WHERE domain IN ({}) LIMIT 1",
                    placeholders.join(",")
                );
                let params: Vec<&str> = cands.iter().map(|s| s.as_str()).collect();
                match pg.exec_params(&sql, &params) {
                    Ok(res) => {
                        any_ok = true;
                        if !res.rows.is_empty() {
                            approved = true;
                        }
                    }
                    Err(_) => any_err = true,
                }
            }
        }

        if !approved {
            if let Some(dns) = &self.cfg.dns_check {
                match dns(exact_sni) {
                    Ok(true) => {
                        approved = true;
                        any_ok = true;
                    }
                    Ok(false) => any_ok = true,
                    Err(_) => any_err = true,
                }
            }
        }

        if !approved {
            return if !any_ok && any_err {
                DomainDecision::Error
            } else {
                DomainDecision::Deny
            };
        }

        if !has_cert {
            if let Some(acme) = &self.cfg.on_acme_order {
                if acme(exact_sni).is_err() {
                    return DomainDecision::Error;
                }
            }
        }
        DomainDecision::Allow
    }

    pub fn allow(&self, sni: &str) -> DomainDecision {
        let Some(exact_sni) = normalize_sni(sni) else {
            return DomainDecision::Deny;
        };
        let now_ms = self.app.clock.now_ms();

        let (flight, is_leader) = {
            let mut st = self.state.lock().unwrap();
            if let Some(e) = st.entries.iter_mut().find(|e| e.sni == exact_sni) {
                if now_ms < e.expires_at_ms {
                    e.last_access_ms = now_ms;
                    return e.decision;
                }
            }
            if let Some(existing) = st.inflight.get(&exact_sni) {
                (Arc::clone(existing), false)
            } else {
                let f = Arc::new(Flight {
                    state: Mutex::new(None),
                    cv: Condvar::new(),
                });
                st.inflight.insert(exact_sni.clone(), Arc::clone(&f));
                (f, true)
            }
        };

        if !is_leader {
            let mut guard = flight.state.lock().unwrap();
            while guard.is_none() {
                guard = flight.cv.wait(guard).unwrap();
            }
            return guard.unwrap();
        }

        let dec = self.lookup_backend(&exact_sni);

        let now_ms = self.app.clock.now_ms();
        {
            let mut st = self.state.lock().unwrap();
            if dec != DomainDecision::Error {
                let ttl_s = if dec == DomainDecision::Allow {
                    self.cfg.positive_ttl_s
                } else {
                    self.cfg.negative_ttl_s
                };
                let expires_at_ms = now_ms + (ttl_s as u64) * 1000;
                if let Some(e) = st.entries.iter_mut().find(|e| e.sni == exact_sni) {
                    e.decision = dec;
                    e.expires_at_ms = expires_at_ms;
                    e.last_access_ms = now_ms;
                } else if st.entries.len() < self.cfg.max_entries {
                    st.entries.push(GateCacheEntry {
                        sni: exact_sni.clone(),
                        decision: dec,
                        expires_at_ms,
                        last_access_ms: now_ms,
                    });
                } else if let Some(victim) = st
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.last_access_ms)
                    .map(|(i, _)| i)
                {
                    st.entries[victim] = GateCacheEntry {
                        sni: exact_sni.clone(),
                        decision: dec,
                        expires_at_ms,
                        last_access_ms: now_ms,
                    };
                }
            }
            st.inflight.remove(&exact_sni);
        }

        let mut guard = flight.state.lock().unwrap();
        *guard = Some(dec);
        flight.cv.notify_all();
        dec
    }
}
