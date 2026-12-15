//! HS256 identity token verification and bounded thread-safe `jti` replay cache.
//!
//! Mirrors `main/src/server/identity-token.ts` and `src/c/identity_token.c` 1:1.
//! Zero external dependencies (Rust stdlib only).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::auth::Principal;
use crate::crypto::{json_get_bool, json_get_i64, json_get_string, json_has_key, jwt_verify_hs256};

pub const MAX_TTL_SECONDS: i64 = 600;
pub const CLOCK_SKEW_SECONDS: i64 = 60;
pub const NAME_MAX: usize = 80;
pub const SUB_MAX: usize = 128;
pub const JTI_MAX: usize = 128;
pub const TIER_MAX: usize = 32;
pub const DEFAULT_JTI_CAP: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityTokenError {
    InvalidArg = 1,
    Disabled,
    BadToken,
    WrongIssuer,
    WrongAudience,
    IatRequired,
    ExpRequired,
    Future,
    Expired,
    TtlTooLong,
    SubRequired,
    SubMalformed,
    NameRequired,
    AvatarMalformed,
    AvatarNotHttps,
    TierMalformed,
    JtiMalformed,
    Replay,
}

impl IdentityTokenError {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidArg => "invalid argument",
            Self::Disabled => "this platform does not use identity tokens",
            Self::BadToken => "bad token",
            Self::WrongIssuer => "wrong issuer",
            Self::WrongAudience => "wrong audience",
            Self::IatRequired => "iat is required",
            Self::ExpRequired => "exp is required",
            Self::Future => "token is from the future",
            Self::Expired => "token expired",
            Self::TtlTooLong => "token lifetime too long",
            Self::SubRequired => "sub is required",
            Self::SubMalformed => "sub is malformed",
            Self::NameRequired => "name is required",
            Self::AvatarMalformed => "avatar is malformed",
            Self::AvatarNotHttps => "avatar must be https",
            Self::TierMalformed => "tier is malformed",
            Self::JtiMalformed => "jti is malformed",
            Self::Replay => "token already used",
        }
    }
}

impl fmt::Display for IdentityTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for IdentityTokenError {}

#[derive(Clone, Debug, Default)]
pub struct IdentityPlatform {
    pub id: String,
    pub identity_namespace: String,
    pub issuer: Option<String>,
    pub secret: Option<String>,
    pub trusted: bool,
}

struct JtiCacheInner {
    entries: HashMap<String, i64>,
    max_entries: usize,
}

/// Thread-safe bounded `jti` single-use replay cache.
/// Expired entries (`exp <= now_sec`) are swept on insert; if still at capacity,
/// the entry with the earliest expiry is evicted so memory remains bounded.
pub struct JtiCache {
    inner: Mutex<JtiCacheInner>,
}

impl Default for JtiCache {
    fn default() -> Self {
        Self::new(DEFAULT_JTI_CAP)
    }
}

impl JtiCache {
    pub fn new(max_entries: usize) -> Self {
        let cap = if max_entries == 0 {
            DEFAULT_JTI_CAP
        } else {
            max_entries
        };
        Self {
            inner: Mutex::new(JtiCacheInner {
                entries: HashMap::with_capacity(cap.min(256)),
                max_entries: cap,
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .clear();
    }

    fn consume(
        &self,
        platform_id: &str,
        jti: &str,
        exp_sec: i64,
        now_sec: i64,
    ) -> Result<(), IdentityTokenError> {
        let scoped = format!("{platform_id}\n{jti}");
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.retain(|_, &mut exp| exp > now_sec);
        if guard.entries.contains_key(&scoped) {
            return Err(IdentityTokenError::Replay);
        }
        if guard.entries.len() >= guard.max_entries {
            if let Some(evict_key) = guard
                .entries
                .iter()
                .min_by_key(|&(_, &exp)| exp)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&evict_key);
            }
        }
        guard.entries.insert(scoped, exp_sec);
        Ok(())
    }
}

// ---- Top-level JSON helpers for null checks and aud array ------------------------------------

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn skip_string(b: &[u8], mut i: usize) -> Option<usize> {
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    i += 1;
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' {
            i += 2;
        } else {
            i += 1;
        }
    }
    if i < b.len() && b[i] == b'"' {
        Some(i + 1)
    } else {
        None
    }
}

fn skip_value(b: &[u8], i: usize) -> Option<usize> {
    let mut i = skip_ws(b, i);
    if i >= b.len() {
        return None;
    }
    if b[i] == b'"' {
        return skip_string(b, i);
    }
    if b[i] == b'{' || b[i] == b'[' {
        let open = b[i];
        let close = if open == b'{' { b'}' } else { b']' };
        let mut depth = 1usize;
        i += 1;
        while i < b.len() && depth > 0 {
            if b[i] == b'"' {
                i = skip_string(b, i)?;
                continue;
            }
            if b[i] == open {
                depth += 1;
            } else if b[i] == close {
                depth -= 1;
            }
            i += 1;
        }
        return if depth == 0 { Some(i) } else { None };
    }
    while i < b.len() && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    Some(i)
}

fn find_top_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let b = json.as_bytes();
    let mut i = skip_ws(b, 0);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i = skip_ws(b, i + 1);
    if i < b.len() && b[i] == b'}' {
        return None;
    }
    while i < b.len() {
        i = skip_ws(b, i);
        if i >= b.len() || b[i] != b'"' {
            return None;
        }
        let kstart = i + 1;
        let kend = skip_string(b, i)?;
        let kslice = &json[kstart..kend - 1];
        i = skip_ws(b, kend);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i = skip_ws(b, i + 1);
        if kslice == key {
            return Some(&json[i..]);
        }
        i = skip_value(b, i)?;
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        break;
    }
    None
}

fn is_delim(b: Option<u8>) -> bool {
    matches!(b, None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'))
}

fn json_is_null(json: &str, key: &str) -> bool {
    match find_top_value(json, key) {
        Some(v) => v.starts_with("null") && is_delim(v.as_bytes().get(4).copied()),
        None => false,
    }
}

fn decode_string_at(v: &str) -> Option<(String, usize)> {
    let b = v.as_bytes();
    if b.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
                return None;
            }
            match b[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= b.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    if code == 0 || code > 0x7f {
                        return None;
                    }
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                _ => return None,
            }
            i += 1;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    if i < b.len() && b[i] == b'"' {
        Some((out, i + 1))
    } else {
        None
    }
}

fn aud_has_holt(payload: &str) -> bool {
    let Some(v) = find_top_value(payload, "aud") else {
        return false;
    };
    let b = v.as_bytes();
    if b.first().copied() == Some(b'"') {
        return matches!(decode_string_at(v), Some((s, _)) if s == "holt");
    }
    if b.first().copied() != Some(b'[') {
        return false;
    }
    let mut i = skip_ws(b, 1);
    if i < b.len() && b[i] == b']' {
        return false;
    }
    let mut found = false;
    while i < b.len() {
        i = skip_ws(b, i);
        if i >= b.len() {
            return false;
        }
        if b[i] == b'"' {
            if let Some((s, adv)) = decode_string_at(&v[i..]) {
                if s == "holt" {
                    found = true;
                }
                i += adv;
            } else {
                let Some(next) = skip_string(b, i) else {
                    return false;
                };
                i = next;
            }
        } else {
            let Some(next) = skip_value(b, i) else {
                return false;
            };
            i = next;
        }
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b']' {
            return found;
        }
        return false;
    }
    false
}

// ---- Claim validators ------------------------------------------------------------------------

fn valid_subject(s: &str) -> bool {
    (1..=SUB_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn valid_tier(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=TIER_MAX).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c'))
}

fn validate_https_avatar(url: &str) -> Result<(), IdentityTokenError> {
    let b = url.as_bytes();
    if b.is_empty() || b.len() >= 256 {
        return Err(IdentityTokenError::AvatarMalformed);
    }
    if b.iter().any(|&c| c <= 0x20 || c == 0x7f) {
        return Err(IdentityTokenError::AvatarMalformed);
    }

    // Parse RFC 3986 scheme.
    if !b[0].is_ascii_alphabetic() {
        return Err(IdentityTokenError::AvatarMalformed);
    }
    let mut colon = 1;
    while colon < b.len() && b[colon] != b':' {
        let c = b[colon];
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.') {
            return Err(IdentityTokenError::AvatarMalformed);
        }
        colon += 1;
    }
    if colon >= b.len() || b[colon] != b':' {
        return Err(IdentityTokenError::AvatarMalformed);
    }
    if !url[..colon].eq_ignore_ascii_case("https") {
        return Err(IdentityTokenError::AvatarNotHttps);
    }

    if b.len() < 8 || &b[5..8] != b"://" {
        return Err(IdentityTokenError::AvatarMalformed);
    }

    let rest = &url[8..];
    let auth_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    if auth.is_empty() || auth.contains('@') {
        return Err(IdentityTokenError::AvatarMalformed);
    }

    let port_str = if let Some(after_open) = auth.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or(IdentityTokenError::AvatarMalformed)?;
        let ipv6 = &after_open[..close];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return Err(IdentityTokenError::AvatarMalformed);
        }
        let tail = &after_open[close + 1..];
        if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(IdentityTokenError::AvatarMalformed);
        }
    } else {
        let (host, port_opt) = match auth.find(':') {
            Some(idx) => (&auth[..idx], Some(&auth[idx + 1..])),
            None => (auth, None),
        };
        if host.is_empty()
            || host.bytes().any(|c| {
                matches!(
                    c,
                    b'[' | b']'
                        | b'<'
                        | b'>'
                        | b'"'
                        | b'\\'
                        | b'^'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                )
            })
        {
            return Err(IdentityTokenError::AvatarMalformed);
        }
        port_opt
    };

    if let Some(p) = port_str {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return Err(IdentityTokenError::AvatarMalformed);
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| IdentityTokenError::AvatarMalformed)?;
        if port == 0 {
            return Err(IdentityTokenError::AvatarMalformed);
        }
    }

    Ok(())
}

// ---- Public API ------------------------------------------------------------------------------

pub fn verify_identity_token(
    token: &str,
    platform: &IdentityPlatform,
    jti_cache: &JtiCache,
    now_sec: i64,
) -> Result<Principal, IdentityTokenError> {
    if platform.id.is_empty()
        || platform.id.len() >= 33
        || platform.identity_namespace.is_empty()
        || platform.identity_namespace.len() > 32
    {
        return Err(IdentityTokenError::InvalidArg);
    }

    let (Some(secret), Some(issuer)) = (&platform.secret, &platform.issuer) else {
        return Err(IdentityTokenError::Disabled);
    };
    if secret.is_empty() || issuer.is_empty() {
        return Err(IdentityTokenError::Disabled);
    }

    let payload = jwt_verify_hs256(token, secret).map_err(|_| IdentityTokenError::BadToken)?;

    if json_get_string(&payload, "iss").as_deref() != Some(issuer.as_str()) {
        return Err(IdentityTokenError::WrongIssuer);
    }

    if !aud_has_holt(&payload) {
        return Err(IdentityTokenError::WrongAudience);
    }

    let iat = json_get_i64(&payload, "iat").ok_or(IdentityTokenError::IatRequired)?;
    let exp = json_get_i64(&payload, "exp").ok_or(IdentityTokenError::ExpRequired)?;
    if iat > now_sec && (iat as i128 - now_sec as i128) > CLOCK_SKEW_SECONDS as i128 {
        return Err(IdentityTokenError::Future);
    }
    if exp <= now_sec {
        return Err(IdentityTokenError::Expired);
    }
    if (exp as i128 - iat as i128) > MAX_TTL_SECONDS as i128 {
        return Err(IdentityTokenError::TtlTooLong);
    }

    let sub = json_get_string(&payload, "sub").ok_or(IdentityTokenError::SubRequired)?;
    if !valid_subject(&sub) {
        return Err(IdentityTokenError::SubMalformed);
    }

    let name_raw = json_get_string(&payload, "name").ok_or(IdentityTokenError::NameRequired)?;
    let name = trim_ascii_ws(&name_raw);
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(IdentityTokenError::NameRequired);
    }

    let email_verified = json_get_bool(&payload, "email_verified") == Some(true);

    let mut avatar_url: Option<String> = None;
    if json_has_key(&payload, "avatar") && !json_is_null(&payload, "avatar") {
        let av = json_get_string(&payload, "avatar").ok_or(IdentityTokenError::AvatarMalformed)?;
        validate_https_avatar(&av)?;
        avatar_url = Some(av);
    }

    let mut tier: Option<String> = None;
    if json_has_key(&payload, "tier") && !json_is_null(&payload, "tier") {
        let t = json_get_string(&payload, "tier").ok_or(IdentityTokenError::TierMalformed)?;
        if !valid_tier(&t) {
            return Err(IdentityTokenError::TierMalformed);
        }
        tier = Some(t);
    }

    // Single-use jti check runs last so malformed tokens never burn a jti slot.
    if json_has_key(&payload, "jti") {
        let jti = json_get_string(&payload, "jti").ok_or(IdentityTokenError::JtiMalformed)?;
        if jti.is_empty() || jti.len() > JTI_MAX {
            return Err(IdentityTokenError::JtiMalformed);
        }
        jti_cache.consume(&platform.id, &jti, exp, now_sec)?;
    }

    // Platform trust boundary:
    //   - trusted platforms: avatar goes to principal.avatar.
    //   - untrusted platforms: avatar goes to principal.avatar_source only.
    //   - identity tokens never carry discord_id or admin (AGENTS.md).
    let (avatar, avatar_source) = if platform.trusted {
        (avatar_url, None)
    } else {
        (None, avatar_url)
    };

    Ok(Principal {
        key: format!("{}:{sub}", platform.identity_namespace),
        platform_id: platform.id.clone(),
        name: name.to_string(),
        email_verified,
        avatar,
        avatar_source,
        tier,
        discord_id: None,
        admin: false,
        issued_at: iat,
        expires_at: exp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::jwt_sign_hs256;

    const SECRET: &str = "ssssssssssssssssssssssssssssssssssssssss";
    const NOW: i64 = 1_800_000_000;

    fn partner_platform(trusted: bool) -> IdentityPlatform {
        IdentityPlatform {
            id: "partner".to_string(),
            identity_namespace: "partner".to_string(),
            issuer: Some("https://partner.example".to_string()),
            secret: Some(SECRET.to_string()),
            trusted,
        }
    }

    #[test]
    fn valid_untrusted_and_trusted_boundaries() {
        let cache = JtiCache::new(64);
        let payload = format!(
            "{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u_42\",\
             \"iat\":{NOW},\"exp\":{},\"name\":\"  Reed  \",\"email_verified\":true,\
             \"avatar\":\"https://cdn.partner.example/a.webp\",\"tier\":\"plus\",\
             \"admin\":true,\"discord_id\":\"123456789012345678\"}}",
            NOW + 120
        );
        let tok = jwt_sign_hs256(&payload, SECRET).unwrap();

        let untrusted = partner_platform(false);
        let p = verify_identity_token(&tok, &untrusted, &cache, NOW).unwrap();
        assert_eq!(p.key, "partner:u_42");
        assert_eq!(p.platform_id, "partner");
        assert_eq!(p.name, "Reed");
        assert!(p.email_verified);
        assert_eq!(p.avatar, None);
        assert_eq!(
            p.avatar_source.as_deref(),
            Some("https://cdn.partner.example/a.webp")
        );
        assert_eq!(p.tier.as_deref(), Some("plus"));
        assert_eq!(p.discord_id, None);
        assert!(!p.admin);

        let trusted = partner_platform(true);
        let p2 = verify_identity_token(&tok, &trusted, &cache, NOW).unwrap();
        assert_eq!(
            p2.avatar.as_deref(),
            Some("https://cdn.partner.example/a.webp")
        );
        assert_eq!(p2.avatar_source, None);
        assert_eq!(p2.discord_id, None);
        assert!(!p2.admin);
    }

    #[test]
    fn aud_array_and_null_optionals() {
        let cache = JtiCache::new(64);
        let payload = format!(
            "{{\"iss\":\"https://partner.example\",\"aud\":[\"other\",\"holt\"],\"sub\":\"u-1.a\",\
             \"iat\":{},\"exp\":{},\"name\":\"Ada\",\"avatar\":null,\"tier\":null}}",
            NOW + CLOCK_SKEW_SECONDS,
            NOW + CLOCK_SKEW_SECONDS + MAX_TTL_SECONDS
        );
        let tok = jwt_sign_hs256(&payload, SECRET).unwrap();
        let p = verify_identity_token(&tok, &partner_platform(false), &cache, NOW).unwrap();
        assert_eq!(p.name, "Ada");
        assert!(!p.email_verified);
        assert_eq!(p.avatar, None);
        assert_eq!(p.avatar_source, None);
        assert_eq!(p.tier, None);
    }

    #[test]
    fn rejects_invalid_claims_and_replays() {
        let cache = JtiCache::new(2);
        let plat = partner_platform(false);

        let bad_cases = [
            (
                format!("{{\"iss\":\"https://evil.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\"}}", NOW + 60),
                IdentityTokenError::WrongIssuer,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"other\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\"}}", NOW + 60),
                IdentityTokenError::WrongAudience,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\"}}", NOW - 1),
                IdentityTokenError::Expired,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\"}}", NOW + MAX_TTL_SECONDS + 1),
                IdentityTokenError::TtlTooLong,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{},\"exp\":{},\"name\":\"A\"}}", NOW + CLOCK_SKEW_SECONDS + 1, NOW + 120),
                IdentityTokenError::Future,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"has space\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\"}}", NOW + 60),
                IdentityTokenError::SubMalformed,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"   \"}}", NOW + 60),
                IdentityTokenError::NameRequired,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\",\"avatar\":\"http://cdn.partner.example/a.webp\"}}", NOW + 60),
                IdentityTokenError::AvatarNotHttps,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\",\"tier\":\"King Proxy\"}}", NOW + 60),
                IdentityTokenError::TierMalformed,
            ),
            (
                format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\",\"jti\":null}}", NOW + 60),
                IdentityTokenError::JtiMalformed,
            ),
        ];

        for (payload, expected) in bad_cases {
            let tok = jwt_sign_hs256(&payload, SECRET).unwrap();
            assert_eq!(verify_identity_token(&tok, &plat, &cache, NOW), Err(expected));
        }

        // Single-use jti replay + bounded capacity eviction.
        let tok1 = jwt_sign_hs256(
            &format!("{{\"iss\":\"https://partner.example\",\"aud\":\"holt\",\"sub\":\"u1\",\"iat\":{NOW},\"exp\":{},\"name\":\"A\",\"jti\":\"once-1\"}}", NOW + 120),
            SECRET,
        )
        .unwrap();
        assert!(verify_identity_token(&tok1, &plat, &cache, NOW).is_ok());
        assert_eq!(
            verify_identity_token(&tok1, &plat, &cache, NOW),
            Err(IdentityTokenError::Replay)
        );
        assert_eq!(cache.len(), 1);
    }
}
