//! X-BYOD-Token, X-Holt-License (HS256 JWT + bridge register), Holt Bearer session JWT
//! (all 11 claims), signed X-Holt-Principal, and distributed edge IP ban checks.
//! Mirrors `src/c/auth.c` 1:1.

use crate::crypto::{
    b64url_encode, ct_equal, hmac_sha256, json_escape, json_get_bool, json_get_i64,
    json_get_string, json_has_key, jwt_sign_hs256, jwt_verify_hs256,
};
use crate::{HoltCtx, HoltError, HOLT_MAX_LICENSE_CHARS};

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LicenseStatus {
    Ok = 0,
    Missing,
    Invalid,
    WrongPlatform,
    Expired,
    Revoked,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LicenseInfo {
    pub lid: String,
    pub platform: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub note: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Principal {
    pub key: String,
    pub platform_id: String,
    pub name: String,
    pub email_verified: bool,
    pub avatar: Option<String>,
    pub avatar_source: Option<String>,
    pub tier: Option<String>,
    pub discord_id: Option<String>,
    pub admin: bool,
    pub issued_at: i64,
    pub expires_at: i64,
}

fn valid_lid(s: &str) -> bool {
    (8..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_platform_slug(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_discord_id(s: &str) -> bool {
    (15..=22).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn verify_byod_token(ctx: &HoltCtx, token: Option<&str>) -> bool {
    let Some(tok) = token else { return false };
    if ctx.cfg.byod_token.is_empty() {
        return false;
    }
    ct_equal(ctx.cfg.byod_token.as_bytes(), tok.as_bytes())
}

pub fn check_license(
    ctx: &HoltCtx,
    platform_id: &str,
    token: Option<&str>,
) -> Result<Option<LicenseInfo>, LicenseStatus> {
    if platform_id.is_empty() {
        return Err(LicenseStatus::Invalid);
    }
    if !ctx.cfg.licensing_enabled {
        return Ok(None);
    }
    let Some(raw) = token else {
        return Err(LicenseStatus::Missing);
    };
    if raw.is_empty() {
        return Err(LicenseStatus::Missing);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > HOLT_MAX_LICENSE_CHARS {
        return Err(LicenseStatus::Invalid);
    }
    let payload = jwt_verify_hs256(trimmed, &ctx.cfg.license_secret)
        .map_err(|_| LicenseStatus::Invalid)?;

    if json_get_string(&payload, "typ").as_deref() != Some("holt-license") {
        return Err(LicenseStatus::Invalid);
    }
    let lid = json_get_string(&payload, "lid").ok_or(LicenseStatus::Invalid)?;
    if !valid_lid(&lid) {
        return Err(LicenseStatus::Invalid);
    }
    let plat = json_get_string(&payload, "platform").ok_or(LicenseStatus::Invalid)?;
    if !valid_platform_slug(&plat) {
        return Err(LicenseStatus::Invalid);
    }
    let iat = json_get_i64(&payload, "iat").ok_or(LicenseStatus::Invalid)?;

    let exp = if json_has_key(&payload, "exp") {
        Some(json_get_i64(&payload, "exp").ok_or(LicenseStatus::Invalid)?)
    } else {
        None
    };

    if plat != platform_id {
        return Err(LicenseStatus::WrongPlatform);
    }
    if ctx.cfg.revoked_lids.iter().any(|r| r == &lid) {
        return Err(LicenseStatus::Revoked);
    }
    if let Some(pconf) = ctx.find_platform(platform_id) {
        if !pconf.registered_lids.is_empty()
            && !pconf.registered_lids.iter().any(|r| r == &lid)
        {
            return Err(LicenseStatus::Revoked);
        }
    }
    if let Some(e) = exp {
        if e <= ctx.wall_sec() {
            return Err(LicenseStatus::Expired);
        }
    }

    Ok(Some(LicenseInfo {
        lid,
        platform: plat,
        issued_at: iat,
        expires_at: exp.unwrap_or(0),
        note: json_get_string(&payload, "note").unwrap_or_default(),
    }))
}

fn format_principal_payload(p: &Principal, now_s: i64, exp_s: i64, typ: &str) -> String {
    let mut s = format!(
        "{{\"typ\":\"{}\",\"iat\":{},\"exp\":{},\"key\":\"{}\",\"platform\":\"{}\",\"name\":\"{}\",\"ev\":{}",
        typ,
        now_s,
        exp_s,
        json_escape(&p.key),
        json_escape(&p.platform_id),
        json_escape(&p.name),
        if p.email_verified { "true" } else { "false" }
    );
    match &p.avatar {
        Some(av) if !av.is_empty() => s.push_str(&format!(",\"avatar\":\"{}\"", json_escape(av))),
        _ => s.push_str(",\"avatar\":null"),
    }
    if let Some(asrc) = &p.avatar_source {
        if !asrc.is_empty() {
            s.push_str(&format!(",\"asrc\":\"{}\"", json_escape(asrc)));
        }
    }
    match &p.tier {
        Some(t) if !t.is_empty() => s.push_str(&format!(",\"tier\":\"{}\"", json_escape(t))),
        _ => s.push_str(",\"tier\":null"),
    }
    if let Some(did) = &p.discord_id {
        if valid_discord_id(did) {
            s.push_str(&format!(",\"did\":\"{}\"", did));
        }
    }
    if p.admin {
        s.push_str(",\"adm\":true");
    }
    s.push('}');
    s
}

fn parse_principal_payload(
    payload: &str,
    expected_typ: &str,
    now_s: i64,
) -> Result<Principal, HoltError> {
    if json_get_string(payload, "typ").as_deref() != Some(expected_typ) {
        return Err(HoltError::InvalidToken);
    }
    let exp = json_get_i64(payload, "exp").ok_or(HoltError::InvalidToken)?;
    if exp <= now_s {
        return Err(HoltError::InvalidToken);
    }
    let iat = json_get_i64(payload, "iat").unwrap_or(0);
    let key = json_get_string(payload, "key").ok_or(HoltError::InvalidToken)?;
    let platform_id = json_get_string(payload, "platform").ok_or(HoltError::InvalidToken)?;
    let name = json_get_string(payload, "name").ok_or(HoltError::InvalidToken)?;
    let email_verified = json_get_bool(payload, "ev").unwrap_or(false);
    let admin = json_get_bool(payload, "adm").unwrap_or(false);
    let avatar = json_get_string(payload, "avatar");
    let avatar_source = json_get_string(payload, "asrc");
    let tier = json_get_string(payload, "tier");
    let discord_id = json_get_string(payload, "did").filter(|d| valid_discord_id(d));

    Ok(Principal {
        key,
        platform_id,
        name,
        email_verified,
        avatar,
        avatar_source,
        tier,
        discord_id,
        admin,
        issued_at: iat,
        expires_at: exp,
    })
}

pub fn issue_session(ctx: &HoltCtx, p: &Principal, ttl_s: u32) -> Result<String, HoltError> {
    if ctx.cfg.session_secret.is_empty()
        || p.key.is_empty()
        || p.platform_id.is_empty()
        || p.name.is_empty()
    {
        return Err(HoltError::InvalidArg);
    }
    let ttl = if ttl_s == 0 { 12 * 60 * 60 } else { ttl_s };
    let now_s = ctx.wall_sec();
    let payload = format_principal_payload(p, now_s, now_s + ttl as i64, "holt-session");
    jwt_sign_hs256(&payload, &ctx.cfg.session_secret).map_err(|_| HoltError::Internal)
}

pub fn verify_session(ctx: &HoltCtx, token: &str) -> Result<Principal, HoltError> {
    if ctx.cfg.session_secret.is_empty() || token.is_empty() {
        return Err(HoltError::InvalidToken);
    }
    let payload = jwt_verify_hs256(token, &ctx.cfg.session_secret)
        .map_err(|_| HoltError::InvalidToken)?;
    parse_principal_payload(&payload, "holt-session", ctx.wall_sec())
}

fn derive_principal_key_b64(session_secret: &str) -> String {
    let dk = hmac_sha256(session_secret.as_bytes(), b"holt-chat principal v1");
    b64url_encode(&dk)
}

pub fn sign_principal(ctx: &HoltCtx, p: &Principal) -> Result<String, HoltError> {
    if ctx.cfg.session_secret.is_empty() {
        return Err(HoltError::InvalidArg);
    }
    let now_s = ctx.wall_sec();
    let payload = format_principal_payload(p, now_s, now_s + 60, "holt-principal");
    let dk = derive_principal_key_b64(&ctx.cfg.session_secret);
    jwt_sign_hs256(&payload, &dk).map_err(|_| HoltError::Internal)
}

pub fn verify_principal(ctx: &HoltCtx, header_val: &str) -> Result<Principal, HoltError> {
    if ctx.cfg.session_secret.is_empty() || header_val.is_empty() {
        return Err(HoltError::InvalidToken);
    }
    let dk = derive_principal_key_b64(&ctx.cfg.session_secret);
    let payload = jwt_verify_hs256(header_val, &dk).map_err(|_| HoltError::InvalidToken)?;
    parse_principal_payload(&payload, "holt-principal", ctx.wall_sec())
}

pub fn is_ip_banned(ctx: &HoltCtx, client_ip: &str) -> Result<bool, HoltError> {
    if client_ip.is_empty() {
        return Ok(false);
    }
    let Some(redis) = &ctx.app.redis else {
        return Ok(false);
    };
    let key = format!("holt:ban:ip:{client_ip}");
    redis
        .get(&key)
        .map(|v| v.is_some())
        .map_err(|_| HoltError::Backend)
}
