//! Embed page CSP, inline script SHA-256 hashing, CORS, and platform bootstrap JSON block
//! serialization mirroring `src/c/embed_policy.c`, `main/src/server/holt-service.ts`, and
//! `main/src/server/platforms.ts` 1:1.

use crate::crypto::sha256;
use crate::http::HttpResp;
use crate::HoltError;

pub const HOLT_EMBED_MAX_SCRIPT_HASHES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmbedMode {
    Iframe,
    Proxy,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EmbedLinks {
    pub account: String,
    pub settings: String,
    pub verify_email: Option<String>,
    pub sign_in: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EmbedPlatform {
    pub id: String,
    pub name: String,
    pub allowed_origins: Vec<String>,
    pub links: EmbedLinks,
    pub token_storage_key: Option<String>,
    pub chat: bool,
}

fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x0b)
}

fn has_ctl_or_ws(s: &str) -> bool {
    s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b';')
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

/// Standard Base64 (RFC 4648 section 4, with `=` padding) required by CSP hash-source grammar.
fn b64_encode_sha256(digest: &[u8; 32]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    let mut i = 0usize;
    while i < digest.len() {
        let b0 = digest[i] as u32;
        let has1 = i + 1 < digest.len();
        let has2 = i + 2 < digest.len();
        let b1 = if has1 { digest[i + 1] as u32 } else { 0 };
        let b2 = if has2 { digest[i + 2] as u32 } else { 0 };
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((v >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((v >> 12) & 0x3f) as usize] as char);
        out.push(if has1 {
            TBL[((v >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if has2 {
            TBL[(v & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

/// Matches `/\ssrc\s*=/i` on the attribute slice (which starts with leading whitespace).
fn attrs_have_src(attrs: &[u8]) -> bool {
    for i in 0..attrs.len() {
        if !is_ascii_space(attrs[i]) {
            continue;
        }
        let mut j = i + 1;
        if j + 3 > attrs.len() {
            continue;
        }
        if !attrs[j..j + 3].eq_ignore_ascii_case(b"src") {
            continue;
        }
        j += 3;
        while j < attrs.len() && is_ascii_space(attrs[j]) {
            j += 1;
        }
        if j < attrs.len() && attrs[j] == b'=' {
            return true;
        }
    }
    false
}

/// Matches `/type\s*=\s*["']?application\/json/i` on the attribute slice.
fn attrs_is_json_type(attrs: &[u8]) -> bool {
    const APP_JSON: &[u8] = b"application/json";
    if attrs.len() < 4 {
        return false;
    }
    for i in 0..=attrs.len() - 4 {
        if !attrs[i..i + 4].eq_ignore_ascii_case(b"type") {
            continue;
        }
        let mut j = i + 4;
        while j < attrs.len() && is_ascii_space(attrs[j]) {
            j += 1;
        }
        if j >= attrs.len() || attrs[j] != b'=' {
            continue;
        }
        j += 1;
        while j < attrs.len() && is_ascii_space(attrs[j]) {
            j += 1;
        }
        if j < attrs.len() && (attrs[j] == b'"' || attrs[j] == b'\'') {
            j += 1;
        }
        if j + APP_JSON.len() <= attrs.len()
            && attrs[j..j + APP_JSON.len()].eq_ignore_ascii_case(APP_JSON)
        {
            return true;
        }
    }
    false
}

/// Extract inline `<script>` bodies (skipping `src=`, `type="application/json"`, and empty bodies)
/// and return `'sha256-<base64>'` CSP hashes.
pub fn embed_script_hashes(html: &str) -> Result<Vec<String>, HoltError> {
    let bytes = html.as_bytes();
    const OPEN: &[u8] = b"<script";
    const CLOSE: &[u8] = b"</script>";

    let mut hashes = Vec::new();
    let mut pos = 0usize;

    while pos + OPEN.len() < bytes.len() {
        if bytes[pos] != b'<' || !bytes[pos..pos + OPEN.len()].eq_ignore_ascii_case(OPEN) {
            pos += 1;
            continue;
        }
        let after_tag = pos + OPEN.len();
        if after_tag >= bytes.len() {
            break;
        }

        let (attrs, body_start) = if bytes[after_tag] == b'>' {
            (&bytes[0..0], after_tag + 1)
        } else if is_ascii_space(bytes[after_tag]) {
            let mut gt = after_tag + 1;
            while gt < bytes.len() && bytes[gt] != b'>' {
                gt += 1;
            }
            if gt >= bytes.len() {
                break;
            }
            (&bytes[after_tag..gt], gt + 1)
        } else {
            pos = after_tag;
            continue;
        };

        let mut close_pos = None;
        let mut k = body_start;
        while k + CLOSE.len() <= bytes.len() {
            if bytes[k] == b'<'
                && bytes[k + 1] == b'/'
                && bytes[k..k + CLOSE.len()].eq_ignore_ascii_case(CLOSE)
            {
                close_pos = Some(k);
                break;
            }
            k += 1;
        }
        let Some(end) = close_pos else {
            break;
        };

        let body = &bytes[body_start..end];
        pos = end + CLOSE.len();

        if body.is_empty() || attrs_have_src(attrs) || attrs_is_json_type(attrs) {
            continue;
        }
        if hashes.len() >= HOLT_EMBED_MAX_SCRIPT_HASHES {
            return Err(HoltError::InvalidArg);
        }

        let digest = sha256(body);
        hashes.push(format!("'sha256-{}'", b64_encode_sha256(&digest)));
    }

    Ok(hashes)
}

fn is_valid_script_hash(h: &str) -> bool {
    let bytes = h.as_bytes();
    const PREFIX: &[u8] = b"'sha256-";
    if bytes.len() != PREFIX.len() + 44 + 1 {
        return false;
    }
    if &bytes[..PREFIX.len()] != PREFIX || bytes[bytes.len() - 1] != b'\'' {
        return false;
    }
    bytes[PREFIX.len()..bytes.len() - 1]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

/// Build the strict embed CSP header value matching `embedCsp()` in `holt-service.ts`.
pub fn embed_csp(
    platform: &EmbedPlatform,
    hashes: &[String],
    mode: EmbedMode,
) -> Result<String, HoltError> {
    if hashes.len() > HOLT_EMBED_MAX_SCRIPT_HASHES {
        return Err(HoltError::InvalidArg);
    }

    let mut out = String::with_capacity(512);

    match mode {
        EmbedMode::Proxy => out.push_str("frame-ancestors 'self'"),
        EmbedMode::Iframe => {
            if platform.allowed_origins.is_empty() {
                return Err(HoltError::InvalidArg);
            }
            out.push_str("frame-ancestors");
            for origin in &platform.allowed_origins {
                if has_ctl_or_ws(origin) {
                    return Err(HoltError::InvalidArg);
                }
                out.push(' ');
                out.push_str(&origin.to_ascii_lowercase());
            }
        }
    }

    out.push_str("; default-src 'self'; script-src 'self'");
    for h in hashes {
        if !is_valid_script_hash(h) {
            return Err(HoltError::InvalidArg);
        }
        out.push(' ');
        out.push_str(h);
    }

    out.push_str("; style-src 'self' 'unsafe-inline'");

    let chat = mode == EmbedMode::Proxy && platform.chat;
    if chat {
        out.push_str("; img-src https: data: blob:");
        out.push_str("; connect-src 'self' https://api.klipy.com");
        out.push_str("; media-src https: data: blob:");
        out.push_str("; frame-src https:");
        out.push_str("; font-src 'self' data:");
    } else {
        out.push_str("; img-src https: data:");
        out.push_str("; connect-src 'self'");
    }

    out.push_str("; base-uri 'none'; form-action 'none'; object-src 'none'");
    Ok(out)
}

/// Find the platform whose `allowed_origins` contains `origin` (ASCII case-insensitive).
pub fn embed_platform_for_origin<'a>(
    platforms: &'a [EmbedPlatform],
    origin: Option<&str>,
) -> Option<&'a EmbedPlatform> {
    let origin = origin?;
    if origin.is_empty() || has_crlf(origin) {
        return None;
    }
    platforms.iter().find(|p| {
        p.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    })
}

/// Match `origin` against platform `allowed_origins` (case-insensitive) and emit CORS headers.
pub fn embed_cors_apply<'a>(
    platforms: &'a [EmbedPlatform],
    origin: Option<&str>,
    resp: &mut HttpResp,
) -> Option<&'a EmbedPlatform> {
    let origin = origin?;
    let platform = embed_platform_for_origin(platforms, Some(origin))?;
    resp.set_header("Access-Control-Allow-Origin", origin);
    resp.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    resp.set_header("Access-Control-Allow-Headers", "Authorization, Content-Type");
    resp.set_header("Access-Control-Max-Age", "600");
    resp.set_header("Vary", "Origin");
    Some(platform)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_opt_str(out: &mut String, s: Option<&str>) {
    match s {
        Some(v) if !v.is_empty() => push_json_str(out, v),
        _ => out.push_str("null"),
    }
}

/// Emit `<script type="application/json" id="holt-platform">...</script>` with `<` escaped as
/// `\u003c` so JSON can never close the tag.
pub fn embed_platform_block(
    platform: &EmbedPlatform,
    mode: EmbedMode,
    home_guild: Option<&str>,
) -> Result<String, HoltError> {
    if platform.id.is_empty()
        || platform.name.is_empty()
        || platform.links.account.is_empty()
        || platform.links.settings.is_empty()
    {
        return Err(HoltError::InvalidArg);
    }

    let mut out = String::with_capacity(256);
    out.push_str("<script type=\"application/json\" id=\"holt-platform\">{");

    out.push_str("\"id\":");
    push_json_str(&mut out, &platform.id);

    out.push_str(",\"name\":");
    push_json_str(&mut out, &platform.name);

    out.push_str(",\"mode\":");
    push_json_str(
        &mut out,
        match mode {
            EmbedMode::Proxy => "proxy",
            EmbedMode::Iframe => "iframe",
        },
    );

    out.push_str(",\"origins\":[");
    for (i, origin) in platform.allowed_origins.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, origin);
    }
    out.push(']');

    out.push_str(",\"links\":{\"account\":");
    push_json_str(&mut out, &platform.links.account);
    out.push_str(",\"settings\":");
    push_json_str(&mut out, &platform.links.settings);
    out.push_str(",\"verifyEmail\":");
    push_json_opt_str(&mut out, platform.links.verify_email.as_deref());
    out.push_str(",\"signIn\":");
    push_json_opt_str(&mut out, platform.links.sign_in.as_deref());
    out.push('}');

    out.push_str(",\"tokenStorageKey\":");
    if mode == EmbedMode::Proxy {
        push_json_opt_str(&mut out, platform.token_storage_key.as_deref());
    } else {
        out.push_str("null");
    }

    let chat = mode == EmbedMode::Proxy && platform.chat;
    out.push_str(",\"chat\":");
    out.push_str(if chat { "true" } else { "false" });

    out.push_str(",\"homeGuild\":");
    push_json_opt_str(&mut out, home_guild);

    out.push_str("}</script>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_platform() -> EmbedPlatform {
        EmbedPlatform {
            id: "abulxt".to_string(),
            name: "Abulxt".to_string(),
            allowed_origins: vec![
                "https://abulxt.com".to_string(),
                "https://beta.abulxt.com".to_string(),
            ],
            links: EmbedLinks {
                account: "/#/account".to_string(),
                settings: "/#/settings".to_string(),
                verify_email: Some("/#/verify".to_string()),
                sign_in: None,
            },
            token_storage_key: Some("auth_token".to_string()),
            chat: true,
        }
    }

    #[test]
    fn script_hashes_extract_inline_only() {
        let html = concat!(
            "<html><head>",
            "<script src=\"/assets/app.js\"></script>",
            "<script defer SRC = \"/other.js\">ignored</script>",
            "<script type=\"application/json\" id=\"holt-platform\">{\"a\":1}</script>",
            "<script type='application/json'>{\"b\":2}</script>",
            "<script></script>",
            "<script>console.log(1)</script>",
            "<SCRIPT data-src=\"keep\">window.__k=1;</SCRIPT>",
            "</head></html>"
        );
        let hashes = embed_script_hashes(html).unwrap();
        assert_eq!(hashes.len(), 2);
        // SHA-256("console.log(1)") standard base64 verified against OpenSSL.
        assert_eq!(
            hashes[0],
            "'sha256-CihokcEcBW4atb/CW/XWsvWwbTjqwQlE9nj9ii5ww5M='"
        );
    }

    #[test]
    fn csp_iframe_and_proxy_modes() {
        let p = sample_platform();
        let hashes = embed_script_hashes("<script>console.log(1)</script>").unwrap();

        let iframe_csp = embed_csp(&p, &hashes, EmbedMode::Iframe).unwrap();
        assert!(iframe_csp.starts_with(
            "frame-ancestors https://abulxt.com https://beta.abulxt.com; default-src 'self'; script-src 'self' 'sha256-"
        ));
        assert!(!iframe_csp.contains("unsafe-eval"));
        assert!(!iframe_csp.contains("media-src"));
        assert!(iframe_csp.ends_with("; base-uri 'none'; form-action 'none'; object-src 'none'"));

        let proxy_csp = embed_csp(&p, &hashes, EmbedMode::Proxy).unwrap();
        assert!(proxy_csp.starts_with("frame-ancestors 'self'; default-src 'self'; script-src 'self' 'sha256-"));
        assert!(proxy_csp.contains("; img-src https: data: blob:"));
        assert!(proxy_csp.contains("; connect-src 'self' https://api.klipy.com"));
        assert!(proxy_csp.contains("; media-src https: data: blob:; frame-src https:; font-src 'self' data:"));

        // Rejects unsafe-inline in script-src hashes.
        assert!(embed_csp(&p, &["'unsafe-inline'".to_string()], EmbedMode::Proxy).is_err());
    }

    #[test]
    fn cors_apply_case_insensitive() {
        let platforms = vec![sample_platform()];
        let mut resp = HttpResp::new();
        let matched = embed_cors_apply(&platforms, Some("https://ABULXT.COM"), &mut resp);
        assert!(matched.is_some());
        assert_eq!(resp.extra_headers.len(), 5);
        assert_eq!(
            resp.extra_headers[0],
            ("Access-Control-Allow-Origin".to_string(), "https://ABULXT.COM".to_string())
        );
        assert_eq!(
            resp.extra_headers[3],
            ("Access-Control-Max-Age".to_string(), "600".to_string())
        );
        assert_eq!(
            resp.extra_headers[4],
            ("Vary".to_string(), "Origin".to_string())
        );

        let mut resp2 = HttpResp::new();
        assert!(embed_cors_apply(&platforms, Some("https://evil.example"), &mut resp2).is_none());
        assert!(resp2.extra_headers.is_empty());
    }

    #[test]
    fn platform_block_escapes_lt() {
        let mut p = sample_platform();
        p.name = "Bad</script><script>alert(1)</script>".to_string();
        let block = embed_platform_block(&p, EmbedMode::Proxy, Some("999")).unwrap();
        assert!(block.starts_with("<script type=\"application/json\" id=\"holt-platform\">{"));
        assert!(block.ends_with("}</script>"));
        let inner = &block["<script type=\"application/json\" id=\"holt-platform\">".len()
            ..block.len() - "</script>".len()];
        assert!(!inner.contains('<'));
        assert!(inner.contains("\\u003c/script>\\u003cscript>alert(1)\\u003c/script>"));
        assert!(inner.contains("\"tokenStorageKey\":\"auth_token\""));
        assert!(inner.contains("\"chat\":true"));
        assert!(inner.contains("\"homeGuild\":\"999\""));

        let iframe_block = embed_platform_block(&p, EmbedMode::Iframe, None).unwrap();
        assert!(iframe_block.contains("\"mode\":\"iframe\""));
        assert!(iframe_block.contains("\"tokenStorageKey\":null"));
        assert!(iframe_block.contains("\"chat\":false"));
        assert!(iframe_block.contains("\"homeGuild\":null"));
    }
}
