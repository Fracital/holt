//! Pure Rust stdlib SHA-256, HMAC-SHA256, base64url, constant-time compare, HS256 JWT codec,
//! and depth-aware top-level JSON claim helpers mirroring `src/c/crypto.c` 1:1.

pub const HOLT_SHA256_LEN: usize = 32;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_transform(st: &mut [u32; 8], blk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    st[0] = st[0].wrapping_add(a);
    st[1] = st[1].wrapping_add(b);
    st[2] = st[2].wrapping_add(c);
    st[3] = st[3].wrapping_add(d);
    st[4] = st[4].wrapping_add(e);
    st[5] = st[5].wrapping_add(f);
    st[6] = st[6].wrapping_add(g);
    st[7] = st[7].wrapping_add(h);
}

pub fn sha256(data: &[u8]) -> [u8; HOLT_SHA256_LEN] {
    let mut st: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut chunks = data.chunks_exact(64);
    for blk in &mut chunks {
        let arr: &[u8; 64] = blk.try_into().unwrap();
        sha256_transform(&mut st, arr);
    }

    let mut tail = [0u8; 64];
    let rem = chunks.remainder();
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_transform(&mut st, &tail);
        tail = [0u8; 64];
    }
    let bits = (data.len() as u64) * 8;
    tail[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_transform(&mut st, &tail);

    let mut out = [0u8; 32];
    for (i, word) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HOLT_SHA256_LEN] {
    let mut kblock = [0u8; 64];
    if key.len() > 64 {
        kblock[..32].copy_from_slice(&sha256(key));
    } else {
        kblock[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + data.len());
    for b in kblock {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(data);
    let inner = sha256(&ipad);

    let mut opad = [0u8; 96];
    for i in 0..64 {
        opad[i] = kblock[i] ^ 0x5c;
    }
    opad[64..96].copy_from_slice(&inner);
    sha256(&opad)
}

pub fn ct_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64URL_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    let mut i = 0;
    while i + 3 <= input.len() {
        let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ENC[((v >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ENC[((v >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ENC[((v >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ENC[(v & 0x3f) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let v = (input[i] as u32) << 16;
            out.push(B64URL_ENC[((v >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ENC[((v >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(B64URL_ENC[((v >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ENC[((v >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ENC[((v >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub fn b64url_decode(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let v0 = b64url_val(bytes[i]).ok_or(())?;
        let v1 = b64url_val(bytes[i + 1]).ok_or(())?;
        if rem >= 4 {
            let v2 = b64url_val(bytes[i + 2]).ok_or(())?;
            let v3 = b64url_val(bytes[i + 3]).ok_or(())?;
            let v = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
            i += 4;
        } else if rem == 3 {
            let v2 = b64url_val(bytes[i + 2]).ok_or(())?;
            let v = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            i += 3;
        } else {
            let v = (v0 << 18) | (v1 << 12);
            out.push((v >> 16) as u8);
            i += 2;
        }
    }
    Ok(out)
}

// ---- Depth-aware top-level JSON helpers (mirrors src/c/crypto.c) -----------------------------

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn skip_json_string(b: &[u8], mut i: usize) -> Option<usize> {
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

fn skip_json_value(b: &[u8], i: usize) -> Option<usize> {
    let mut i = skip_ws(b, i);
    if i >= b.len() {
        return None;
    }
    if b[i] == b'"' {
        return skip_json_string(b, i);
    }
    if b[i] == b'{' || b[i] == b'[' {
        let open = b[i];
        let close = if open == b'{' { b'}' } else { b']' };
        let mut depth = 1usize;
        i += 1;
        while i < b.len() && depth > 0 {
            if b[i] == b'"' {
                i = skip_json_string(b, i)?;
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

fn json_is_object(s: &str) -> bool {
    if s.len() < 2 || s.as_bytes().contains(&0) {
        return false;
    }
    let b = s.as_bytes();
    let start = skip_ws(b, 0);
    if start >= b.len() || b[start] != b'{' {
        return false;
    }
    match skip_json_value(b, start) {
        Some(end) => skip_ws(b, end) == b.len(),
        None => false,
    }
}

fn json_find_top_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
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
        let kend = skip_json_string(b, i)?;
        let kslice = &json[kstart..kend - 1];
        i = skip_ws(b, kend);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i = skip_ws(b, i + 1);
        if kslice == key {
            return Some(&json[i..]);
        }
        i = skip_json_value(b, i)?;
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        break;
    }
    None
}

pub fn json_has_key(json: &str, key: &str) -> bool {
    json_find_top_value(json, key).is_some()
}

pub fn json_get_string(json: &str, key: &str) -> Option<String> {
    let v = json_find_top_value(json, key)?;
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
        Some(out)
    } else {
        None
    }
}

fn is_json_delim(b: Option<u8>) -> bool {
    matches!(b, None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'))
}

pub fn json_get_i64(json: &str, key: &str) -> Option<i64> {
    let v = json_find_top_value(json, key)?;
    let b = v.as_bytes();
    let mut end = 0;
    if b.first() == Some(&b'-') {
        end = 1;
    }
    while end < b.len() && b[end].is_ascii_digit() {
        end += 1;
    }
    if end == 0 || (end == 1 && b[0] == b'-') || !is_json_delim(b.get(end).copied()) {
        return None;
    }
    v[..end].parse::<i64>().ok()
}

pub fn json_get_bool(json: &str, key: &str) -> Option<bool> {
    let v = json_find_top_value(json, key)?;
    if v.starts_with("true") && is_json_delim(v.as_bytes().get(4).copied()) {
        return Some(true);
    }
    if v.starts_with("false") && is_json_delim(v.as_bytes().get(5).copied()) {
        return Some(false);
    }
    None
}

pub fn json_escape(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for c in src.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

const JWT_HS256_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

pub fn jwt_sign_hs256(payload_json: &str, secret: &str) -> Result<String, ()> {
    if secret.is_empty() {
        return Err(());
    }
    let payload_b64 = b64url_encode(payload_json.as_bytes());
    let signing_input = format!("{JWT_HS256_HEADER_B64}.{payload_b64}");
    let mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    let sig_b64 = b64url_encode(&mac);
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn jwt_verify_hs256(token: &str, secret: &str) -> Result<String, ()> {
    if secret.is_empty() {
        return Err(());
    }
    let mut parts = token.split('.');
    let hdr = parts.next().ok_or(())?;
    let pay = parts.next().ok_or(())?;
    let sig = parts.next().ok_or(())?;
    if parts.next().is_some() || hdr.is_empty() || pay.is_empty() || sig.is_empty() {
        return Err(());
    }
    let hdr_raw = String::from_utf8(b64url_decode(hdr)?).map_err(|_| ())?;
    if !json_is_object(&hdr_raw) || json_get_string(&hdr_raw, "alg").as_deref() != Some("HS256") {
        return Err(());
    }
    let given_mac = b64url_decode(sig)?;
    if given_mac.len() != HOLT_SHA256_LEN {
        return Err(());
    }
    let signing_input = format!("{hdr}.{pay}");
    let expected_mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    if !ct_equal(&given_mac, &expected_mac) {
        return Err(());
    }
    let payload = String::from_utf8(b64url_decode(pay)?).map_err(|_| ())?;
    if !json_is_object(&payload) {
        return Err(());
    }
    Ok(payload)
}
