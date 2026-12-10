//! `jwt.decode(token, secret, algorithms=["HS256"], audience=...)` of PyJWT 2.15, with PyJWT's
//! own error texts: terminal-service answers `invalid service token: {exc}` and the text is on
//! the wire. Unlike `sr_servicetoken::verify` this accepts what PyJWT accepts (no `exp` is fine,
//! `aud` may be a list), so a token valid for the Python service is valid here and vice versa.

use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

pub enum JwtErr {
    /// A `jwt.PyJWTError`: the 401 `invalid service token: <text>`.
    Invalid(String),
    /// An exception PyJWT does not wrap (TypeError, OverflowError): an unhandled 500.
    Unhandled,
}

fn bad<T>(m: &str) -> Result<T, JwtErr> {
    Err(JwtErr::Invalid(m.to_string()))
}

/// `base64.urlsafe_b64decode` of PyJWT's `base64url_decode` (padding added, junk characters
/// skipped like binascii does in non-strict mode). None = binascii.Error.
fn b64(seg: &[u8]) -> Option<Vec<u8>> {
    let mut input = seg.to_vec();
    let rem = input.len() % 4;
    if rem > 0 {
        input.extend(std::iter::repeat_n(b'=', 4 - rem));
    }
    let mut clean = Vec::new();
    let mut pad = 0usize;
    for &c in &input {
        let c = match c {
            b'-' => b'+',
            b'_' => b'/',
            c => c,
        };
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {
                if pad > 0 {
                    // data after padding: binascii stops at the first complete quad; treat as end
                    break;
                }
                clean.push(c);
            }
            b'=' => pad += 1,
            _ => {}
        }
    }
    let need = (4 - clean.len() % 4) % 4;
    if clean.len() % 4 == 1 || (pad < need && need != 0) {
        return None;
    }
    let eng = base64::engine::general_purpose::STANDARD_NO_PAD;
    eng.decode(&clean).ok()
}

/// `str(json.JSONDecodeError)`: `msg: line L column C (char N)`.
fn json_err_text(raw: &[u8], e: crate::pyval::LoadErr) -> String {
    match e {
        crate::pyval::LoadErr::Json(e) => {
            let text = String::from_utf8_lossy(raw);
            let before: Vec<char> = text.chars().take(e.pos).collect();
            let line = before.iter().filter(|c| **c == '\n').count() + 1;
            let col = match before.iter().rposition(|c| *c == '\n') {
                Some(i) => e.pos - i,
                None => e.pos + 1,
            };
            format!("{}: line {line} column {col} (char {})", e.msg, e.pos)
        }
        crate::pyval::LoadErr::Decode => "'utf-8' codec can't decode byte".to_string(),
    }
}

/// A claim read by `int(payload[name])`.
fn claim_int(v: &Value) -> Result<Option<i128>, JwtErr> {
    match v {
        Value::Bool(b) => Ok(Some(*b as i128)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return Ok(Some(i as i128));
            }
            if let Some(u) = n.as_u64() {
                return Ok(Some(u as i128));
            }
            match n.as_f64() {
                Some(f) if f.is_finite() => Ok(Some(f.trunc() as i128)),
                Some(f) if f.is_nan() => Ok(None),
                _ => Err(JwtErr::Unhandled),
            }
        }
        Value::String(s) => Ok(crate::pyval::int_from_str(s)),
        _ => Err(JwtErr::Unhandled),
    }
}

pub fn decode_hs256(
    token: &str,
    audience: &str,
    secret: &str,
    now: i128,
) -> Result<serde_json::Map<String, Value>, JwtErr> {
    let raw = token.as_bytes();
    // str headers are latin-1 decoded by Starlette and utf-8 encoded again by PyJWT
    let utf8: Vec<u8>;
    let raw: &[u8] = if token.is_ascii() {
        raw
    } else {
        utf8 = token.as_bytes().to_vec();
        &utf8
    };
    let Some(dot) = raw.iter().rposition(|&b| b == b'.') else {
        return bad("Not enough segments");
    };
    let (signing_input, crypto_segment) = (&raw[..dot], &raw[dot + 1..]);
    let Some(dot2) = signing_input.iter().position(|&b| b == b'.') else {
        return bad("Not enough segments");
    };
    let (header_segment, payload_segment) = (&signing_input[..dot2], &signing_input[dot2 + 1..]);
    let Some(header_data) = b64(header_segment) else {
        return bad("Invalid header padding");
    };
    let header: Value = match crate::pyval::loads(&header_data) {
        Ok(v) => v,
        Err(e) => return bad(&format!("Invalid header string: {}", json_err_text(&header_data, e))),
    };
    let Value::Object(header) = header else {
        return bad("Invalid header string: must be a json object");
    };
    let Some(payload_bytes) = b64(payload_segment) else {
        return bad("Invalid payload padding");
    };
    let Some(signature) = b64(crypto_segment) else {
        return bad("Invalid crypto padding");
    };
    // algorithms=["HS256"]
    if header.get("alg").and_then(Value::as_str) != Some("HS256") {
        return bad("The specified alg value is not allowed");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| JwtErr::Unhandled)?;
    mac.update(signing_input);
    if mac.verify_slice(&signature).is_err() {
        return bad("Signature verification failed");
    }
    let payload: Value = match crate::pyval::loads(&payload_bytes) {
        Ok(v) => v,
        Err(e) => return bad(&format!("Invalid payload string: {}", json_err_text(&payload_bytes, e))),
    };
    let Value::Object(payload) = payload else {
        return bad("Invalid payload string: must be a json object");
    };
    // _validate_claims order: iat, nbf, exp, aud
    if let Some(v) = payload.get("iat") {
        match claim_int(v)? {
            None => return bad("Issued At claim (iat) must be an integer."),
            Some(iat) if iat > now => return bad("The token is not yet valid (iat)"),
            _ => {}
        }
    }
    if let Some(v) = payload.get("nbf") {
        match claim_int(v)? {
            None => return bad("Not Before claim (nbf) must be an integer."),
            Some(nbf) if nbf > now => return bad("The token is not yet valid (nbf)"),
            _ => {}
        }
    }
    if let Some(v) = payload.get("exp") {
        match claim_int(v)? {
            None => return bad("Expiration Time claim (exp) must be an integer."),
            Some(exp) if exp <= now => return bad("Signature has expired"),
            _ => {}
        }
    }
    match payload.get("aud") {
        None => return bad("Token is missing the \"aud\" claim"),
        Some(a) if !crate::pyval::truthy(a) => return bad("Token is missing the \"aud\" claim"),
        Some(Value::String(s)) => {
            if s != audience {
                return bad("Audience doesn't match");
            }
        }
        Some(Value::Array(list)) => {
            if list.iter().any(|x| !x.is_string()) {
                return bad("Invalid claim format in token");
            }
            if !list.iter().any(|x| x.as_str() == Some(audience)) {
                return bad("Audience doesn't match");
            }
        }
        Some(_) => return bad("Invalid claim format in token"),
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B;

    fn tok(payload: &str, secret: &str) -> String {
        let h = B.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = B.encode(payload);
        let si = format!("{h}.{p}");
        let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(si.as_bytes());
        format!("{si}.{}", B.encode(m.finalize().into_bytes()))
    }
    fn msg(r: Result<serde_json::Map<String, Value>, JwtErr>) -> String {
        match r {
            Ok(_) => "ok".into(),
            Err(JwtErr::Invalid(m)) => m,
            Err(JwtErr::Unhandled) => "UNHANDLED".into(),
        }
    }

    // Recorded from PyJWT 2.15 against the live Python service (see terminal_diff.py's JWT table).
    #[test]
    fn messages_match_pyjwt() {
        let now = 1_000_000;
        let d = |t: &str| msg(decode_hs256(t, "terminal-service", "s", now));
        assert_eq!(d("abc"), "Not enough segments");
        assert_eq!(d("a.b"), "Not enough segments");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service","exp":2000000}"#, "x")), "Signature verification failed");
        assert_eq!(d(&tok(r#"{"aud":"other","exp":2000000}"#, "s")), "Audience doesn't match");
        assert_eq!(d(&tok(r#"{"exp":2000000}"#, "s")), "Token is missing the \"aud\" claim");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service","exp":10}"#, "s")), "Signature has expired");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service"}"#, "s")), "ok");
        assert_eq!(d(&tok(r#"{"aud":["terminal-service","x"],"exp":2000000}"#, "s")), "ok");
        assert_eq!(d(&tok(r#"{"aud":["x"],"exp":2000000}"#, "s")), "Audience doesn't match");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service","exp":"soon"}"#, "s")), "Expiration Time claim (exp) must be an integer.");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service","exp":2000000,"nbf":5000000}"#, "s")), "The token is not yet valid (nbf)");
        assert_eq!(d(&tok(r#"{"aud":"terminal-service","exp":2000000,"iat":5000000}"#, "s")), "The token is not yet valid (iat)");
    }
}
