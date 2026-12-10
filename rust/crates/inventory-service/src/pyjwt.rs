//! `jwt.decode(token, secret, algorithms=[...], audience=...)` as PyJWT 2.15 does it for the
//! HMAC algorithms, with its exception texts: inventory-service puts them in the 401 `detail`
//! (`invalid service token: <text>`), so a drop-in has to say the same words.

use crate::pyval::{self, LoadErr};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `_decode_base64url_segment`: only the URL alphabet, no padding, and the bytes must re-encode to the segment.
fn segment(seg: &str, name: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let bad = || format!("Invalid {name} padding");
    if seg.len() % 4 == 1 || seg.chars().any(|c| !ALPHABET.contains(c)) {
        return Err(bad());
    }
    let out = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(seg.as_bytes())
        .map_err(|_| bad())?;
    if b64url_encode(&out) != seg {
        return Err(bad());
    }
    Ok(out)
}

/// `str(json.JSONDecodeError)` for a document.
pub fn json_error_text(doc: &str, msg: &str, pos: usize) -> String {
    let chars: Vec<char> = doc.chars().collect();
    let upto = &chars[..pos.min(chars.len())];
    let lineno = upto.iter().filter(|c| **c == '\n').count() + 1;
    let colno = match upto.iter().rposition(|c| *c == '\n') {
        Some(i) => pos - i,
        None => pos + 1,
    };
    format!("{msg}: line {lineno} column {colno} (char {pos})")
}

fn json_of(bytes: &[u8], what: &str) -> Result<Value, String> {
    match pyval::loads(bytes) {
        Ok(v) => Ok(v),
        Err(LoadErr::Json(e)) => {
            let doc = String::from_utf8_lossy(bytes);
            Err(format!(
                "Invalid {what} string: {}",
                json_error_text(&doc, e.msg, e.pos)
            ))
        }
        Err(LoadErr::Decode) => Err(format!(
            "Invalid {what} string: 'utf-8' codec can't decode bytes"
        )),
    }
}

fn mac(alg: &str, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    macro_rules! go {
        ($h:ty) => {{
            let mut m = Hmac::<$h>::new_from_slice(key).ok()?;
            m.update(data);
            Some(m.finalize().into_bytes().to_vec())
        }};
    }
    match alg {
        "HS256" => go!(Sha256),
        "HS384" => go!(Sha384),
        "HS512" => go!(Sha512),
        _ => None,
    }
}

fn now_f() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Python `int(x)` of a claim; None where it raises (ValueError, TypeError, OverflowError).
fn claim_int(v: &Value) -> Option<f64> {
    match v {
        Value::Bool(b) => Some(*b as i64 as f64),
        Value::Number(n) => {
            let lit = n.to_string();
            if let Ok(i) = lit.parse::<i128>() {
                return Some(i as f64);
            }
            let f = n.as_f64()?;
            if f.is_finite() {
                Some(f.trunc())
            } else {
                None
            }
        }
        Value::String(s) => pyval::int_from_str(s).map(|i| i as f64),
        _ => None,
    }
}

/// Claims on success, PyJWT's exception text on failure. `algorithms`: the allow-list; `audience`: expected `aud`.
pub fn decode(
    token: &str,
    secret: &str,
    algorithms: &[&str],
    audience: Option<&str>,
) -> Result<serde_json::Map<String, Value>, String> {
    let (signing_input, crypto) = token
        .rsplit_once('.')
        .ok_or_else(|| "Not enough segments".to_string())?;
    let (head_seg, payload_seg) = signing_input
        .split_once('.')
        .ok_or_else(|| "Not enough segments".to_string())?;
    let header_bytes = segment(head_seg, "header")?;
    let header = json_of(&header_bytes, "header")?;
    let Value::Object(header) = header else {
        return Err("Invalid header string: must be a json object".into());
    };
    let payload_bytes = if header.get("b64") == Some(&Value::Bool(false)) {
        if !payload_seg.is_empty() {
            return Err("Payload segment must be empty when 'b64' is false.".into());
        }
        Vec::new()
    } else {
        segment(payload_seg, "payload")?
    };
    let signature = segment(crypto, "crypto")?;
    // _validate_headers
    if let Some(kid) = header.get("kid") {
        if !kid.is_string() {
            return Err("Key ID header parameter must be a string".into());
        }
    }
    if let Some(crit) = header.get("crit") {
        match crit {
            Value::Array(a) if !a.is_empty() => {
                for ext in a {
                    let Value::String(e) = ext else {
                        return Err("Invalid 'crit' header: values must be strings".into());
                    };
                    if e != "b64" {
                        return Err(format!("Unsupported critical extension: {e}"));
                    }
                    if !header.contains_key(e) {
                        return Err(format!("Critical extension '{e}' is missing from headers"));
                    }
                }
            }
            _ => return Err("Invalid 'crit' header: must be a non-empty list".into()),
        }
    }
    if header.get("b64") == Some(&Value::Bool(false)) {
        let listed = matches!(header.get("crit"), Some(Value::Array(a)) if a.iter().any(|x| x == "b64"));
        if !listed {
            return Err("The 'b64' header parameter requires 'b64' to be listed in 'crit'.".into());
        }
        return Err("It is required that you pass in a value for the \"detached_payload\" argument to decode a message having the b64 header set to false.".into());
    }
    // _verify_signature
    let alg = match header.get("alg") {
        None => return Err("Algorithm not specified".into()),
        Some(a) => a,
    };
    let alg_s = match alg {
        Value::String(s) if !s.is_empty() && algorithms.contains(&s.as_str()) => s.as_str(),
        _ => return Err("The specified alg value is not allowed".into()),
    };
    let want = mac(alg_s, secret.as_bytes(), signing_input.as_bytes())
        .ok_or_else(|| "Algorithm not supported".to_string())?;
    if want.len() != signature.len() || !bool::from(want.ct_eq(&signature)) {
        return Err("Signature verification failed".into());
    }
    // _decode_payload
    let payload = json_of(&payload_bytes, "payload")?;
    let Value::Object(p) = payload else {
        return Err("Invalid payload string: must be a json object".into());
    };
    // _validate_claims (verify_iat/nbf/exp/aud/sub/jti on; iss only when asked; no required claims)
    let now = now_f();
    if let Some(v) = p.get("iat") {
        let iat = claim_int(v).ok_or("Issued At claim (iat) must be an integer.")?;
        if iat > now {
            return Err("The token is not yet valid (iat)".into());
        }
    }
    if let Some(v) = p.get("nbf") {
        let nbf = claim_int(v).ok_or("Not Before claim (nbf) must be an integer.")?;
        if nbf > now {
            return Err("The token is not yet valid (nbf)".into());
        }
    }
    if let Some(v) = p.get("exp") {
        let exp = claim_int(v).ok_or("Expiration Time claim (exp) must be an integer.")?;
        if exp <= now {
            return Err("Signature has expired".into());
        }
    }
    // _validate_aud
    let Some(audience) = audience else {
        if p.get("aud").is_some_and(pyval::truthy) {
            return Err("Invalid audience".into());
        }
        return finish(p);
    };
    match p.get("aud") {
        None => return Err("Token is missing the \"aud\" claim".into()),
        Some(a) if !pyval::truthy(a) => return Err("Token is missing the \"aud\" claim".into()),
        Some(Value::String(s)) => {
            if s != audience {
                return Err("Audience doesn't match".into());
            }
        }
        Some(Value::Array(a)) => {
            if a.iter().any(|c| !c.is_string()) {
                return Err("Invalid claim format in token".into());
            }
            if !a.iter().any(|c| c == audience) {
                return Err("Audience doesn't match".into());
            }
        }
        Some(_) => return Err("Invalid claim format in token".into()),
    }
    finish(p)
}

fn finish(p: serde_json::Map<String, Value>) -> Result<serde_json::Map<String, Value>, String> {
    if let Some(s) = p.get("sub") {
        if !s.is_string() {
            return Err("Subject must be a string".into());
        }
    }
    if let Some(j) = p.get("jti") {
        if !j.is_string() {
            return Err("JWT ID must be a string".into());
        }
    }
    Ok(p)
}
