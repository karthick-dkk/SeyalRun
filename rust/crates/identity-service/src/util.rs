//! Small helpers shared by every route module: Python-shaped datetimes, JSON column text,
//! JSON responses, ids.

use crate::{fapi, pyval};
use axum::response::Response;
use chrono::{DateTime, Timelike, Utc};
use serde_json::Value;

/// Python `datetime.isoformat()` of an aware UTC datetime (`+00:00`, micros only when non-zero).
/// This is what `jsonable_encoder`/dict-returning routes emit.
pub fn isoformat(t: DateTime<Utc>) -> String {
    let base = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let us = t.nanosecond() / 1000;
    if us == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{us:06}+00:00")
    }
}

/// pydantic v2 serialisation of an aware UTC datetime in a `response_model` (`Z` suffix).
pub fn iso_z(t: DateTime<Utc>) -> String {
    let s = isoformat(t);
    format!("{}Z", s.strip_suffix("+00:00").unwrap_or(&s))
}

pub fn iso_z_opt(t: Option<DateTime<Utc>>) -> Value {
    t.map(|t| Value::String(iso_z(t))).unwrap_or(Value::Null)
}
pub fn isoformat_opt(t: Option<DateTime<Utc>>) -> Value {
    t.map(|t| Value::String(isoformat(t))).unwrap_or(Value::Null)
}

/// Text for a `json` column the way SQLAlchemy writes it (`json.dumps`); bind it as
/// `$n::text::json`.
pub fn json_text(v: &Value) -> String {
    pyval::dumps_db(v)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn ok(status: u16, v: &Value) -> fapi::HRes {
    Ok(fapi::json_response(status, v))
}

/// Empty 204 as FastAPI sends it.
pub fn no_content() -> Response {
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = axum::http::StatusCode::NO_CONTENT;
    // FastAPI builds the 204 with its default JSONResponse class: no body, but the header is there.
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    r
}

/// A JSON column that must be a list of strings (or empty).
pub fn str_list(v: &Option<Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

/// Python truthiness of an optional JSON value.
pub fn truthy(v: Option<&Value>) -> bool {
    v.map(pyval::truthy).unwrap_or(false)
}

// ---------------------------------------------------------------- PyJWT-compatible HS256

fn push_ascii_str(s: &str, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => o.push(c),
            c => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
        }
    }
    o.push('"');
}

/// `json.dumps(v, separators=(",", ":"))` (ensure_ascii, insertion order), as PyJWT writes payloads.
pub fn dumps_compact_ascii(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let mut o = String::new();
            push_ascii_str(s, &mut o);
            o
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(dumps_compact_ascii).collect::<Vec<_>>().join(",")
        ),
        Value::Object(m) => {
            let mut o = String::from("{");
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                push_ascii_str(k, &mut o);
                o.push(':');
                o.push_str(&dumps_compact_ascii(v));
            }
            o.push('}');
            o
        }
    }
}

/// `jwt.encode(claims, secret, algorithm="HS256")`.
pub fn jwt_hs256(claims: &Value, secret: &str) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let head = b64.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64.encode(dumps_compact_ascii(claims).as_bytes());
    let signing = format!("{head}.{payload}");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(signing.as_bytes());
    format!("{signing}.{}", b64.encode(mac.finalize().into_bytes()))
}

/// `urllib.parse.urlencode` (what httpx writes for `params=`): `quote_plus` of every key and
/// value. Unlike a form encoder it keeps `~` and escapes `*`.
pub fn py_urlencode<K: AsRef<str>, V: AsRef<str>>(pairs: &[(K, V)]) -> String {
    fn q(s: &str, out: &mut String) {
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
    }
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        q(k.as_ref(), &mut out);
        out.push('=');
        q(v.as_ref(), &mut out);
    }
    out
}

/// A URL with httpx-style query parameters.
pub fn with_params<K: AsRef<str>, V: AsRef<str>>(url: String, pairs: &[(K, V)]) -> String {
    if pairs.is_empty() {
        url
    } else {
        format!("{url}?{}", py_urlencode(pairs))
    }
}
