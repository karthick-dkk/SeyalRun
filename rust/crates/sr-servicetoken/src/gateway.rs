//! Port of `core/libs/servicetoken/gateway.py`: user identity signed by api-gateway.
//!
//! Services trust `X-User-*` headers only when they arrive inside a verified
//! `X-Gateway-Identity` token (Ed25519, issuer api-gateway, audience
//! `<service>/user`, identity headers in the `idh` claim).
//! [`apply_gateway_identity`] is the middleware body: always strip the inbound
//! identity headers, put them back only from a verified token.

use crate::signed::mint_signed;
use crate::{Refusal, ServiceTokenError};
use http::{header::HeaderName, HeaderMap, HeaderValue};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const GATEWAY: &str = "api-gateway";
pub const HEADER: &str = "X-Gateway-Identity";
pub const IDENTITY_HEADERS: [&str; 7] = [
    "x-user-id",
    "x-user-role",
    "x-user-real-role",
    "x-user-name",
    "x-kiosk-host-id",
    "x-user-scopes",
    "x-elevated-until",
];

pub fn audience(service: &str) -> String {
    format!("{service}/user")
}

/// `(X-Gateway-Identity, token)` carrying the identity headers in `headers`
/// (names matched case-insensitively, empty values dropped). None without a key.
pub fn gateway_identity_header(
    service: &str,
    headers: &[(&str, &str)],
    private_key_b64: &str,
) -> Result<Option<(&'static str, String)>, ServiceTokenError> {
    if private_key_b64.is_empty() {
        return Ok(None);
    }
    let mut idh = Map::new();
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if !v.is_empty() && IDENTITY_HEADERS.contains(&lk.as_str()) {
            idh.insert(lk, Value::String((*v).to_string()));
        }
    }
    let tok = mint_signed(
        GATEWAY,
        &audience(service),
        private_key_b64,
        None,
        &[("idh", Value::Object(idh))],
    )?;
    Ok(Some((HEADER, tok)))
}

/// Python `str(v)` for the JSON value types an `idh` claim could carry.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

/// Python `s.encode("latin-1", "replace")`.
fn latin1_replace(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| {
            if (c as u32) < 256 {
                c as u32 as u8
            } else {
                b'?'
            }
        })
        .collect()
}

/// Rebuild the identity headers of one request. On success returns the names of
/// identity headers that arrived WITHOUT a gateway signature (dropped; log them).
/// On refusal the request must be answered with the returned status and
/// `{"detail": ...}`: 503 when the key is not configured, 403 for a token that
/// does not verify (fail closed).
pub fn apply_gateway_identity(
    headers: &mut HeaderMap,
    service: &str,
    public_key_b64: &str,
) -> Result<Vec<String>, Refusal> {
    apply_at(headers, service, public_key_b64, crate::now())
}

pub fn apply_at(
    headers: &mut HeaderMap,
    service: &str,
    public_key_b64: &str,
    now_secs: u64,
) -> Result<Vec<String>, Refusal> {
    let mut stripped = Vec::new();
    for h in IDENTITY_HEADERS {
        let name = HeaderName::from_static(h);
        if headers
            .get_all(&name)
            .iter()
            .any(|v| !v.as_bytes().is_empty())
        {
            stripped.push(h.to_string());
        }
        headers.remove(&name);
    }
    // Python keeps the LAST X-Gateway-Identity when it is repeated; an empty one counts as absent.
    let gw = HeaderName::from_static("x-gateway-identity");
    let token: Option<String> = headers
        .get_all(&gw)
        .iter()
        .next_back()
        .map(|v| v.as_bytes().iter().map(|b| *b as char).collect::<String>())
        .filter(|t| !t.is_empty());
    headers.remove(&gw);
    let Some(token) = token else {
        return Ok(stripped);
    };
    if public_key_b64.is_empty() {
        return Err(Refusal::new(503, "gateway identity key is not configured"));
    }
    let not_accepted = || Refusal::new(403, "gateway identity not accepted");
    let keys = BTreeMap::from([(GATEWAY.to_string(), public_key_b64.to_string())]);
    let aud = audience(service);
    let claims =
        crate::signed::verify_signed_at(&token, &[aud.as_str()], &keys, &[GATEWAY], now_secs)
            .map_err(|_| not_accepted())?;
    let idh = match claims.get("idh") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(Value::Array(a)) if a.is_empty() => Map::new(),
        Some(Value::String(s)) if s.is_empty() => Map::new(),
        Some(Value::Bool(false)) => Map::new(),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => Map::new(),
        Some(_) => return Err(not_accepted()),
    };
    for (k, v) in idh {
        if IDENTITY_HEADERS.contains(&k.as_str()) {
            let val = HeaderValue::from_bytes(&latin1_replace(&py_str(&v)))
                .map_err(|_| not_accepted())?;
            headers.append(
                HeaderName::from_bytes(k.as_bytes()).map_err(|_| not_accepted())?,
                val,
            );
        }
    }
    Ok(stripped)
}
