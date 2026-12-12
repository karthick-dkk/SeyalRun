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
/// identity headers that arrived WITHOUT a gateway token (dropped; log them): empty
/// when a token verified, as Python warns only in its no-token branch. The gateway
/// itself forwards X-User-* next to the token, so listing them then would warn on
/// every signed request.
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
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};

    fn keypair(seed: u8) -> (String, String) {
        let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        (
            b64(k.to_pkcs8_der().unwrap().as_bytes()),
            b64(k.verifying_key().to_public_key_der().unwrap().as_bytes()),
        )
    }

    fn request(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::from_static(k), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn verified_token_reports_no_dropped_headers() {
        let (private, public) = keypair(7);
        let (_, tok) = gateway_identity_header("svc", &[("X-User-Id", "u-1"), ("X-User-Role", "admin")], &private)
            .unwrap()
            .unwrap();
        // What api-gateway sends: the plain X-User-* headers AND the token that signs them.
        let mut h = request(&[("x-user-id", "u-1"), ("x-user-role", "superadmin"), ("x-gateway-identity", &tok), ("host", "h")]);
        let dropped = apply_gateway_identity(&mut h, "svc", &public).unwrap();
        assert!(dropped.is_empty(), "a signed request must not be reported: {dropped:?}");
        assert_eq!(h["x-user-id"], "u-1");
        assert_eq!(h["x-user-role"], "admin", "rebuilt from the token, not the inbound header");
        assert_eq!(h.get_all("x-user-role").iter().count(), 1);
        assert!(h.get("x-gateway-identity").is_none());
        assert_eq!(h["host"], "h");
    }

    #[test]
    fn identity_headers_without_a_token_are_dropped_and_reported() {
        let (_, public) = keypair(7);
        for token in [None, Some("")] {
            let mut pairs = vec![("x-user-role", "superadmin"), ("x-user-id", "attacker"), ("x-user-name", ""), ("host", "h")];
            if let Some(t) = token {
                pairs.push(("x-gateway-identity", t));
            }
            let mut h = request(&pairs);
            let dropped = apply_gateway_identity(&mut h, "svc", &public).unwrap();
            assert_eq!(dropped, ["x-user-id", "x-user-role"], "empty x-user-name is not reported");
            assert!(IDENTITY_HEADERS.iter().all(|n| h.get(*n).is_none()));
            assert_eq!(h["host"], "h");
        }
        let mut h = request(&[("host", "h")]);
        assert!(apply_gateway_identity(&mut h, "svc", &public).unwrap().is_empty());
    }

    #[test]
    fn bad_token_is_refused() {
        let (private, public) = keypair(7);
        let (_, other_public) = keypair(8);
        let (_, tok) = gateway_identity_header("svc", &[("X-User-Id", "u-1")], &private).unwrap().unwrap();
        let call = |token: &str, service: &str, key: &str| {
            let mut h = request(&[("x-user-id", "u-1"), ("x-gateway-identity", token)]);
            let r = apply_gateway_identity(&mut h, service, key);
            r.map_err(|r| {
                assert!(IDENTITY_HEADERS.iter().all(|n| h.get(*n).is_none()), "nothing survives a refusal");
                (r.status, r.detail)
            })
        };
        let refused = Err((403, "gateway identity not accepted".to_string()));
        assert_eq!(call("garbage", "svc", &public), refused);
        assert_eq!(call(&format!("{tok}x"), "svc", &public), refused, "broken signature");
        assert_eq!(call(&tok, "svc", &other_public), refused, "signed by another key");
        assert_eq!(call(&tok, "other-svc", &public), refused, "minted for another service");
        assert_eq!(call(&tok, "svc", ""), Err((503, "gateway identity key is not configured".to_string())));
        assert_eq!(call(&tok, "svc", &public), Ok(vec![]));
    }
}
