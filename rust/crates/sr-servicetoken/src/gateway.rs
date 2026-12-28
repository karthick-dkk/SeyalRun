//! Port of `core/libs/servicetoken/gateway.py`: user identity signed by api-gateway.
//!
//! Services trust `X-User-*` headers only when they arrive inside a verified
//! `X-Gateway-Identity` token (Ed25519, issuer api-gateway, audience
//! `<service>/user`, identity headers in the `idh` claim, and the one request it was made for
//! in `m` (method) and `p` (percent-decoded URL path, no query): 4.2 security review L-6, so
//! a token seen on the internal network cannot be replayed against another route or with
//! another method while it is still fresh. A WebSocket upgrade is a GET.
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

/// Percent-decode a request path as uvicorn does for `scope["path"]` (invalid UTF-8 becomes
/// U+FFFD; a malformed escape is kept as written).
pub fn decoded_path(raw: &str) -> String {
    let b = raw.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `bound_to`: was this token made for this request? Both claims must be present strings.
pub fn bound_to(claims: &Map<String, Value>, method: &str, path: &str) -> bool {
    claims.get("m").and_then(Value::as_str) == Some(method.to_ascii_uppercase().as_str())
        && claims.get("p").and_then(Value::as_str) == Some(path)
}

/// `(X-Gateway-Identity, token)` carrying the identity headers in `headers`
/// (names matched case-insensitively, empty values dropped), for one request: `method` and
/// the percent-decoded URL `path` the service will receive (no query). None without a key.
pub fn gateway_identity_header(
    service: &str,
    headers: &[(&str, &str)],
    private_key_b64: &str,
    method: &str,
    path: &str,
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
        &[
            ("idh", Value::Object(idh)),
            ("m", Value::String(method.to_ascii_uppercase())),
            ("p", Value::String(path.to_string())),
        ],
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
/// does not verify or was made for another request (fail closed). `method` is the request's
/// ("GET" for a WebSocket upgrade), `raw_path` its URL path as received (still
/// percent-encoded, no query).
pub fn apply_gateway_identity(
    headers: &mut HeaderMap,
    service: &str,
    public_key_b64: &str,
    method: &str,
    raw_path: &str,
) -> Result<Vec<String>, Refusal> {
    apply_at(headers, service, public_key_b64, method, raw_path, crate::now())
}

pub fn apply_at(
    headers: &mut HeaderMap,
    service: &str,
    public_key_b64: &str,
    method: &str,
    raw_path: &str,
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
    if !bound_to(&claims, method, &decoded_path(raw_path)) {
        return Err(not_accepted());
    }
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
        let (_, tok) = gateway_identity_header("svc", &[("X-User-Id", "u-1"), ("X-User-Role", "admin")], &private, "GET", "/api/v1/x")
            .unwrap()
            .unwrap();
        // What api-gateway sends: the plain X-User-* headers AND the token that signs them.
        let mut h = request(&[("x-user-id", "u-1"), ("x-user-role", "superadmin"), ("x-gateway-identity", &tok), ("host", "h")]);
        let dropped = apply_gateway_identity(&mut h, "svc", &public, "GET", "/api/v1/x").unwrap();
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
            let dropped = apply_gateway_identity(&mut h, "svc", &public, "GET", "/api/v1/x").unwrap();
            assert_eq!(dropped, ["x-user-id", "x-user-role"], "empty x-user-name is not reported");
            assert!(IDENTITY_HEADERS.iter().all(|n| h.get(*n).is_none()));
            assert_eq!(h["host"], "h");
        }
        let mut h = request(&[("host", "h")]);
        assert!(apply_gateway_identity(&mut h, "svc", &public, "GET", "/api/v1/x").unwrap().is_empty());
    }

    #[test]
    fn bad_token_is_refused() {
        let (private, public) = keypair(7);
        let (_, other_public) = keypair(8);
        let (_, tok) = gateway_identity_header("svc", &[("X-User-Id", "u-1")], &private, "post", "/api/v1/a b/é").unwrap().unwrap();
        let call = |token: &str, service: &str, key: &str| {
            let mut h = request(&[("x-user-id", "u-1"), ("x-gateway-identity", token)]);
            let r = apply_gateway_identity(&mut h, service, key, "POST", "/api/v1/a%20b/%C3%A9");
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
        // L-6: the token is good for the one request it was made for.
        let at = |method: &str, path: &str| {
            let mut h = request(&[("x-user-id", "u-1"), ("x-gateway-identity", &tok)]);
            let r = apply_gateway_identity(&mut h, "svc", &public, method, path).map_err(|r| (r.status, r.detail));
            if r.is_err() {
                assert!(IDENTITY_HEADERS.iter().all(|n| h.get(*n).is_none()), "nothing survives a refusal");
            }
            r
        };
        assert_eq!(at("POST", "/api/v1/a%20b/%C3%A9"), Ok(vec![]));
        assert_eq!(at("post", "/api/v1/a b/%c3%a9"), Ok(vec![]), "method case and escape case do not matter");
        for (m, p) in [("GET", "/api/v1/a%20b/%C3%A9"), ("DELETE", "/api/v1/a%20b/%C3%A9"), ("POST", "/api/v1/a%20b"),
                       ("POST", "/api/v1/a%20b/%C3%A9/"), ("POST", "/api/v1/other"), ("POST", "/"), ("POST", "")] {
            assert_eq!(at(m, p), refused, "{m} {p}");
        }
        // a token without the binding claims (an older gateway) is not accepted
        let old = mint_signed(GATEWAY, &audience("svc"), &private, None, &[("idh", serde_json::json!({"x-user-id": "u-1"}))]).unwrap();
        let mut h = request(&[("x-gateway-identity", &old)]);
        assert!(apply_gateway_identity(&mut h, "svc", &public, "GET", "/api/v1/x").is_err());
        for (m, p) in [(serde_json::json!(1), serde_json::json!("/api/v1/x")), (serde_json::json!("GET"), serde_json::json!(null))] {
            let odd = mint_signed(GATEWAY, &audience("svc"), &private, None, &[("idh", serde_json::json!({})), ("m", m), ("p", p)]).unwrap();
            let mut h = request(&[("x-gateway-identity", &odd)]);
            assert!(apply_gateway_identity(&mut h, "svc", &public, "GET", "/api/v1/x").is_err());
        }
    }

    #[test]
    fn paths_are_compared_percent_decoded() {
        assert_eq!(decoded_path("/api/v1/a%20b"), "/api/v1/a b");
        assert_eq!(decoded_path("/a%2Fb%2fc"), "/a/b/c");
        assert_eq!(decoded_path("/%C3%A9"), "/é");
        assert_eq!(decoded_path("/100%"), "/100%");
        assert_eq!(decoded_path("/%zz%4"), "/%zz%4");
        assert_eq!(decoded_path("/%41%"), "/A%");
        assert_eq!(decoded_path("/%FF"), "/\u{fffd}");
        assert_eq!(decoded_path(""), "");
    }
}
