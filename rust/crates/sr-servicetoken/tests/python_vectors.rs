//! Fixed vectors minted by the real Python implementation (see vectors.rs):
//! Rust must accept/refuse them exactly as Python does, and mint the same bytes.
mod vectors;
use http::{HeaderMap, HeaderValue};
use serde_json::json;
use sr_servicetoken::{gateway, reader, signed};
use std::collections::BTreeMap;
use vectors::*;

fn keys() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("automation-service".into(), AUTO_PUB.into()),
        ("terminal-service".into(), TERM_PUB.into()),
    ])
}
const ALLOWED: &[&str] = &["automation-service", "terminal-service"];
const READ: &str = "inventory-service/read";

fn verify(
    tok: &str,
    aud: &str,
    now: u64,
) -> Result<serde_json::Map<String, serde_json::Value>, sr_servicetoken::ServiceTokenError> {
    signed::verify_signed_at(tok, &[aud], &keys(), ALLOWED, now)
}

#[test]
fn python_minted_caller_token_verifies() {
    let c = verify(READ_TOKEN, READ, T + 10).unwrap();
    assert_eq!(
        (
            c["iss"].as_str(),
            c["sub"].as_str(),
            c["iat"].as_u64(),
            c["exp"].as_u64()
        ),
        (
            Some("automation-service"),
            Some("u-1"),
            Some(T),
            Some(T + 60)
        )
    );
    assert!(verify(CREDENTIAL_TOKEN, signed::CREDENTIAL_AUDIENCE, T).is_ok());
    assert!(verify(UNICODE_TOKEN, READ, T).is_ok());
}

#[test]
fn audience_expiry_issuer_and_key_rules() {
    assert!(
        verify(READ_TOKEN, "inventory-service/other", T).is_err(),
        "wrong audience"
    );
    assert!(
        verify(READ_TOKEN, READ, T + 60).is_err(),
        "exp == now is expired (PyJWT, no leeway)"
    );
    assert!(verify(READ_TOKEN, READ, T + 59).is_ok());
    assert!(
        verify(READ_TOKEN, READ, T - 1).is_err(),
        "iat in the future"
    );
    assert!(
        verify(NOT_ALLOWED_TOKEN, READ, T).is_err(),
        "issuer not on the allowlist"
    );
    assert!(
        verify(READ_TOKEN_SPOOF, READ, T).is_err(),
        "terminal's key claiming automation-service"
    );
    let mut swapped = keys();
    swapped.insert("automation-service".into(), TERM_PUB.into());
    assert!(
        signed::verify_signed_at(READ_TOKEN, &[READ], &swapped, ALLOWED, T).is_err(),
        "wrong key"
    );
    assert!(
        signed::verify_signed_at(READ_TOKEN, &[READ], &BTreeMap::new(), ALLOWED, T).is_err(),
        "no key"
    );
    let mut t = READ_TOKEN.to_string();
    t.replace_range(t.len() - 4.., "AAAA");
    assert!(verify(&t, READ, T).is_err(), "tampered signature");
    let parts: Vec<&str> = READ_TOKEN.split('.').collect();
    let evil = base64_url(
        r#"{"iss":"automation-service","aud":"inventory-service/read","iat":4100000000,"exp":4100000060,"sub":"root"}"#,
    );
    assert!(
        verify(&format!("{}.{}.{}", parts[0], evil, parts[2]), READ, T).is_err(),
        "tampered payload"
    );
}

fn base64_url(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

#[test]
fn minting_is_byte_identical_to_python() {
    let m = |sub, claims: &[(&str, serde_json::Value)]| {
        signed::mint_signed_at("automation-service", READ, AUTO_PRIV, sub, 60, claims, T).unwrap()
    };
    assert_eq!(m(Some("u-1"), &[]), READ_TOKEN);
    assert_eq!(
        m(Some("zoë 日本語 😀"), &[("extra", json!([1, "é"]))]),
        UNICODE_TOKEN
    );
    let cred = signed::mint_signed_at(
        "terminal-service",
        signed::CREDENTIAL_AUDIENCE,
        TERM_PRIV,
        None,
        60,
        &[],
        T,
    )
    .unwrap();
    assert_eq!(cred, CREDENTIAL_TOKEN);
    assert!(
        signed::mint_signed_at("a", "b", "", None, 60, &[], T).is_err(),
        "no key"
    );
    assert_eq!(signed::caller_header("a", "b", "", None).unwrap(), None);
}

/// The request GATEWAY_TOKEN was made for, as a service receives it.
const METHOD: &str = "POST";
const RAW_PATH: &str = "/api/v1/recordings/a%20b";

fn apply(
    headers: &[(&str, &str)],
    service: &str,
    pubkey: &str,
    now: u64,
) -> Result<HeaderMap, sr_servicetoken::Refusal> {
    apply_to(headers, service, pubkey, METHOD, RAW_PATH, now)
}

fn apply_to(
    headers: &[(&str, &str)],
    service: &str,
    pubkey: &str,
    method: &str,
    raw_path: &str,
    now: u64,
) -> Result<HeaderMap, sr_servicetoken::Refusal> {
    let mut h = HeaderMap::new();
    for (k, v) in headers {
        h.append(
            http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    gateway::apply_at(&mut h, service, pubkey, method, raw_path, now).map(|_| h)
}

#[test]
fn gateway_identity_from_python_rebuilds_headers() {
    let h = apply(
        &[
            ("x-gateway-identity", GATEWAY_TOKEN),
            ("x-user-role", "superadmin"),
            ("x-forwarded-for", "1.2.3.4"),
        ],
        "recording-service",
        GW_PUB,
        T,
    )
    .unwrap();
    assert_eq!(h["x-user-id"], "u-9");
    assert_eq!(
        h["x-user-role"], "admin",
        "inbound header replaced by the signed one"
    );
    assert_eq!(h["x-user-scopes"], "a,b");
    assert!(
        h.get("x-other").is_none()
            && h.get("x-user-name").is_none()
            && h.get("x-gateway-identity").is_none()
    );
    assert_eq!(h["x-forwarded-for"], "1.2.3.4");
    // The Rust-minted token equals the Python one up to the order of idh keys; it must verify the same.
    let idh = [
        ("X-User-Id", "u-9"),
        ("X-User-Role", "admin"),
        ("X-User-Scopes", "a,b"),
        ("X-Other", "no"),
        ("X-User-Name", ""),
    ];
    let (name, tok) = gateway::gateway_identity_header("recording-service", &idh, GW_PRIV, METHOD, "/api/v1/recordings/a b")
        .unwrap()
        .unwrap();
    assert_eq!(name, "X-Gateway-Identity");
    let h = apply(
        &[("x-gateway-identity", &tok)],
        "recording-service",
        GW_PUB,
        sr_servicetoken_now(),
    )
    .unwrap();
    assert_eq!(h["x-user-id"], "u-9");
}

fn sr_servicetoken_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
const GW_PRIV: &str = vectors::GW_PRIV;

#[test]
fn forged_or_misdirected_gateway_identity_is_refused() {
    let call = |tok: &str, pubkey: &str| {
        apply(
            &[("x-gateway-identity", tok), ("x-user-id", "attacker")],
            "recording-service",
            pubkey,
            T,
        )
        .map(|_| ())
        .unwrap_err()
    };
    assert_eq!(
        call(GATEWAY_TOKEN_FORGED, GW_PUB).status,
        403,
        "signed by a service key, not the gateway's"
    );
    assert_eq!(
        call(GATEWAY_TOKEN_OTHER_AUD, GW_PUB).status,
        403,
        "token for another service"
    );
    assert_eq!(call("garbage", GW_PUB).status, 403);
    assert_eq!(
        call(GATEWAY_TOKEN, AUTO_PUB).status,
        403,
        "verified against the wrong key"
    );
    assert_eq!(call(GATEWAY_TOKEN, "").status, 503, "no key: fail closed");
    let late = apply(
        &[("x-gateway-identity", GATEWAY_TOKEN)],
        "recording-service",
        GW_PUB,
        T + 61,
    )
    .unwrap_err();
    assert_eq!(late.status, 403, "expired");
    // L-6: Python's token is good for the one request it was made for, and a token that names
    // no request (an older gateway's) for none.
    for (m, p) in [("GET", RAW_PATH), ("POST", "/api/v1/recordings/a%20b/x"), ("POST", "/api/v1/recordings"), ("DELETE", "/")] {
        let e = apply_to(&[("x-gateway-identity", GATEWAY_TOKEN)], "recording-service", GW_PUB, m, p, T).unwrap_err();
        assert_eq!(e.status, 403, "{m} {p}");
    }
    assert!(apply_to(&[("x-gateway-identity", GATEWAY_TOKEN)], "recording-service", GW_PUB, "post", "/api/v1/recordings/a b", T).is_ok());
    assert_eq!(call(vectors::GATEWAY_TOKEN_UNBOUND, GW_PUB).status, 403, "not bound to a request");
}

#[test]
fn identity_headers_without_a_signature_are_dropped() {
    let h = apply(
        &[
            ("x-user-id", "attacker"),
            ("x-user-role", "superadmin"),
            ("host", "h"),
        ],
        "recording-service",
        GW_PUB,
        T,
    )
    .unwrap();
    assert!(h.get("x-user-id").is_none() && h.get("x-user-role").is_none());
    assert_eq!(h["host"], "h");
    assert!(
        apply(&[("x-user-id", "a")], "recording-service", "", T).is_ok(),
        "no token, no key: just stripped"
    );
}

#[test]
fn reads_need_a_user_or_a_named_signed_caller() {
    let k = keys();
    let r = |user, tok| reader::user_or_caller("inventory-service", ALLOWED, &k, &[], user, tok);
    assert_eq!(r(Some("u1"), None).unwrap(), "u1");
    assert_eq!(r(None, None).unwrap_err().status, 401);
    assert_eq!(r(Some(""), Some("")).unwrap_err().status, 401);
    assert_eq!(r(None, Some("garbage")).unwrap_err().status, 403);
    assert_eq!(
        reader::user_or_caller(
            "inventory-service",
            ALLOWED,
            &BTreeMap::new(),
            &[],
            None,
            Some(READ_TOKEN)
        )
        .unwrap_err()
        .status,
        503
    );
    assert_eq!(reader::read_audience("inventory-service"), READ);
}

#[test]
fn hs256_python_token_verifies() {
    let c = sr_servicetoken::verify(HS256_TOKEN, "terminal-service", "interop-secret");
    // Frozen at year 2100 + 60s: expired against the real clock only after that.
    assert!(c.is_ok(), "{c:?}");
    assert!(sr_servicetoken::verify(HS256_TOKEN, "terminal-service", "nope").is_err());
    assert!(sr_servicetoken::verify(HS256_TOKEN, "identity-service", "interop-secret").is_err());
}
