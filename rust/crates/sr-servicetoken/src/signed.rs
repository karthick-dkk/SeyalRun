//! Port of `core/libs/servicetoken/signed.py`: per-service Ed25519 caller
//! tokens (JWT, alg EdDSA). Keys are single-line base64 of DER (PKCS#8 private,
//! SubjectPublicKeyInfo public) in `<PREFIX>_SIGNING_KEY` / `<PREFIX>_SIGNING_PUB`.
//!
//! Verification follows PyJWT 2.x as used by `verify_signed`: the claimed `iss`
//! only selects the public key; the signature must verify under that key;
//! `exp`, `iat`, `iss`, `aud` are required; no leeway; `exp <= now` is expired;
//! `iat > now` and `nbf > now` are not yet valid; `sub`/`jti` must be strings.
//! Deliberately stricter than PyJWT in two places: the token must have exactly
//! three dot-separated segments, and an `iss` that is not a string is refused
//! (PyJWT raises TypeError there).

use crate::{now, ServiceTokenError};
use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const CREDENTIAL_AUDIENCE: &str = "inventory-service/credential-secret";
pub const AUTOMATION_INTERNAL_AUDIENCE: &str = "automation-service/internal";
pub const HEADER: &str = "X-Caller-Token";
pub const DEFAULT_TTL_SECONDS: u64 = 60;

/// Every service that signs: name -> env prefix (`<PREFIX>_SIGNING_KEY` / `_PUB`).
pub const SIGNERS: &[(&str, &str)] = &[
    ("automation-service", "AUTOMATION"),
    ("terminal-service", "TERMINAL"),
    ("identity-service", "IDENTITY"),
    ("inventory-service", "INVENTORY"),
    ("zabbix-integration-service", "ZABBIX"),
    ("posture-service", "POSTURE"),
    ("api-gateway", "GATEWAY"),
];
pub const CREDENTIAL_SIGNERS: &[&str] = &["automation-service", "terminal-service"];

pub fn signer_prefix(service: &str) -> Option<&'static str> {
    SIGNERS.iter().find(|(n, _)| *n == service).map(|(_, p)| *p)
}

fn err<T: Into<String>>(m: T) -> ServiceTokenError {
    ServiceTokenError(m.into())
}

fn url_engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
}

/// Python's `base64.b64decode(value)` (validate=False): characters outside the
/// alphabet are discarded, then it must decode.
fn b64_lenient(value: &str) -> Result<Vec<u8>, ServiceTokenError> {
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    let eng = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
            .with_decode_allow_trailing_bits(true),
    );
    eng.decode(cleaned.as_bytes())
        .map_err(|e| err(format!("bad base64 key: {e}")))
}

pub fn private_key(value: &str) -> Result<SigningKey, ServiceTokenError> {
    SigningKey::from_pkcs8_der(&b64_lenient(value)?).map_err(|_| err("signing key is not Ed25519"))
}

pub fn public_key(value: &str) -> Result<VerifyingKey, ServiceTokenError> {
    VerifyingKey::from_public_key_der(&b64_lenient(value)?)
        .map_err(|_| err("verify key is not Ed25519"))
}

// ---- JSON as Python's json.dumps(separators=(",", ":")) would write it ----

fn dumps_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
        }
    }
    out.push('"');
}

fn dumps(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => dumps_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                dumps(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                dumps_str(k, out);
                out.push(':');
                dumps(x, out);
            }
            out.push('}');
        }
    }
}

/// Mint at an explicit time (tests, vectors). Payload key order is the one PyJWT
/// writes: extra claims first, then iss, aud, iat, exp, sub (a re-set key keeps its place).
pub fn mint_signed_at(
    issuer: &str,
    audience: &str,
    private_key_b64: &str,
    subject: Option<&str>,
    ttl_seconds: u64,
    claims: &[(&str, Value)],
    now_secs: u64,
) -> Result<String, ServiceTokenError> {
    if private_key_b64.is_empty() {
        return Err(err(format!("{issuer} has no signing key")));
    }
    let key = private_key(private_key_b64)?;
    let mut payload: Vec<(String, Value)> = Vec::new();
    let mut set = |k: &str, v: Value| match payload.iter_mut().find(|(n, _)| n == k) {
        Some(slot) => slot.1 = v,
        None => payload.push((k.to_string(), v)),
    };
    for (k, v) in claims {
        set(k, v.clone());
    }
    set("iss", issuer.into());
    set("aud", audience.into());
    set("iat", now_secs.into());
    set("exp", (now_secs + ttl_seconds).into());
    if let Some(s) = subject.filter(|s| !s.is_empty()) {
        set("sub", s.into());
    }
    let mut body = String::from("{");
    for (i, (k, v)) in payload.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        dumps_str(k, &mut body);
        body.push(':');
        dumps(v, &mut body);
    }
    body.push('}');
    let eng = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signing_input = format!(
        "{}.{}",
        eng.encode(r#"{"alg":"EdDSA","typ":"JWT"}"#),
        eng.encode(body.as_bytes())
    );
    let sig = key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", eng.encode(sig.to_bytes())))
}

pub fn mint_signed(
    issuer: &str,
    audience: &str,
    private_key_b64: &str,
    subject: Option<&str>,
    claims: &[(&str, Value)],
) -> Result<String, ServiceTokenError> {
    mint_signed_at(
        issuer,
        audience,
        private_key_b64,
        subject,
        DEFAULT_TTL_SECONDS,
        claims,
        now(),
    )
}

/// `(X-Caller-Token, token)`, or None when this service has no key (the callee
/// then refuses with 403, which callers already treat as a failed call).
pub fn caller_header(
    issuer: &str,
    audience: &str,
    private_key_b64: &str,
    subject: Option<&str>,
) -> Result<Option<(&'static str, String)>, ServiceTokenError> {
    if private_key_b64.is_empty() {
        return Ok(None);
    }
    Ok(Some((
        HEADER,
        mint_signed(issuer, audience, private_key_b64, subject, &[])?,
    )))
}

/// Configured `<PREFIX>_SIGNING_PUB` values (non-empty) for `services`, from the environment.
pub fn public_keys_from_env(services: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for svc in services {
        if let Some(p) = signer_prefix(svc) {
            if let Ok(v) = std::env::var(format!("{p}_SIGNING_PUB")) {
                if !v.is_empty() {
                    out.insert((*svc).to_string(), v);
                }
            }
        }
    }
    out
}

/// This service's own `<PREFIX>_SIGNING_KEY` from the environment ("" when unset).
pub fn private_key_from_env(service: &str) -> String {
    signer_prefix(service)
        .and_then(|p| std::env::var(format!("{p}_SIGNING_KEY")).ok())
        .unwrap_or_default()
}

/// Python `int(x)` for a JWT numeric claim.
fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| {
            if let Some(u) = n.as_u64() {
                Some(u.min(i64::MAX as u64) as i64)
            } else {
                n.as_f64()
                    .filter(|f| f.is_finite() && f.abs() < 9.0e18)
                    .map(|f| f.trunc() as i64)
            }
        }),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn decode_segment_json(seg: &str) -> Result<Map<String, Value>, ServiceTokenError> {
    let bytes = url_engine()
        .decode(seg.as_bytes())
        .map_err(|_| err("malformed caller token"))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(err("malformed caller token")),
    }
}

/// Claims of a token signed by one of `allowed` with ITS OWN key.
pub fn verify_signed_at(
    token: &str,
    audiences: &[&str],
    public_keys: &BTreeMap<String, String>,
    allowed: &[&str],
    now_secs: u64,
) -> Result<Map<String, Value>, ServiceTokenError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(err("malformed caller token"));
    }
    let header = decode_segment_json(parts[0])?;
    let claims = decode_segment_json(parts[1])?;
    let claimed = match claims.get("iss") {
        Some(Value::String(s)) if allowed.contains(&s.as_str()) => s.clone(),
        other => {
            let shown = other
                .map(|v| v.to_string())
                .unwrap_or_else(|| "None".into());
            return Err(err(format!("{shown} may not call this route")));
        }
    };
    let pub_b64 = public_keys
        .get(&claimed)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| err(format!("no verify key for {claimed}")))?;
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        return Err(err("The specified alg value is not allowed"));
    }
    let key = public_key(pub_b64)?;
    let sig_bytes = url_engine()
        .decode(parts[2].as_bytes())
        .map_err(|_| err("Signature verification failed"))?;
    let sig =
        Signature::from_slice(&sig_bytes).map_err(|_| err("Signature verification failed"))?;
    let signing_input = &token[..parts[0].len() + 1 + parts[1].len()];
    key.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| err("Signature verification failed"))?;

    for req in ["exp", "iat", "iss", "aud"] {
        if !claims.contains_key(req) {
            return Err(err(format!("Token is missing the \"{req}\" claim")));
        }
    }
    let now_i = now_secs as i64;
    let iat =
        py_int(&claims["iat"]).ok_or_else(|| err("Issued At claim (iat) must be an integer."))?;
    if iat > now_i {
        return Err(err("The token is not yet valid (iat)"));
    }
    if let Some(nbf) = claims.get("nbf") {
        let nbf = py_int(nbf).ok_or_else(|| err("Not Before claim (nbf) must be an integer."))?;
        if nbf > now_i {
            return Err(err("The token is not yet valid (nbf)"));
        }
    }
    let exp = py_int(&claims["exp"])
        .ok_or_else(|| err("Expiration Time claim (exp) must be an integer."))?;
    if exp <= now_i {
        return Err(err("Signature has expired"));
    }
    if claims["iss"].as_str() != Some(claimed.as_str()) {
        return Err(err("Invalid issuer"));
    }
    let aud_ok = match &claims["aud"] {
        Value::String(a) => audiences.contains(&a.as_str()),
        Value::Array(a) => a
            .iter()
            .any(|x| x.as_str().is_some_and(|s| audiences.contains(&s))),
        _ => return Err(err("Invalid claim format in token")),
    };
    if !aud_ok {
        return Err(err("Audience doesn't match"));
    }
    for k in ["sub", "jti"] {
        if let Some(v) = claims.get(k) {
            if !v.is_string() {
                return Err(err(format!("{k} must be a string")));
            }
        }
    }
    Ok(claims)
}

pub fn verify_signed(
    token: &str,
    audiences: &[&str],
    public_keys: &BTreeMap<String, String>,
    allowed: &[&str],
) -> Result<Map<String, Value>, ServiceTokenError> {
    verify_signed_at(token, audiences, public_keys, allowed, now())
}
