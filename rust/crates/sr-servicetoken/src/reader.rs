//! Port of `core/libs/servicetoken/reader.py`: reads that need a user, or a
//! named service proving itself with its own Ed25519 key (audience `<callee>/read`).

use crate::signed::{caller_header, verify_signed};
use crate::{Refusal, ServiceTokenError};
use std::collections::BTreeMap;

pub fn read_audience(service: &str) -> String {
    format!("{service}/read")
}

/// `(X-Caller-Token, token)` for a read of `callee`'s routes; None without a key.
pub fn read_header(
    issuer: &str,
    callee: &str,
    private_key_b64: &str,
    subject: Option<&str>,
) -> Result<Option<(&'static str, String)>, ServiceTokenError> {
    caller_header(issuer, &read_audience(callee), private_key_b64, subject)
}

/// `X-User-Id` (already rebuilt from a gateway signature), else an `X-Caller-Token`
/// from one of `allowed`. 401 with neither, 403 for a token that does not verify,
/// 503 when no caller verify key is configured. Returns the user id or `service:<name>`.
/// `keys` = the configured public keys of `allowed` (signed::public_keys_from_env).
pub fn user_or_caller(
    service: &str,
    allowed: &[&str],
    keys: &BTreeMap<String, String>,
    extra_audiences: &[&str],
    x_user_id: Option<&str>,
    x_caller_token: Option<&str>,
) -> Result<String, Refusal> {
    if let Some(u) = x_user_id.filter(|u| !u.is_empty()) {
        return Ok(u.to_string());
    }
    let Some(tok) = x_caller_token.filter(|t| !t.is_empty()) else {
        return Err(Refusal::new(401, "a signed-in user is required"));
    };
    if keys.is_empty() {
        return Err(Refusal::new(503, "caller keys are not configured"));
    }
    let own = read_audience(service);
    let mut auds: Vec<&str> = vec![own.as_str()];
    auds.extend_from_slice(extra_audiences);
    match verify_signed(tok, &auds, keys, allowed) {
        Ok(c) => Ok(format!("service:{}", c["iss"].as_str().unwrap_or_default())),
        Err(e) => Err(Refusal::new(403, format!("caller not accepted: {e}"))),
    }
}
