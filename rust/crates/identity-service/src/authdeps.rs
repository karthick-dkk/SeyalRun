//! FastAPI dependencies from identity-service/app/deps.py.

use crate::{fapi::http, fapi::Res, Req, S};

/// PyJWT's wording for the failures jsonwebtoken reports (the 401 body carries it).
fn pyjwt_message(rust: &str) -> String {
    let l = rust.to_ascii_lowercase();
    if l.contains("invalidsignature") || l.contains("invalid signature") {
        "Signature verification failed".into()
    } else if l.contains("expired") {
        "Signature has expired".into()
    } else if l.contains("invalidaudience") || l.contains("invalid audience") {
        "Audience doesn't match".into()
    } else if l.contains("missing required claim") {
        let claim = rust.rsplit(':').next().unwrap_or("").trim().to_string();
        format!("Token is missing the \"{claim}\" claim")
    } else if l.contains("invalidtoken") || l.contains("invalid token") {
        "Not enough segments".into()
    } else {
        rust.to_string()
    }
}

/// `require_service_token`: every request must carry the gateway-minted HS256 token.
pub fn require_service_token(s: &S, r: &Req) -> Res<()> {
    let tok = r.header("x-service-token").filter(|t| !t.is_empty());
    let Some(tok) = tok else {
        return http(401, "missing X-Service-Token");
    };
    match sr_servicetoken::verify(&tok, crate::SERVICE, &s.cfg.service_jwt_secret) {
        Ok(_) => Ok(()),
        Err(e) => http(401, format!("invalid service token: {}", pyjwt_message(&e.0))),
    }
}

/// The services that talk to the Zabbix API with the token saved in the UI.
pub const ZABBIX_SETTINGS_CALLERS: &[&str] = &["api-gateway", "inventory-service", "zabbix-integration-service"];

/// `zabbix_settings_caller`: the route returns the live Zabbix API token, so the caller signs with
/// its own Ed25519 key; neither the shared service token nor a user identity is enough.
pub fn zabbix_settings_caller(s: &S, r: &Req) -> Res<()> {
    let keys = &s.cfg.zabbix_settings_keys;
    if keys.is_empty() {
        return http(503, "caller keys are not configured");
    }
    let Some(tok) = r.header("x-caller-token").filter(|t| !t.is_empty()) else {
        return http(403, "missing X-Caller-Token");
    };
    let aud = sr_servicetoken::reader::read_audience(crate::SERVICE);
    match sr_servicetoken::signed::verify_signed(&tok, &[aud.as_str()], keys, ZABBIX_SETTINGS_CALLERS) {
        Ok(_) => Ok(()),
        Err(e) => http(403, format!("caller not accepted: {}", py_issuer_repr(&e.to_string()))),
    }
}

/// The shared crate renders a refused issuer as JSON (`"x" may not call this route`), Python as repr.
fn py_issuer_repr(msg: &str) -> String {
    const POST: &str = " may not call this route";
    match msg.strip_suffix(POST).and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok()) {
        Some(v) => format!("{}{POST}", crate::pyval::py_repr(&v)),
        None => msg.to_string(),
    }
}

/// `current_user_id`: X-User-Id (set only from a verified gateway identity).
pub fn current_user_id(r: &Req) -> Res<String> {
    match r.header("x-user-id").filter(|v| !v.is_empty()) {
        Some(v) => Ok(v),
        None => http(401, "missing X-User-Id"),
    }
}

/// X-User-Role, default "user".
pub fn role(r: &Req) -> String {
    r.header("x-user-role").unwrap_or_else(|| "user".into())
}

pub fn require_admin(r: &Req) -> Res<()> {
    let role = role(r);
    if role == "admin" || role == "superadmin" {
        Ok(())
    } else {
        http(403, "admin role required")
    }
}

pub fn require_superadmin(r: &Req) -> Res<()> {
    if role(r) == "superadmin" {
        Ok(())
    } else {
        http(403, "superadmin role required")
    }
}
