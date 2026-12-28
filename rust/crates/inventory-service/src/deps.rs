//! app/deps.py: the dependencies the routes hang on, run in FastAPI's order by the handlers.
//! Every header here is optional in the signature, so none of them can add a validation error:
//! each either passes or raises its own HTTPException.

use crate::fapi::{header_str, http, Res};
use crate::state::SERVICE;
use crate::Ctx;
use serde_json::{Map, Value};
use sr_servicetoken::signed::{CREDENTIAL_AUDIENCE, CREDENTIAL_SIGNERS};

/// `require_service_token`.
pub fn require_service_token(c: &Ctx) -> Res<()> {
    service_token_claims(c).map(|_| ())
}

/// `service_token_claims`: the verified claims of the caller's HS256 service token.
pub fn service_token_claims(c: &Ctx) -> Res<Map<String, Value>> {
    let tok = match header_str(&c.headers, "x-service-token") {
        Some(t) if !t.is_empty() => t,
        _ => return http(401, "missing X-Service-Token"),
    };
    match crate::pyjwt::decode(&tok, &c.s.cfg.service_jwt_secret, &["HS256"], Some(SERVICE)) {
        Ok(claims) => Ok(claims),
        Err(m) => http(401, format!("invalid service token: {m}")),
    }
}

/// `credential_caller(*allowed)`: an `X-Caller-Token` signed with the calling service's own key.
pub fn credential_caller(c: &Ctx, allowed: &[&str]) -> Res<Map<String, Value>> {
    let svcs: Vec<&str> = CREDENTIAL_SIGNERS
        .iter()
        .copied()
        .filter(|s| allowed.contains(s))
        .collect();
    let keys = c.s.cfg.public_keys(&svcs);
    if keys.is_empty() {
        return http(503, "credential caller keys are not configured");
    }
    let tok = match header_str(&c.headers, "x-caller-token") {
        Some(t) if !t.is_empty() => t,
        _ => return http(403, "missing X-Caller-Token"),
    };
    match sr_servicetoken::signed::verify_signed(&tok, &[CREDENTIAL_AUDIENCE], &keys, allowed) {
        Ok(claims) => Ok(claims),
        Err(e) => http(403, py_issuer_repr(&format!("caller not accepted: {e}"))),
    }
}

/// sr-servicetoken renders the refused issuer as JSON (`"x" may not call this route`); Python's
/// verify_signed uses repr (`'x' may not call this route`). Rewritten here until the shared crate
/// is fixed.
pub fn py_issuer_repr(msg: &str) -> String {
    const PRE: &str = "caller not accepted: ";
    const POST: &str = " may not call this route";
    if let Some(mid) = msg.strip_prefix(PRE).and_then(|m| m.strip_suffix(POST)) {
        if mid != "None" {
            if let Ok(v) = serde_json::from_str::<Value>(mid) {
                return format!("{PRE}{}{POST}", crate::pyval::py_repr(&v));
            }
        }
    }
    msg.to_string()
}

/// `user_or_caller("inventory-service", allowed, ..., extra)`: the gateway-signed user id, else a
/// named service proving itself. Returns the user id or `service:<name>`.
pub fn user_or_caller(c: &Ctx, allowed: &[&str], extra: &[&str]) -> Res<String> {
    let keys = c.s.cfg.public_keys(allowed);
    let uid = header_str(&c.headers, "x-user-id");
    let tok = header_str(&c.headers, "x-caller-token");
    sr_servicetoken::reader::user_or_caller(SERVICE, allowed, &keys, extra, uid.as_deref(), tok.as_deref())
        .map_err(|r| crate::fapi::Fail::Http(r.status, py_issuer_repr(&r.detail)))
}

pub const HOST_READERS: &[&str] = &[
    "posture-service",
    "terminal-service",
    "zabbix-integration-service",
    "identity-service",
];
pub const GROUP_READERS: &[&str] = &["posture-service", "identity-service"];

/// `host_reader`.
pub fn host_reader(c: &Ctx) -> Res<()> {
    user_or_caller(c, HOST_READERS, &[]).map(|_| ())
}
/// `group_reader`.
pub fn group_reader(c: &Ctx) -> Res<()> {
    user_or_caller(c, GROUP_READERS, &[]).map(|_| ())
}
/// `credential_list_reader`: automation-service also signs its credential calls with the credential audience.
pub fn credential_list_reader(c: &Ctx) -> Res<()> {
    user_or_caller(c, &["automation-service"], &[CREDENTIAL_AUDIENCE]).map(|_| ())
}

/// `current_user_id`.
pub fn current_user_id(c: &Ctx) -> Res<String> {
    match header_str(&c.headers, "x-user-id") {
        Some(u) if !u.is_empty() => Ok(u),
        _ => http(401, "missing X-User-Id"),
    }
}

/// `require_admin`: the (vouched) role must be admin or superadmin.
pub fn require_admin(c: &Ctx) -> Res<()> {
    let role = header_str(&c.headers, "x-user-role").unwrap_or_else(|| "user".into());
    if role == "admin" || role == "superadmin" {
        Ok(())
    } else {
        http(403, "admin role required")
    }
}

/// An optional identity header (`Header(default=None, alias=...)`).
pub fn hdr(c: &Ctx, name: &str) -> Option<String> {
    header_str(&c.headers, name)
}
