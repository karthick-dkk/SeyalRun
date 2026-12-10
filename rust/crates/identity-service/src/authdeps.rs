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
