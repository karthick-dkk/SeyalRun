//! FastAPI's dependency chain (app/deps.py), in the order FastAPI runs it: a missing header
//! is a validation error that is collected (the dependency is skipped), while a dependency
//! that raises HTTPException ends the request on the spot, dropping what was collected.

use crate::fapi::{header_str, http, missing_header, Fail, Res, VErr};
use crate::state::SERVICE;
use crate::Ctx;

pub struct Deps<'a> {
    pub c: &'a Ctx,
    pub errs: Vec<VErr>,
}

impl<'a> Deps<'a> {
    pub fn new(c: &'a Ctx) -> Self {
        Deps { c, errs: vec![] }
    }

    /// `require_service_token`: `X-Service-Token` is a required header.
    pub fn service_token(&mut self) -> Res<()> {
        match header_str(&self.c.headers, "x-service-token") {
            None => {
                self.errs.push(missing_header("X-Service-Token"));
                Ok(())
            }
            Some(t) => match sr_servicetoken::verify(&t, SERVICE, &self.c.s.cfg.service_jwt_secret) {
                Ok(_) => Ok(()),
                Err(_) => http(401, "invalid service token"),
            },
        }
    }

    /// `require_user`: a person must be behind the call (X-User-Id survives only when signed).
    pub fn require_user(&mut self) -> Res<()> {
        match header_str(&self.c.headers, "x-user-id") {
            Some(u) if !u.is_empty() => Ok(()),
            _ => http(401, "a signed-in user is required"),
        }
    }

    /// `get_user_id`: `X-User-Id` is a required header here.
    pub fn user_id(&mut self) -> String {
        match header_str(&self.c.headers, "x-user-id") {
            Some(u) => u,
            None => {
                self.errs.push(missing_header("X-User-Id"));
                String::new()
            }
        }
    }

    /// `get_user_name`: display name for audit rows only; defaults to "".
    pub fn user_name(&self) -> String {
        header_str(&self.c.headers, "x-user-name").unwrap_or_default()
    }

    /// `get_user_role`: defaults to "user".
    pub fn role(&self) -> String {
        header_str(&self.c.headers, "x-user-role").unwrap_or_else(|| "user".into())
    }

    /// `get_user_real_role`: defaults to "user".
    pub fn real_role(&self) -> String {
        header_str(&self.c.headers, "x-user-real-role").unwrap_or_else(|| "user".into())
    }

    /// `template_reader` (`user_or_caller`): a user, or zabbix / inventory signing with their own key.
    pub fn template_reader(&mut self) -> Res<String> {
        let allowed = ["zabbix-integration-service", "inventory-service"];
        let keys: std::collections::BTreeMap<String, String> = self
            .c
            .s
            .cfg
            .caller_pubs
            .iter()
            .filter(|(k, _)| allowed.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let uid = header_str(&self.c.headers, "x-user-id");
        let tok = header_str(&self.c.headers, "x-caller-token");
        sr_servicetoken::reader::user_or_caller(
            SERVICE,
            &allowed,
            &keys,
            &[],
            uid.as_deref(),
            tok.as_deref(),
        )
        .map_err(|r| Fail::Http(r.status, py_issuer_repr(&r.detail)))
    }

    /// `internal_caller(*allowed)`: an X-Caller-Token signed with the calling service's OWN key.
    /// 503 without a verify key for any allowed caller, 403 for a missing/forged token or a
    /// service not on the route's list.
    pub fn internal_caller(&mut self, allowed: &[&str]) -> Res<()> {
        let keys: std::collections::BTreeMap<String, String> = self
            .c
            .s
            .cfg
            .caller_pubs
            .iter()
            .filter(|(k, _)| allowed.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if keys.is_empty() {
            return http(503, "internal caller keys are not configured");
        }
        let tok = match header_str(&self.c.headers, "x-caller-token") {
            Some(t) if !t.is_empty() => t,
            _ => return http(403, "missing X-Caller-Token"),
        };
        match sr_servicetoken::signed::verify_signed(
            &tok,
            &[sr_servicetoken::signed::AUTOMATION_INTERNAL_AUDIENCE],
            &keys,
            allowed,
        ) {
            Ok(_) => Ok(()),
            Err(e) => http(403, py_issuer_repr(&format!("caller not accepted: {e}"))),
        }
    }

    /// All collected validation errors become one 422.
    pub fn finish(self) -> Res<()> {
        if self.errs.is_empty() {
            Ok(())
        } else {
            Err(Fail::Validation(self.errs))
        }
    }
}

/// sr-servicetoken renders the refused issuer as JSON (`"x" may not call this route`); Python's
/// verify_signed uses repr (`'x' may not call this route`). Rewritten here until the shared crate
/// is fixed.
fn py_issuer_repr(msg: &str) -> String {
    const PRE: &str = "caller not accepted: ";
    const POST: &str = " may not call this route";
    if let Some(mid) = msg.strip_prefix(PRE).and_then(|m| m.strip_suffix(POST)) {
        if mid != "None" {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(mid) {
                return format!("{PRE}{}{POST}", crate::pyval::py_repr(&v));
            }
        }
    }
    msg.to_string()
}
