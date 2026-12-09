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
            Some(t) => {
                match sr_servicetoken::verify(&t, SERVICE, &self.c.s.cfg.service_jwt_secret) {
                    Ok(_) => Ok(()),
                    Err(_) => http(401, "invalid service token"),
                }
            }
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

    /// `get_user_role`: defaults to "user".
    pub fn role(&self) -> String {
        header_str(&self.c.headers, "x-user-role").unwrap_or_else(|| "user".into())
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
