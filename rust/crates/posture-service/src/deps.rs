//! Request identity (app/deps.py): the service token, then the gateway-signed user headers.
//! A missing token or user is a plain 401 here (the headers default to "" in Python), and a
//! dependency's HTTPException ends the request before body/query validation errors are reported.

use crate::fapi::{header_str, http, Res};
use crate::state::SERVICE;
use crate::Ctx;

pub const SEE_ALL_HOSTS: [&str; 3] = ["superadmin", "admin", "support"];
pub const ADMIN_ROLES: [&str; 2] = ["superadmin", "admin"];

#[derive(Clone, Debug)]
pub struct Caller {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub real_role: String,
    pub kiosk_host_id: Option<String>,
    pub ip: String,
}

impl Caller {
    pub fn is_admin(&self) -> bool {
        ADMIN_ROLES.contains(&self.real_role.as_str())
    }
    pub fn sees_all_hosts(&self) -> bool {
        self.kiosk_host_id.is_none() && SEE_ALL_HOSTS.contains(&self.real_role.as_str())
    }
}

/// `require_service_token`.
pub fn service_token(c: &Ctx) -> Res<()> {
    match header_str(&c.headers, "x-service-token") {
        None => http(401, "missing X-Service-Token"),
        Some(t) if t.is_empty() => http(401, "missing X-Service-Token"),
        Some(t) => match sr_servicetoken::verify(&t, SERVICE, &c.s.cfg.service_jwt_secret) {
            Ok(_) => Ok(()),
            Err(_) => http(401, "invalid service token"),
        },
    }
}

/// `get_caller`.
pub fn caller(c: &Ctx) -> Res<Caller> {
    service_token(c)?;
    let h = |n: &str| header_str(&c.headers, n).unwrap_or_default();
    let uid = h("x-user-id");
    if uid.is_empty() {
        return http(401, "missing X-User-Id");
    }
    let role = h("x-user-role");
    let real = h("x-user-real-role");
    Ok(Caller {
        user_id: uid,
        username: h("x-user-name"),
        real_role: if real.is_empty() { role.clone() } else { real },
        role,
        kiosk_host_id: Some(h("x-kiosk-host-id")).filter(|s| !s.is_empty()),
        ip: {
            let r = h("x-real-ip");
            if r.is_empty() {
                c.peer.clone().unwrap_or_default()
            } else {
                r
            }
        },
    })
}

/// `require_admin`: the REAL role, never the vouched one.
pub fn admin(c: &Ctx) -> Res<Caller> {
    let k = caller(c)?;
    if !k.is_admin() {
        return http(403, "admin role required");
    }
    Ok(k)
}

/// `require_fleet_admin`.
pub fn fleet_admin(c: &Ctx) -> Res<Caller> {
    let k = admin(c)?;
    if k.kiosk_host_id.is_some() {
        return http(403, "a kiosk session is limited to its own host");
    }
    Ok(k)
}
