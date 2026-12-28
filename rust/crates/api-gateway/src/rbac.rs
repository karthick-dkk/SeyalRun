//! Gateway RBAC: zero-trust, default-deny, data-driven (rbac.py). Role
//! permission documents come from identity-service (cached by the refresh loop);
//! the shared built-ins are the identity-down fallback. The decision logic is
//! `sr-rbaccore`.

use crate::state::App;
use serde_json::{json, Value};
use sr_rbaccore as core;
use std::sync::OnceLock;

/// Segments every authenticated caller may use.
const ALWAYS: [&str; 2] = ["auth", "notifications"];

fn builtin() -> &'static Value {
    static B: OnceLock<Value> = OnceLock::new();
    B.get_or_init(core::builtin_role_perms)
}

/// The doc for `role`: live cache first, built-in while cold, else Null (deny).
fn doc_for(app: &App, role: &str) -> Value {
    if let Ok(g) = app.role_perms.read() {
        if let Some(d) = g.get(role) {
            return d.clone();
        }
    }
    builtin().get(role).cloned().unwrap_or(Value::Null)
}

/// `Err(())` where Python would raise on a malformed permission document (-> 500).
fn role_allows(app: &App, role: &str, method: &str, seg: &str) -> Result<bool, ()> {
    core::role_allows(&doc_for(app, role), method, seg).map_err(|_| ())
}

pub fn set_role_perms(app: &App, perms: std::collections::HashMap<String, Value>) {
    if perms.is_empty() {
        return;
    }
    if let Ok(mut g) = app.role_perms.write() {
        *g = perms;
    }
}

pub fn primary_role(roles: &[String]) -> String {
    core::primary_role(roles)
}

fn any_role(
    app: &App,
    roles: &[String],
    f: impl Fn(&Value) -> Result<bool, String>,
) -> Result<bool, ()> {
    for r in roles {
        if f(&doc_for(app, r)).map_err(|_| ())? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn is_authorized(app: &App, roles: &[String], method: &str, path: &str) -> Result<bool, ()> {
    let seg = path.split('/').next().unwrap_or("");
    // MFA enrolment needs the "mfa" flag even though the rest of auth/* is open.
    if method == "POST" && (path == "auth/mfa/setup" || path == "auth/mfa/setup-email") {
        return any_role(app, roles, core::doc_can_mfa);
    }
    if ALWAYS.contains(&seg) {
        return Ok(true);
    }
    if method == "GET" && seg == "credentials" && path.ends_with("/reveal") {
        return any_role(app, roles, core::doc_can_reveal);
    }
    // Running a playbook and editing a template are both POST on job-templates.
    if method == "POST" && seg == "job-templates" && path.ends_with("/run") {
        for r in roles {
            if role_allows(app, r, "POST", "job-templates")? {
                return Ok(true);
            }
        }
        for r in roles {
            if role_allows(app, r, "POST", "playbook-run")? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    for r in roles {
        if role_allows(app, r, method, seg)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Nav area -> (method, path) it needs; same order as Python.
const NAV: [(&str, &str, &str); 29] = [
    ("dashboard", "GET", "metrics"),
    ("hosts", "GET", "hosts"),
    ("assets", "GET", "assets"),
    ("zones", "GET", "zones"),
    ("sessions", "GET", "ssh"),
    ("terminal", "GET", "ssh"),
    ("recordings", "GET", "recordings"),
    ("jobs", "GET", "job-runs"),
    ("admin.users", "GET", "users"),
    ("admin.roles", "GET", "roles"),
    ("admin.authorizations", "GET", "authorizations"),
    ("admin.credentials", "GET", "credentials"),
    ("admin.zones", "GET", "zones"),
    ("admin.security", "GET", "command-filters"),
    ("admin.automation", "POST", "job-templates"),
    ("admin.zabbix-integration", "GET", "trigger-bindings"),
    ("admin.integration", "GET", "settings"),
    ("admin.platform", "GET", "settings"),
    ("admin.health", "GET", "metrics"),
    ("admin.housekeeping", "GET", "housekeeping"),
    ("admin.log-backend", "GET", "log-backend"),
    ("admin.mail-settings", "GET", "settings"),
    ("security.mfa", "POST", "auth/mfa/setup"),
    ("admin.audit", "GET", "audit"),
    ("automation", "GET", "job-templates"),
    ("posture", "GET", "posture"),
    ("admin.posture", "POST", "posture"),
    ("changes", "GET", "changes"),
    ("changes.raise", "POST", "changes"),
];

pub fn nav_permissions(app: &App, roles: &[String]) -> Result<serde_json::Map<String, Value>, ()> {
    let mut perms = serde_json::Map::new();
    for (area, method, seg) in NAV.iter() {
        perms.insert(
            (*area).to_string(),
            Value::Bool(is_authorized(app, roles, method, seg)?),
        );
    }
    let get = |k: &str| perms.get(k).and_then(Value::as_bool).unwrap_or(false);
    let assets = get("hosts") && (get("assets") || is_authorized(app, roles, "POST", "hosts")?);
    perms.insert("assets".into(), json!(assets));
    Ok(perms)
}

/// VISIBILITY (host list), not the access gate.
pub fn sees_all_hosts(roles: &[String]) -> bool {
    roles
        .iter()
        .any(|r| r == "superadmin" || r == "admin" || r == "support")
}

/// Role forwarded to upstream services (see rbac.py::downstream_role).
pub fn downstream_role(roles: &[String], method: &str, seg: &str) -> String {
    if roles.iter().any(|r| r == "superadmin") {
        return "superadmin".into();
    }
    if roles.iter().any(|r| r == "admin") {
        return "admin".into();
    }
    // The always-allowed segments never elevate: every signed-in caller may write there, so
    // no role decided anything and there is nothing to vouch for (4.2 security review L-4).
    if seg == "ssh" || ALWAYS.contains(&seg) {
        return primary_role(roles);
    }
    if method != "GET" {
        return "admin".into();
    }
    primary_role(roles)
}

#[cfg(test)]
mod downstream_role_tests {
    use super::*;

    fn r(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// 4.2 security review L-4, the same table as core/tests/test_security_review_round3_gateway.py.
    #[test]
    fn always_allowed_segments_never_vouch_admin() {
        for seg in ["auth", "notifications", "ssh"] {
            for method in ["POST", "PUT", "PATCH", "DELETE", "GET"] {
                for roles in [r(&["user"]), r(&["support"]), r(&["operator"]), r(&["user", "support"])] {
                    let got = downstream_role(&roles, method, seg);
                    assert_ne!(got, "admin", "{method} {seg} {roles:?}");
                    assert_eq!(got, primary_role(&roles), "{method} {seg} {roles:?}");
                }
            }
        }
        // real admins are still admins there
        assert_eq!(downstream_role(&r(&["admin"]), "POST", "notifications"), "admin");
        assert_eq!(downstream_role(&r(&["user", "superadmin"]), "POST", "auth"), "superadmin");
        // an authorized write elsewhere is still vouched for, and a read keeps the real role
        assert_eq!(downstream_role(&r(&["support"]), "POST", "hosts"), "admin");
        assert_eq!(downstream_role(&r(&["support"]), "GET", "hosts"), "support");
    }
}
