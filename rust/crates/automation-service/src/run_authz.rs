//! app/_run_authz.py: may this person run a template on these hosts, with these credentials?
//!
//! A template run reaches hosts with a credential, exactly like a terminal session, so it is
//! held to the same rule as terminal-service's session creation (4.2 security review H-2):
//! every target host must be in identity-service's STRICT authorized host ids for the caller,
//! and a credential the CALLER chose (`credential_mode` "all" or "per_host") must be among the
//! credentials granted for that host. A caller whose REAL role (X-User-Real-Role, never the
//! write-vouched X-User-Role) is admin or superadmin keeps what they had before: no check.
//! If identity-service cannot be asked, the run is refused (503).

use crate::fapi::{http, Res};
use crate::pyval::{py_str, truthy};
use crate::state::S;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const UNCHECKED: &str = "host authorization could not be checked";

pub fn is_admin(real_role: Option<&str>) -> bool {
    matches!(real_role, Some("admin") | Some("superadmin"))
}

/// (host id, credential id) for every credential the CALLER chose.
pub fn caller_pairs(
    targets: &[String],
    mode: Option<&str>,
    credential_id: Option<&Value>,
    host_credentials: Option<&Value>,
) -> Vec<(String, String)> {
    match mode {
        Some("all") => match credential_id.filter(|c| truthy(c)) {
            Some(c) => targets.iter().map(|h| (h.clone(), py_str(c))).collect(),
            None => vec![],
        },
        Some("per_host") => match host_credentials {
            Some(Value::Object(m)) => {
                // Sorted by host: which refusal comes first must not depend on JSON key order.
                let mut v: Vec<(String, String)> =
                    m.iter().filter(|(_, c)| truthy(c)).map(|(h, c)| (h.clone(), py_str(c))).collect();
                v.sort();
                v
            }
            _ => vec![],
        },
        _ => vec![],
    }
}

/// The first target the caller holds no grant for, as terminal-service words it.
pub fn host_refusal(targets: &[String], allowed: &HashSet<String>) -> Option<String> {
    targets
        .iter()
        .find(|h| !allowed.contains(*h))
        .map(|h| format!("not authorized for host {h}"))
}

/// The credentials a resolve answer grants: credential_ids, else the single one.
pub fn granted_credentials(resolve: &Value) -> Result<Vec<String>, ()> {
    let Value::Object(m) = resolve else {
        return Err(());
    };
    if let Some(ids) = m.get("credential_ids").filter(|v| truthy(v)) {
        let Value::Array(a) = ids else {
            return Err(());
        };
        return Ok(a.iter().map(py_str).collect());
    }
    Ok(m.get("credential_id").filter(|v| truthy(v)).map(py_str).into_iter().collect())
}

pub fn credential_refusal(host_id: &str, credential_id: &str, granted: &[String]) -> Option<String> {
    if granted.iter().any(|g| g == credential_id) {
        None
    } else {
        Some(format!("credential not authorized for host {host_id}"))
    }
}

async fn ask(s: &S, path: &str, query: &[(&str, &str)]) -> Result<Value, ()> {
    let r = s
        .http
        .get(format!("{}{path}", s.cfg.identity_service_url))
        .query(query)
        .header("X-Service-Token", s.token("identity-service"))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| ())?;
    if r.status() != 200 {
        return Err(());
    }
    let b = r.bytes().await.map_err(|_| ())?;
    match crate::pyval::loads(&b) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(()),
    }
}

/// Ok(None) = the run may be created; Ok(Some(detail)) = 403; Err = could not be checked.
async fn decide(
    s: &S,
    user_id: &str,
    targets: &[String],
    pairs: &[(String, String)],
) -> Result<Option<String>, ()> {
    if !targets.is_empty() {
        let body = ask(s, "/api/v1/internal/authz/host-ids", &[("user_id", user_id), ("strict", "true")]).await?;
        let allowed: HashSet<String> = match body.get("host_ids").filter(|v| truthy(v)) {
            None => HashSet::new(),
            Some(Value::Array(a)) => a.iter().map(py_str).collect(),
            Some(_) => return Err(()),
        };
        if let Some(refused) = host_refusal(targets, &allowed) {
            return Ok(Some(refused));
        }
    }
    let mut granted: HashMap<String, Vec<String>> = HashMap::new();
    for (host_id, cred) in pairs {
        if !granted.contains_key(host_id) {
            let body = ask(s, "/api/v1/internal/authz/resolve", &[("user_id", user_id), ("host_id", host_id)]).await?;
            granted.insert(host_id.clone(), granted_credentials(&body)?);
        }
        if let Some(refused) = credential_refusal(host_id, cred, &granted[host_id]) {
            return Ok(Some(refused));
        }
    }
    Ok(None)
}

/// `authorize_run`: 403 not authorized, 503 could not be checked, Ok when the run may be created.
pub async fn authorize_run(
    s: &S,
    real_role: Option<&str>,
    user_id: &str,
    target_host_ids: &[Value],
    mode: Option<&str>,
    credential_id: Option<&Value>,
    host_credentials: Option<&Value>,
) -> Res<()> {
    if is_admin(real_role) {
        return Ok(());
    }
    let targets: Vec<String> = target_host_ids.iter().map(py_str).collect();
    let pairs = caller_pairs(&targets, mode, credential_id, host_credentials);
    if targets.is_empty() && pairs.is_empty() {
        return Ok(());
    }
    match decide(s, user_id, &targets, &pairs).await {
        Ok(None) => Ok(()),
        Ok(Some(detail)) => http(403, detail),
        Err(()) => http(503, UNCHECKED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// The same table as core/services/automation-service/tests/test_security_review_h2_h3.py.
    #[test]
    fn decision_table_matches_python() {
        let cases: Value = serde_json::from_str(include_str!("../tests/run_authz_cases.json")).unwrap();
        let mut n = 0;
        for c in cases["pairs"].as_array().unwrap() {
            let targets: Vec<String> = c["targets"].as_array().unwrap().iter().map(py_str).collect();
            let got = caller_pairs(&targets, c["mode"].as_str(), c.get("credential_id"), c.get("host_credentials"));
            let want: Vec<(String, String)> = c["want"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (py_str(&p[0]), py_str(&p[1])))
                .collect();
            assert_eq!(got, want, "{c}");
            n += 1;
        }
        for c in cases["hosts"].as_array().unwrap() {
            let targets: Vec<String> = c["targets"].as_array().unwrap().iter().map(py_str).collect();
            let allowed: HashSet<String> = c["allowed"].as_array().unwrap().iter().map(py_str).collect();
            assert_eq!(host_refusal(&targets, &allowed), c["want"].as_str().map(str::to_string), "{c}");
            n += 1;
        }
        for c in cases["granted"].as_array().unwrap() {
            let got = granted_credentials(&c["resolve"]).ok();
            let want: Option<Vec<String>> = c["want"].as_array().map(|a| a.iter().map(py_str).collect());
            assert_eq!(got, want, "{c}");
            n += 1;
        }
        for c in cases["roles"].as_array().unwrap() {
            assert_eq!(is_admin(c["role"].as_str()), c["admin"].as_bool().unwrap(), "{c}");
            n += 1;
        }
        assert!(n >= 20, "{n}");
    }

    #[test]
    fn credential_must_be_granted_for_that_host() {
        assert_eq!(credential_refusal("h1", "c1", &s(&["c0", "c1"])), None);
        assert_eq!(
            credential_refusal("h1", "c9", &s(&["c0", "c1"])).as_deref(),
            Some("credential not authorized for host h1")
        );
        assert_eq!(
            credential_refusal("h1", "c1", &[]).as_deref(),
            Some("credential not authorized for host h1")
        );
        let _ = json!(null);
    }

    /// Wiring: both user-driven entry points ask before a run row exists, with the REAL role.
    #[test]
    fn run_and_rerun_authorize_before_creating_the_run() {
        for (file, src) in [
            ("templates.rs", include_str!("api/templates.rs")),
            ("runs.rs", include_str!("api/runs.rs")),
        ] {
            let at = src.find("authorize_run(").unwrap_or_else(|| panic!("{file}: no authorize_run"));
            let insert = src[at..].find("models::insert_run(").unwrap_or_else(|| panic!("{file}: order"));
            assert!(insert > 0);
            assert!(src[at..at + 400].contains("x-user-real-role"), "{file}: real role");
        }
    }
}
