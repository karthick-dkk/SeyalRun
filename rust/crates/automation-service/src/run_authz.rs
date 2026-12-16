//! app/_run_authz.py: may this person run a template on these hosts, with these credentials?
//!
//! A template run reaches hosts with a credential, exactly like a terminal session, so it is
//! held to the same rule as terminal-service's session creation (4.2 security review H-2):
//! every target host must be in identity-service's STRICT authorized host ids for the caller,
//! and every credential the run will use on a host must be among the credentials granted for
//! that host: the one the caller chose (`credential_mode` "all" or "per_host"), the template's
//! pinned credential in "default" mode, and the ones its params name (`sudo_credential_id`,
//! `subject_credential_id`). Not covered: a host's own linked credential (the executor's
//! fallback). A person whose REAL role is admin or superadmin is not checked.
//! Applied to run_template and rerun (for a chain, every step template's hosts and credentials
//! too, and again by the chain executor before each step), and to a schedule: its author when
//! it is saved, everyone on record each time it fires (`authorize_people`).
//! If identity-service cannot be asked, the run is refused (503).

use crate::fapi::{http, Res};
use crate::pyval::{py_str, truthy};
use crate::state::S;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const UNCHECKED: &str = "host authorization could not be checked";
pub const NOBODY: &str = "nobody is on record for this run, so its host authorization cannot be checked";
/// Params that name a credential the run uses besides its login.
pub const CREDENTIAL_PARAMS: [&str; 3] = ["sudo_credential_id", "subject_credential_id", "subject_cred_id"];

/// One host set a run reaches, with how its credentials are chosen (the run itself, or one
/// step of a chain).
#[derive(Clone, Debug, Default)]
pub struct Leg {
    pub target_host_ids: Vec<Value>,
    pub mode: Option<String>,
    pub credential_id: Option<Value>,
    pub host_credentials: Option<Value>,
    pub pinned_credential_id: Option<Value>,
    pub params: Option<Value>,
}

/// `param_credentials`: the credentials a run's params name, each once, in that order.
pub fn param_credentials(params: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    if let Some(Value::Object(m)) = params {
        for k in CREDENTIAL_PARAMS {
            if let Some(v) = m.get(k).filter(|v| truthy(v)) {
                let c = py_str(v);
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// `run_pairs`: (host id, credential id) for every credential the run will use that is known
/// before it starts. Each pair once.
pub fn run_pairs(
    targets: &[String],
    mode: Option<&str>,
    credential_id: Option<&Value>,
    host_credentials: Option<&Value>,
    pinned_credential_id: Option<&Value>,
    params: Option<&Value>,
) -> Vec<(String, String)> {
    let mut pairs = caller_pairs(targets, mode, credential_id, host_credentials);
    if !matches!(mode, Some("all") | Some("per_host")) {
        if let Some(p) = pinned_credential_id.filter(|p| truthy(p)) {
            pairs.extend(targets.iter().map(|h| (h.clone(), py_str(p))));
        }
    }
    for cred in param_credentials(params) {
        pairs.extend(targets.iter().map(|h| (h.clone(), cred.clone())));
    }
    let mut seen = HashSet::new();
    pairs.retain(|p| seen.insert(p.clone()));
    pairs
}

/// `chain_legs`: what each step of a chain will touch, as the chain executor runs it.
pub fn chain_legs(step_templates: &[crate::models::Template]) -> Vec<Leg> {
    step_templates
        .iter()
        .map(|t| Leg {
            target_host_ids: t.host_ids(),
            pinned_credential_id: t.credential_id.clone().map(Value::String),
            params: Some(t.default_params.clone()),
            ..Default::default()
        })
        .collect()
}

/// `step_templates`: each step's template, in order; a step without one is left out.
pub async fn step_templates(s: &S, chain_steps: &Value) -> Res<Vec<crate::models::Template>> {
    let mut out = vec![];
    for step in chain_steps.as_array().into_iter().flatten() {
        if let Some(id) = step.get("template_id").and_then(Value::as_str).filter(|i| !i.is_empty()) {
            if let Some(t) = crate::models::get_template(&s.db, id).await? {
                out.push(t);
            }
        }
    }
    Ok(out)
}

/// The legs of a template's chain steps (none for any other template).
pub async fn template_legs(s: &S, tmpl: &crate::models::Template) -> Res<Vec<Leg>> {
    if tmpl.action_type != "chain" {
        return Ok(vec![]);
    }
    Ok(chain_legs(&step_templates(s, &tmpl.chain_steps).await?))
}

/// `real_role_of`: the role authorize_run is asked with, from a person's effective roles;
/// None for an unknown or disabled person.
pub fn real_role_of(roles: Option<&Vec<String>>) -> Option<&'static str> {
    let roles = roles?;
    Some(["superadmin", "admin"].into_iter().find(|r| roles.iter().any(|x| x == r)).unwrap_or("user"))
}

type Check = (Vec<String>, Vec<(String, String)>);

/// `run_checks`: (targets, pairs) of each leg; one with neither is left out.
pub fn run_checks(legs: &[Leg]) -> Vec<Check> {
    legs.iter()
        .filter_map(|l| {
            let targets: Vec<String> = l.target_host_ids.iter().map(py_str).collect();
            let pairs = run_pairs(
                &targets,
                l.mode.as_deref(),
                l.credential_id.as_ref(),
                l.host_credentials.as_ref(),
                l.pinned_credential_id.as_ref(),
                l.params.as_ref(),
            );
            (!targets.is_empty() || !pairs.is_empty()).then_some((targets, pairs))
        })
        .collect()
}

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
async fn decide(s: &S, user_id: &str, checks: &[Check]) -> Result<Option<String>, ()> {
    let mut allowed: Option<HashSet<String>> = None;
    let mut granted: HashMap<String, Vec<String>> = HashMap::new();
    for (targets, pairs) in checks {
        if !targets.is_empty() {
            if allowed.is_none() {
                let body = ask(s, "/api/v1/internal/authz/host-ids", &[("user_id", user_id), ("strict", "true")]).await?;
                allowed = Some(match body.get("host_ids").filter(|v| truthy(v)) {
                    None => HashSet::new(),
                    Some(Value::Array(a)) => a.iter().map(py_str).collect(),
                    Some(_) => return Err(()),
                });
            }
            if let Some(refused) = host_refusal(targets, allowed.as_ref().ok_or(())?) {
                return Ok(Some(refused));
            }
        }
        for (host_id, cred) in pairs {
            if !granted.contains_key(host_id) {
                let body = ask(s, "/api/v1/internal/authz/resolve", &[("user_id", user_id), ("host_id", host_id)]).await?;
                granted.insert(host_id.clone(), granted_credentials(&body)?);
            }
            if let Some(refused) = credential_refusal(host_id, cred, &granted[host_id]) {
                return Ok(Some(refused));
            }
        }
    }
    Ok(None)
}

/// (403 | 503, detail) of a refusal.
pub type Refusal = (u16, String);

/// `authorize_run` over legs: the run itself first, then whatever else it reaches.
pub async fn authorize_legs(s: &S, real_role: Option<&str>, user_id: &str, legs: &[Leg]) -> Result<(), Refusal> {
    if is_admin(real_role) {
        return Ok(());
    }
    let checks = run_checks(legs);
    if checks.is_empty() {
        return Ok(());
    }
    match decide(s, user_id, &checks).await {
        Ok(None) => Ok(()),
        Ok(Some(detail)) => Err((403, detail)),
        Err(()) => Err((503, UNCHECKED.to_string())),
    }
}

/// `authorize_run`: 403 not authorized, 503 could not be checked, Ok when the run may be created.
pub async fn authorize_run(s: &S, real_role: Option<&str>, user_id: &str, legs: &[Leg]) -> Res<()> {
    match authorize_legs(s, real_role, user_id, legs).await {
        Ok(()) => Ok(()),
        Err((status, detail)) => http(status, detail),
    }
}

/// `authorize_people`: authorize_run for people who are not the caller (a schedule's author and
/// editors when it fires, the person behind a chain before each step). Their roles are read
/// from identity-service; everyone must pass. Nobody on record, or an unknown or disabled
/// person, is a refusal.
pub async fn authorize_people(s: &S, user_ids: &[String], legs: &[Leg]) -> Result<(), Refusal> {
    if run_checks(legs).is_empty() {
        return Ok(()); // the run reaches no host and uses no credential
    }
    let ids = crate::attribution::accountable_ids(user_ids.iter().map(|u| Some(u.as_str())));
    if ids.is_empty() {
        return Err((403, NOBODY.to_string()));
    }
    let roles = crate::approval::fetch_roles(s, &ids).await.map_err(|()| (503, UNCHECKED.to_string()))?;
    for uid in &ids {
        let known = roles.iter().find(|(u, _)| u == uid).and_then(|(_, r)| r.as_ref());
        let Some(role) = real_role_of(known) else {
            return Err((403, format!("user {uid} is unknown or disabled")));
        };
        authorize_legs(s, Some(role), uid, legs).await?;
    }
    Ok(())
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
        for c in cases["run_pairs"].as_array().unwrap() {
            let targets: Vec<String> = c["targets"].as_array().unwrap().iter().map(py_str).collect();
            let got = run_pairs(&targets, c["mode"].as_str(), c.get("credential_id"), c.get("host_credentials"), c.get("pinned"), c.get("params"));
            let want: Vec<(String, String)> = c["want"].as_array().unwrap().iter().map(|p| (py_str(&p[0]), py_str(&p[1]))).collect();
            assert_eq!(got, want, "{c}");
            n += 1;
        }
        for c in cases["real_role"].as_array().unwrap() {
            let roles: Option<Vec<String>> = c["roles"].as_array().map(|a| a.iter().map(py_str).collect());
            assert_eq!(real_role_of(roles.as_ref()), c["want"].as_str(), "{c}");
            n += 1;
        }
        assert!(n >= 40, "{n}");
    }

    /// Second review round: every place that decides what a later run does asks, and the
    /// credentials a run will use are part of the question.
    #[test]
    fn chains_schedules_and_credentials_are_authorized() {
        let t = include_str!("api/templates.rs");
        assert!(t.contains("pinned_credential_id: eff_credential_id") && t.contains("template_legs(&c.s, &tmpl)"));
        let r = include_str!("api/runs.rs");
        assert!(r.contains("pinned_credential_id:") && r.contains("template_legs(&c.s, &tmpl)"));
        let sc = include_str!("api/schedules.rs");
        assert_eq!(sc.matches("authorize_author(c, ").count(), 2);
        let sch = include_str!("scheduler.rs");
        let at = sch.find("authorize_people(").expect("fire-time check");
        assert!(sch[at..].contains("models::insert_run("), "asked before the run row");
        assert!(sch.contains("\"job.refused\""));
        let ch = include_str!("exec/chain.rs");
        let at = ch.find("authorize_people(").expect("per-step check");
        assert!(ch[at..].contains("insert_run("), "asked before the child run row");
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
            assert!(src[at..at + 60].contains("authorize_run(&c.s, real_role.as_deref(), &user_id, &legs)"), "{file}: real role");
            assert!(src[..at].contains(r#"let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");"#), "{file}");
        }
    }
}
