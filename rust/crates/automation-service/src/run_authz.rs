//! app/_run_authz.py: may this person run a template on these hosts, with these credentials?
//!
//! A template run reaches hosts with a credential, exactly like a terminal session, so it is
//! held to the same rule as terminal-service's session creation (4.2 security review H-2):
//! every target host must be in identity-service's STRICT authorized host ids for the caller,
//! and every credential the run will use on a host must be among the credentials granted for
//! that host: the one the caller chose (`credential_mode` "all" or "per_host"), the template's
//! pinned credential in "default" mode, and the ones its params name (`sudo_credential_id`,
//! `subject_credential_id`), and, on a host none of those gives a login for, the host's own
//! linked credential the executor falls back to (`linked_hosts` / `linked_credential`, read
//! from inventory-service). A person whose REAL role is admin or superadmin is not checked.
//! Applied to run_template and rerun (for a chain, every step template's hosts and credentials
//! too, and again by the chain executor before each step); to a schedule: its author when it
//! is saved, everyone on record each time it fires (`authorize_people`); to a template: whoever
//! saves one (create, or an update that changes what it runs or where), and its author and
//! editors again each time a schedule fires it and before each chain step (`template_people`);
//! and to a run another service asks for (api/internal.rs, `trigger_people`).
//! If identity-service (or, for a linked credential, inventory-service) cannot be asked, the
//! run is refused (503).
//!
//! Reading follows the same line (4.2 security review M-2, `visible_runs`): a run's record and
//! its output (list, detail, the live log) are shown to a non-admin only when they started it,
//! or when it has target hosts and they hold a strict grant on every one. Anything else is
//! answered as if it did not exist.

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

/// Executors that log in with the host's push account, then a sudo-capable credential, then the
/// first linked one (exec/account.rs host_admin_cred_id); every other takes the first.
pub const ACCOUNT_ACTIONS: [&str; 4] = ["account_push", "rotate_secret", "disable_account", "remove_account"];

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
    /// Decides which linked credential a host falls back to.
    pub action_type: Option<String>,
}

/// `linked_hosts`: the targets the run logs in to with the host's OWN linked credential: those
/// neither the caller's choice nor the pinned credential gives a login for. A chain logs in
/// nowhere itself.
pub fn linked_hosts(
    targets: &[String],
    mode: Option<&str>,
    credential_id: Option<&Value>,
    host_credentials: Option<&Value>,
    pinned_credential_id: Option<&Value>,
    action_type: Option<&str>,
) -> Vec<String> {
    if action_type == Some("chain") {
        return vec![];
    }
    let mut all: Vec<String> = vec![];
    for h in targets {
        if !all.contains(h) {
            all.push(h.clone());
        }
    }
    match mode {
        Some("all") => {
            if credential_id.is_some_and(truthy) {
                vec![]
            } else {
                all
            }
        }
        Some("per_host") => {
            let chosen = host_credentials.and_then(Value::as_object);
            all.into_iter().filter(|h| !chosen.and_then(|m| m.get(h)).is_some_and(truthy)).collect()
        }
        _ => {
            if pinned_credential_id.is_some_and(truthy) {
                vec![]
            } else {
                all
            }
        }
    }
}

/// `linked_credential`: which of a host's linked credentials the executor falls back to. Err for
/// an answer that is not a list of objects.
pub fn linked_credential(creds: &Value, action_type: Option<&str>) -> Result<Option<String>, ()> {
    let Value::Array(list) = creds else {
        return Err(());
    };
    if !list.iter().all(Value::is_object) {
        return Err(());
    }
    let Some(first) = list.first() else {
        return Ok(None);
    };
    let flagged = |key: &str| list.iter().find(|c| c.get(key).is_some_and(truthy));
    let pick = if action_type.is_some_and(|a| ACCOUNT_ACTIONS.contains(&a)) {
        flagged("is_push_account").or_else(|| flagged("is_sudo")).unwrap_or(first)
    } else {
        first
    };
    Ok(pick.get("id").filter(|v| truthy(v)).map(py_str))
}

/// `template_people`: everyone who wrote or edited a template, creator first, each id once.
pub fn template_people(t: &crate::models::Template) -> Vec<String> {
    crate::controller::authors(t.created_by.as_deref(), t.editor_ids.as_ref())
}

/// `without`: `user_ids` minus those already asked.
pub fn without(user_ids: &[String], already: &[String]) -> Vec<String> {
    user_ids.iter().filter(|u| !already.contains(u)).cloned().collect()
}

/// `trigger_people`: who answers for a run another service asks for: the person its
/// `triggered_by` names (`user:<id>`, `manual_trigger:<binding>:<id>`, a bare id; "?" when the
/// form carries a person and the id is missing); else the people on record for the machine
/// trigger. Empty for a machine trigger with nobody on record.
pub fn trigger_people(triggered_by: &str, accountable: &[String]) -> Vec<String> {
    let on_record = || crate::attribution::accountable_ids(accountable.iter().map(|u| Some(u.as_str())));
    if triggered_by.is_empty() {
        return on_record();
    }
    let person = match triggered_by.split_once(':') {
        None => triggered_by,
        Some(("user", rest)) => rest,
        Some(("manual_trigger", rest)) => rest.split_once(':').map(|(_, u)| u).unwrap_or(""),
        Some(_) => return on_record(),
    };
    vec![if person.is_empty() { "?".to_string() } else { person.to_string() }]
}

/// `template_leg`: what a run of the template on its own hosts touches: its hosts, its pinned
/// credential, its default params and, for an account operation, its subject credential.
pub fn template_leg(t: &crate::models::Template) -> Leg {
    let mut params = t.default_params.as_object().cloned().unwrap_or_default();
    if let Some(subject) = t.subject_credential_id.as_deref().filter(|x| !x.is_empty()) {
        if ACCOUNT_ACTIONS.contains(&t.action_type.as_str()) && !params.get("subject_credential_id").is_some_and(truthy) {
            params.insert("subject_credential_id".into(), Value::String(subject.to_string()));
        }
    }
    Leg {
        target_host_ids: t.host_ids(),
        mode: Some("default".into()),
        pinned_credential_id: t.credential_id.clone().map(Value::String),
        params: Some(Value::Object(params)),
        action_type: Some(t.action_type.clone()),
        ..Default::default()
    }
}

/// `_authorize_save` (api/job_templates.py): whoever saves a template is held to what they
/// could run themselves right now: its hosts and credentials and, for a chain, its steps'.
pub async fn authorize_save(s: &S, real_role: Option<&str>, user_id: &str, t: &crate::models::Template) -> Res<()> {
    let mut legs = vec![template_leg(t)];
    legs.extend(template_legs(s, t).await?);
    authorize_run(s, real_role, user_id, &legs).await
}

/// What a template edit must change for its editor to be asked again.
pub fn template_changed(a: &crate::models::Template, b: &crate::models::Template) -> bool {
    a.action_type != b.action_type
        || a.target_host_ids != b.target_host_ids
        || a.credential_id != b.credential_id
        || a.subject_credential_id != b.subject_credential_id
        || a.script_content != b.script_content
        || a.playbook_path != b.playbook_path
        || a.default_params != b.default_params
        || a.chain_steps != b.chain_steps
        || a.survey_schema != b.survey_schema
        || a.allowed_param_keys != b.allowed_param_keys
        || approval_changed(a, b)
}

pub const APPROVAL_ADMIN_ONLY: &str = "only an admin may change a template's approval settings";

/// Did an edit change the template's approval gate? That is an admin's call.
pub fn approval_changed(a: &crate::models::Template, b: &crate::models::Template) -> bool {
    a.requires_approval != b.requires_approval || a.approver_role != b.approver_role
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
            action_type: Some(t.action_type.clone()),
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

type Check = (Vec<String>, Vec<(String, String)>, Vec<String>, Option<String>);

/// `run_checks`: (targets, pairs, linked hosts, action type) of each leg; one with neither
/// targets nor pairs is left out.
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
            let linked = linked_hosts(
                &targets,
                l.mode.as_deref(),
                l.credential_id.as_ref(),
                l.host_credentials.as_ref(),
                l.pinned_credential_id.as_ref(),
                l.action_type.as_deref(),
            );
            (!targets.is_empty() || !pairs.is_empty()).then(|| (targets, pairs, linked, l.action_type.clone()))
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

/// `inventory_linked`: inventory-service's list of the credentials linked to a host, as the
/// executors read it.
async fn inventory_linked(s: &S, host_id: &str) -> Result<Value, ()> {
    let mut rq = s
        .http
        .get(format!("{}/api/v1/credentials", s.cfg.inventory_service_url.trim_end_matches('/')))
        .query(&[("host_id", host_id)])
        .header("X-Service-Token", s.token("inventory-service"))
        .timeout(Duration::from_secs(10));
    for (k, v) in s.caller_headers(None) {
        rq = rq.header(k, v);
    }
    let r = rq.send().await.map_err(|_| ())?;
    if r.status() != 200 {
        return Err(());
    }
    let b = r.bytes().await.map_err(|_| ())?;
    crate::pyval::loads(&b).map_err(|_| ())
}

/// Ok(None) = the run may be created; Ok(Some(detail)) = 403; Err = could not be checked.
async fn decide(s: &S, user_id: &str, checks: &[Check]) -> Result<Option<String>, ()> {
    let mut allowed: Option<HashSet<String>> = None;
    let mut granted: HashMap<String, Vec<String>> = HashMap::new();
    let mut linked_of: HashMap<String, Value> = HashMap::new();
    for (targets, pairs, fallback, action) in checks {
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
        // The host's own linked credential, where nothing above gives a login.
        for host_id in fallback {
            if !linked_of.contains_key(host_id) {
                linked_of.insert(host_id.clone(), inventory_linked(s, host_id).await?);
            }
            let Some(cred) = linked_credential(&linked_of[host_id], action.as_deref())? else {
                continue;
            };
            if !granted.contains_key(host_id) {
                let body = ask(s, "/api/v1/internal/authz/resolve", &[("user_id", user_id), ("host_id", host_id)]).await?;
                granted.insert(host_id.clone(), granted_credentials(&body)?);
            }
            if let Some(refused) = credential_refusal(host_id, &cred, &granted[host_id]) {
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

/// `run_targets`: the hosts a run is shown for: only the ones recorded with it. The template's
/// current targets are never used (they can be edited after the run); a run with none recorded
/// is its starter's and the admins' to see.
pub fn run_targets(params: &Value, _template_host_ids: Option<&Value>) -> Vec<String> {
    match params.get("_target_host_ids") {
        Some(Value::Array(a)) => a.iter().map(py_str).collect(),
        _ => vec![],
    }
}

/// `may_see_run`: a non-admin sees a run they started, or one whose targets (at least one) are
/// all hosts they hold a grant for. `allowed` None = not asked: own runs only.
pub fn may_see_run(user_id: &str, triggered_by: &str, targets: &[String], allowed: Option<&HashSet<String>>) -> bool {
    if !user_id.is_empty() && crate::attribution::actor_user_id(Some(triggered_by)).as_deref() == Some(user_id) {
        return true;
    }
    match allowed {
        Some(a) if !targets.is_empty() => targets.iter().all(|h| a.contains(h)),
        _ => false,
    }
}

/// `visible_runs`: for each (triggered_by, targets): may this person see it? Admins see
/// everything. identity-service is asked (once) only when a run is not the caller's own.
pub async fn visible_runs(s: &S, real_role: Option<&str>, user_id: &str, runs: &[(String, Vec<String>)]) -> Result<Vec<bool>, Refusal> {
    if is_admin(real_role) || runs.iter().all(|(tb, t)| may_see_run(user_id, tb, t, None)) {
        return Ok(vec![true; runs.len()]);
    }
    let unchecked = || (503, UNCHECKED.to_string());
    let body = ask(s, "/api/v1/internal/authz/host-ids", &[("user_id", user_id), ("strict", "true")])
        .await
        .map_err(|()| unchecked())?;
    let allowed: HashSet<String> = match body.get("host_ids").filter(|v| truthy(v)) {
        None => HashSet::new(),
        Some(Value::Array(a)) => a.iter().map(py_str).collect(),
        Some(_) => return Err(unchecked()),
    };
    Ok(runs.iter().map(|(tb, t)| may_see_run(user_id, tb, t, Some(&allowed))).collect())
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
        for c in cases["linked_hosts"].as_array().unwrap() {
            let targets: Vec<String> = c["targets"].as_array().unwrap().iter().map(py_str).collect();
            let got = linked_hosts(&targets, c["mode"].as_str(), c.get("credential_id"), c.get("host_credentials"), c.get("pinned"), c["action_type"].as_str());
            let want: Vec<String> = c["want"].as_array().unwrap().iter().map(py_str).collect();
            assert_eq!(got, want, "{c}");
            n += 1;
        }
        for c in cases["linked_credential"].as_array().unwrap() {
            let got = linked_credential(&c["creds"], c["action_type"].as_str());
            let want = match &c["want"] {
                Value::String(e) if e == "error" => Err(()),
                Value::Null => Ok(None),
                v => Ok(Some(py_str(v))),
            };
            assert_eq!(got, want, "{c}");
            n += 1;
        }
        for c in cases["trigger_people"].as_array().unwrap() {
            let acc: Vec<String> = c["accountable"].as_array().unwrap().iter().map(py_str).collect();
            let want: Vec<String> = c["want"].as_array().unwrap().iter().map(py_str).collect();
            assert_eq!(trigger_people(c["triggered_by"].as_str().unwrap(), &acc), want, "{c}");
            n += 1;
        }
        for c in cases["may_see_run"].as_array().unwrap() {
            let targets: Vec<String> = c["targets"].as_array().unwrap().iter().map(py_str).collect();
            let allowed: Option<HashSet<String>> = c["allowed"].as_array().map(|a| a.iter().map(py_str).collect());
            let got = may_see_run(c["user_id"].as_str().unwrap(), c["triggered_by"].as_str().unwrap(), &targets, allowed.as_ref());
            assert_eq!(got, c["want"].as_bool().unwrap(), "{c}");
            n += 1;
        }
        for c in cases["run_targets"].as_array().unwrap() {
            let want: Vec<String> = c["want"].as_array().unwrap().iter().map(py_str).collect();
            assert_eq!(run_targets(&c["params"], c.get("template")), want, "{c}");
            n += 1;
        }
        assert!(n >= 125, "{n}");
    }

    /// M-2: list, detail and the live log all go through visible_runs with the real role.
    #[test]
    fn run_records_and_output_are_shown_only_to_those_who_may_see_them() {
        let r = include_str!("api/runs.rs");
        let list = &r[r.find("pub async fn list_runs").unwrap()..r.find("pub async fn get_run_route").unwrap()];
        assert!(list.contains("visible(c, &user_id, &pairs).await?") && list.contains(".filter(|(_, ok)| **ok)"));
        let get = &r[r.find("pub async fn get_run_route").unwrap()..r.find("pub async fn cancel_run").unwrap()];
        assert!(get.find("visible(c, &user_id, &[(&run, tmpl.as_ref())])").unwrap() < get.find("run_out(").unwrap());
        assert!(get.contains(r#"return http(404, "Not Found");"#));
        let v = &r[r.find("async fn visible(").unwrap()..r.find("pub async fn list_runs").unwrap()];
        assert!(v.contains(r#"header_str(&c.headers, "x-user-real-role")"#) && !v.contains(r#""x-user-role""#));
        let w = include_str!("ws.rs");
        let log = &w[w.find("async fn job_log(").unwrap()..];
        assert!(log.find("visible_runs(s, role, user_id, &asked)").unwrap() < log.find("line_frame(").unwrap());
        assert!(log.contains("unwrap_or_else(|_| vec![false])"), "cannot be checked = not shown");
    }

    /// Third review round: a run another service asks for, a template save, a schedule fire and
    /// a chain step all ask for the people behind them, before anything is written or started.
    #[test]
    fn internal_runs_and_template_authors_are_authorized() {
        let i = include_str!("api/internal.rs");
        let at = i.find("trigger_people(&p.triggered_by, &p.accountable_user_ids)").expect("internal run check");
        assert!(i[at..].find("authorize_people(&c.s, &answerable, &legs)").unwrap() < i[at..].find("models::insert_run(").unwrap());
        assert!(i[at..at + 900].contains("template_legs(&c.s, &tmpl)") && i[at..at + 900].contains("pinned_credential_id: tmpl.credential_id"));
        let t = include_str!("api/templates.rs");
        let create = &t[t.find("pub async fn create_template").unwrap()..t.find("pub async fn import_playbook").unwrap()];
        assert!(create.find("authorize_run(&c.s, real_role.as_deref(), &user_id, &legs)").unwrap() < create.find("INSERT INTO za_job_templates").unwrap());
        let update = &t[t.find("pub async fn update_template").unwrap()..t.find("pub async fn delete_template").unwrap()];
        let at = update.find("template_changed(&before, &t)").expect("update check");
        assert!(update[at..].find("authorize_save(&c.s, real_role.as_deref(), &user_id, &t)").unwrap() < update[at..].find("UPDATE za_job_templates").unwrap());
        let sch = include_str!("scheduler.rs");
        assert!(sch.contains("without(&template_people(&tmpl), &accountable)") && sch.contains("&[template_leg(step)]"));
        let ch = include_str!("exec/chain.rs");
        let at = ch.find("authorize_people(s, &authors, &[leg])").expect("step authors");
        assert!(ch[at..].contains("insert_run("));
        assert!(ch.contains("template_people(&step_tmpl)") && ch.contains("chain_authors"));
    }

    fn tmpl() -> crate::models::Template {
        crate::models::Template {
            id: "t".into(), project_id: "p".into(), name: "n".into(), description: String::new(),
            action_type: "bash_script".into(), playbook_path: String::new(), script_content: "echo".into(),
            target_scope: "hosts".into(), target_host_ids: json!(["h1"]), target_host_group_id: None,
            credential_id: None, subject_credential_id: Some("s1".into()), survey_schema: json!({}),
            default_params: json!({"a": 1}), allowed_param_keys: json!([]), quick_action: false, enabled: true,
            created_by: Some("u1".into()), editor_ids: Some(json!(["u1", "u2", "", 7])), timeout_seconds: None,
            retry_count: 0, retry_delay_seconds: 30, max_parallel: 1, forks: None, requires_approval: false,
            approver_role: None, chain_steps: json!([]), created_at: None, updated_at: None,
        }
    }

    #[test]
    fn a_template_edit_asks_again_only_when_it_changes_what_runs() {
        let a = tmpl();
        assert_eq!(template_people(&a), s(&["u1", "u2"]));
        let mut b = a.clone();
        b.name = "other".into();
        b.description = "d".into();
        b.enabled = false;
        assert!(!template_changed(&a, &b));
        for f in 0..12 {
            let mut b = a.clone();
            match f {
                0 => b.action_type = "ansible_playbook".into(),
                1 => b.target_host_ids = json!(["h1", "h2"]),
                2 => b.credential_id = Some("c9".into()),
                3 => b.subject_credential_id = None,
                4 => b.script_content = "echo 2".into(),
                5 => b.playbook_path = "x.yml".into(),
                6 => b.default_params = json!({"a": 2}),
                7 => b.chain_steps = json!([{"template_id": "x"}]),
                8 => b.survey_schema = json!({"fields": [{"name": "x"}]}),
                9 => b.allowed_param_keys = json!(["x"]),
                10 => b.requires_approval = !b.requires_approval,
                _ => b.approver_role = Some("support".into()),
            }
            assert!(template_changed(&a, &b), "{f}");
        }
        // the subject credential is part of what an account operation's author answers for
        let leg = template_leg(&a);
        assert_eq!(leg.params.as_ref().unwrap().get("subject_credential_id"), None);
        let mut acct = a.clone();
        acct.action_type = "rotate_secret".into();
        let leg = template_leg(&acct);
        assert_eq!(leg.params.as_ref().unwrap()["subject_credential_id"], json!("s1"));
        assert_eq!(run_checks(&[leg]), vec![(s(&["h1"]), vec![("h1".to_string(), "s1".to_string())], s(&["h1"]), Some("rotate_secret".to_string()))]);
        assert_eq!(without(&s(&["a", "b", "c"]), &s(&["b"])), s(&["a", "c"]));
    }

    /// Second review round: every place that decides what a later run does asks, and the
    /// credentials a run will use are part of the question.
    #[test]
    fn chains_schedules_and_credentials_are_authorized() {
        let t = include_str!("api/templates.rs");
        assert!(t.contains("pinned_credential_id: eff_credential_id") && t.contains("template_legs(&c.s, &tmpl)"));
        assert!(t.contains("action_type: Some(tmpl.action_type.clone())"));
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
