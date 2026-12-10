//! app/_approval.py (may this run skip its approval? only when everyone who decided it is an
//! admin), app/_production_gate.py and app/audit.py (the forwarder into identity-service's
//! tamper-evident chain).

use crate::attribution::{accountable_ids, actor_user_id};
use crate::fapi::{header_str, Fail, Res};
use crate::state::S;
use axum::http::HeaderMap;
use serde_json::{json, Map, Value};
use std::time::Duration;

pub const WAIVER_PARAM: &str = "_approval_waived";
pub const PRODUCTION: &str = "production host";
pub const TEMPLATE: &str = "template requires approval";
pub const TEMPLATE_VERSION_PARAM: &str = "_template_version";

/// `without_internal`: stored or caller-supplied params minus every `_`-prefixed key.
pub fn without_internal(params: &Value) -> Map<String, Value> {
    match params {
        Value::Object(m) => m
            .iter()
            .filter(|(k, _)| !k.starts_with('_'))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        _ => Map::new(),
    }
}

/// `caller_waiver`: the waiver for a person's own request, None when approval still applies.
pub fn caller_waiver(headers: &HeaderMap, skipped: &[String]) -> Option<Value> {
    if skipped.is_empty() {
        return None;
    }
    let role = header_str(headers, "x-user-real-role");
    if !sr_adminapproval::is_admin_role(role.as_deref()) {
        return None;
    }
    Some(sr_adminapproval::waiver(skipped))
}

/// `deciders`: who decided a run.
pub fn deciders(triggered_by: Option<&str>, accountable: &[String]) -> Vec<String> {
    let actor = actor_user_id(triggered_by);
    if triggered_by.unwrap_or("").starts_with("user:") {
        if let Some(a) = actor {
            return vec![a];
        }
    }
    let mut ids: Vec<Option<&str>> = vec![actor.as_deref()];
    ids.extend(accountable.iter().map(|s| Some(s.as_str())));
    accountable_ids(ids)
}

/// One path segment, percent-encoded (hardening: an id can never add path parts).
pub fn seg(s: &str) -> String {
    // A bare dot segment would be normalised away by the upstream router: encode it.
    if s == "." || s == ".." {
        return s.replace('.', "%2E");
    }
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const KEEP: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(s, KEEP).to_string()
}

/// `fetch_roles`: {user id: roles, or None for an unknown/deactivated user or a refused or
/// ambiguous answer}. Err = identity-service could not be asked, or answered nonsense.
pub async fn fetch_roles(
    s: &S,
    user_ids: &[String],
) -> Result<Vec<(String, Option<Vec<String>>)>, ()> {
    let tok = s.token("identity-service");
    let mut out = vec![];
    for uid in user_ids {
        // A dot-segment id would re-target the service-token request (WHATWG decodes %2e):
        // treated as an unknown user, never sent.
        if uid == "." || uid == ".." {
            out.push((uid.clone(), None));
            continue;
        }
        let url = format!(
            "{}/api/v1/internal/users/{}/roles",
            s.cfg.identity_service_url,
            seg(uid)
        );
        let r = s
            .http
            .get(url)
            .header("X-Service-Token", &tok)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|_| ())?;
        let body: Value = if r.status() == 200 {
            let b = r.bytes().await.map_err(|_| ())?;
            crate::pyval::loads(&b).map_err(|_| ())?
        } else {
            json!({})
        };
        let ok = body.get("known") == Some(&Value::Bool(true))
            && body.get("is_active") == Some(&Value::Bool(true));
        let roles = if ok {
            Some(match body.get("roles") {
                Some(Value::Array(a)) => a
                    .iter()
                    .map(crate::pyval::py_str)
                    .collect::<Vec<String>>(),
                _ => vec![],
            })
        } else {
            None
        };
        out.push((uid.clone(), roles));
    }
    Ok(out)
}

/// `users_are_admins`: no ids, an unknown user, or an unreachable identity-service = not shown
/// to be admins.
pub async fn users_are_admins(s: &S, user_ids: &[String]) -> bool {
    let ids = accountable_ids(user_ids.iter().map(|s| Some(s.as_str())));
    if ids.is_empty() {
        return false;
    }
    let roles = match fetch_roles(s, &ids).await {
        Ok(r) => r,
        Err(()) => {
            tracing::warn!(target: "app._approval", "identity-service could not confirm the roles; approval stays required");
            return false;
        }
    };
    ids.iter().all(|uid| {
        roles
            .iter()
            .find(|(u, _)| u == uid)
            .and_then(|(_, r)| r.as_ref())
            .is_some_and(|rs| rs.iter().any(|x| sr_adminapproval::is_admin_role(Some(x))))
    })
}

/// `people_waiver`: the waiver for a run decided by these people, None when approval applies.
pub async fn people_waiver(s: &S, user_ids: &[String], skipped: &[String]) -> Option<Value> {
    if skipped.is_empty() {
        return None;
    }
    if !users_are_admins(s, user_ids).await {
        return None;
    }
    Some(sr_adminapproval::waiver(skipped))
}

/// `any_production_hosts`: fails closed. Err = the answer was not JSON (an unhandled 500).
pub async fn any_production_hosts(s: &S, host_ids: &[Value]) -> Res<bool> {
    if host_ids.is_empty() {
        return Ok(false);
    }
    let url = format!(
        "{}/api/v1/internal/hosts/check-production",
        s.cfg.inventory_service_url
    );
    let r = s
        .http
        .post(url)
        .header("X-Service-Token", s.token("inventory-service"))
        .header("content-type", "application/json")
        .body(crate::pyval::dumps_response(&Value::Array(host_ids.to_vec())))
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    let r = match r {
        Ok(r) => r,
        Err(_) => return Ok(true),
    };
    if r.status().as_u16() >= 400 {
        return Ok(true);
    }
    let b = match r.bytes().await {
        Ok(b) => b,
        Err(_) => return Ok(true),
    };
    let v = crate::pyval::loads(&b).map_err(|_| Fail::Unhandled)?;
    match v {
        Value::Object(m) => Ok(m.get("production_host_ids").is_some_and(crate::pyval::truthy)),
        _ => Err(Fail::Unhandled),
    }
}

/// audit.log_action: forward one entry to identity-service. Returns Err only when `critical`
/// and the entry could not be recorded (AuditWriteError).
pub struct AuditEntry<'a> {
    pub user_id: Option<&'a str>,
    pub username: &'a str,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub details: Value,
    pub result: Option<&'a str>,
    pub critical: bool,
}

#[derive(Debug)]
pub struct AuditWriteError;

pub async fn log_action(s: &S, e: AuditEntry<'_>) -> Result<(), AuditWriteError> {
    let payload = json!({
        "user_id": e.user_id, "username": e.username, "action": e.action,
        "resource_type": e.resource_type, "resource_id": e.resource_id,
        "details": if e.details.is_null() { json!({}) } else { e.details.clone() },
        "ip_address": "", "session_id": null, "result": e.result,
    });
    let r = s
        .http
        .post(format!("{}/api/v1/internal/audit", s.cfg.identity_service_url))
        .header("X-Service-Token", s.token("identity-service"))
        .header("content-type", "application/json")
        .body(crate::pyval::dumps_response(&payload))
        .timeout(Duration::from_secs(3))
        .send()
        .await;
    let failed = match r {
        // raise_for_status: anything but a 2xx is an error.
        Ok(resp) => !resp.status().is_success(),
        Err(_) => true,
    };
    if failed {
        tracing::error!(target: "app.audit", "audit: failed to forward entry to identity-service action={} resource_id={}", e.action, e.resource_id);
        if e.critical {
            return Err(AuditWriteError);
        }
    }
    Ok(())
}

/// Non-critical audit helper.
pub async fn audit(
    s: &S,
    user_id: Option<&str>,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: Value,
    result: &str,
) {
    let _ = log_action(
        s,
        AuditEntry {
            user_id,
            username: "",
            action,
            resource_type,
            resource_id,
            details,
            result: Some(result),
            critical: false,
        },
    )
    .await;
}
