//! Service-to-service calls (app/clients.py): inventory (hosts), identity (visibility),
//! automation (the facts job). Every call mints a fresh ~60 s service token.

use crate::deps::Caller;
use crate::fapi::{http, Fail, Res};
use crate::pyval;
use crate::state::{AppState, SERVICE};
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, time::Duration};

pub fn os_family(os_type: Option<&str>) -> &'static str {
    if os_type.unwrap_or("").to_lowercase().starts_with("win") {
        "windows"
    } else {
        "linux"
    }
}

fn upstream_error<T>(name: &str, e: &reqwest::Error) -> Res<T> {
    tracing::error!(target: "app.clients", "{} request failed: {}", name, crate::err_name(e));
    http(502, format!("{name} unreachable"))
}

fn json_of(body: &[u8]) -> Result<Value, ()> {
    pyval::loads(body).map_err(|_| ())
}

async fn get(
    s: &AppState,
    base: &str,
    aud: &str,
    path: &str,
    query: &[(&str, String)],
    timeout: Option<f64>,
) -> Result<reqwest::Response, reqwest::Error> {
    let mut r = s.http.get(format!("{base}{path}"));
    for (k, v) in s.headers_for(aud, None) {
        r = r.header(k, v);
    }
    if !query.is_empty() {
        r = r.query(query);
    }
    if let Some(t) = timeout {
        r = r.timeout(Duration::from_secs_f64(t));
    }
    r.send().await
}

/// `r.raise_for_status()` + `r.json()` for the "except httpx.HTTPError -> 502" callers; a body
/// that is not JSON is `ValueError` (caught only where Python catches it).
async fn ok_json(
    name: &str,
    r: Result<reqwest::Response, reqwest::Error>,
    catch_value: bool,
) -> Res<Value> {
    let resp = match r {
        Ok(r) => r,
        Err(e) => return upstream_error(name, &e),
    };
    if !resp.status().is_success() {
        tracing::error!(target: "app.clients", "{} request failed: HTTPStatusError", name);
        return http(502, format!("{name} unreachable"));
    }
    let body = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return upstream_error(name, &e),
    };
    match json_of(&body) {
        Ok(v) => Ok(v),
        Err(()) if catch_value => {
            tracing::error!(target: "app.clients", "{} request failed: JSONDecodeError", name);
            http(502, format!("{name} unreachable"))
        }
        Err(()) => Err(Fail::Unhandled),
    }
}

pub async fn inventory_hosts(s: &AppState) -> Res<Vec<Value>> {
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", "/api/v1/hosts", &[], None).await;
    match ok_json("inventory-service", r, false).await? {
        Value::Array(a) => Ok(a),
        _ => Err(Fail::Unhandled),
    }
}

/// `GET .../internal/hosts/{id}`: None for 404.
pub async fn inventory_host(s: &AppState, host_id: &str) -> Res<Option<Value>> {
    let path = format!("/api/v1/internal/hosts/{host_id}");
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", &path, &[], None).await;
    if let Ok(resp) = &r {
        if resp.status() == 404 {
            return Ok(None);
        }
    }
    Ok(Some(ok_json("inventory-service", r, false).await?))
}

pub async fn inventory_host_full(s: &AppState, host_id: &str) -> Res<Option<Value>> {
    let path = format!("/api/v1/hosts/{host_id}");
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", &path, &[], None).await;
    if let Ok(resp) = &r {
        if resp.status() == 404 {
            return Ok(None);
        }
    }
    Ok(Some(ok_json("inventory-service", r, true).await?))
}

pub async fn host_groups(s: &AppState) -> Res<Vec<Value>> {
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", "/api/v1/host-groups", &[], None).await;
    match ok_json("inventory-service", r, true).await? {
        Value::Array(a) => Ok(a),
        _ => Err(Fail::Unhandled),
    }
}

fn id_set(v: &Value, key: &str) -> BTreeSet<String> {
    match v.get(key) {
        Some(Value::Array(a)) => a.iter().map(pyval::py_str).collect(),
        _ => BTreeSet::new(),
    }
}

pub async fn hosts_in_groups(s: &AppState, group_ids: &BTreeSet<String>) -> Res<BTreeSet<String>> {
    if group_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let q = [("group_ids", group_ids.iter().cloned().collect::<Vec<_>>().join(","))];
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", "/api/v1/internal/host-group-members", &q, None).await;
    let v = ok_json("inventory-service", r, false).await?;
    Ok(id_set(&v, "host_ids"))
}

pub async fn hosts_with_tags(s: &AppState, selectors: &[String]) -> Res<BTreeSet<String>> {
    if selectors.is_empty() {
        return Ok(BTreeSet::new());
    }
    let q: Vec<(&str, String)> = selectors.iter().map(|x| ("selectors", x.clone())).collect();
    let r = get(s, &s.cfg.inventory_service_url, "inventory-service", "/api/v1/internal/host-tag-members", &q, None).await;
    let data = ok_json("inventory-service", r, true).await?;
    if let Some(Value::Array(inv)) = data.get("invalid") {
        if !inv.is_empty() {
            let parts: Vec<String> = inv.iter().take(5).map(|x| pyval::py_str(x).chars().take(80).collect()).collect();
            return http(400, format!("invalid tag selector: {}", parts.join(", ")));
        }
    }
    Ok(id_set(&data, "host_ids"))
}

/// None = every host.
pub async fn visible_host_ids(s: &AppState, c: &Caller) -> Res<Option<BTreeSet<String>>> {
    if let Some(k) = &c.kiosk_host_id {
        return Ok(Some(BTreeSet::from([k.clone()])));
    }
    if c.sees_all_hosts() {
        return Ok(None);
    }
    let q = [("user_id", c.user_id.clone()), ("include_view", "true".to_string())];
    let r = get(s, &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/authz/host-ids", &q, None).await;
    let data = ok_json("identity-service", r, false).await?;
    if data.get("is_admin").map(pyval::truthy).unwrap_or(false) {
        return Ok(None);
    }
    Ok(Some(id_set(&data, "host_ids")))
}

pub async fn visible_hosts(s: &AppState, c: &Caller) -> Res<Vec<Value>> {
    let hosts = inventory_hosts(s).await?;
    match visible_host_ids(s, c).await? {
        None => Ok(hosts),
        Some(allowed) => Ok(hosts
            .into_iter()
            .filter(|h| h.get("id").and_then(|i| i.as_str()).is_some_and(|i| allowed.contains(i)))
            .collect()),
    }
}

/// A sibling service refused (`status`) or could not be reached (status 0).
#[derive(Debug, Clone)]
pub struct UpstreamError {
    pub status: u16,
    pub detail: String,
}

/// `_call`.
pub async fn call(
    s: &AppState,
    method: &str,
    base: &str,
    aud: &str,
    path: &str,
    subject: Option<&str>,
    body: Option<&Value>,
    params: &[(&str, String)],
    timeout: f64,
) -> Result<Value, UpstreamError> {
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut r = s.http.request(m, format!("{base}{path}")).timeout(Duration::from_secs_f64(timeout));
    for (k, v) in s.headers_for(aud, subject) {
        r = r.header(k, v);
    }
    if !params.is_empty() {
        r = r.query(params);
    }
    if let Some(b) = body {
        r = r.header("content-type", "application/json").body(pyval::dumps_response(b));
    }
    let resp = r.send().await.map_err(|e| UpstreamError {
        status: 0,
        detail: format!("{aud} unreachable ({})", crate::err_name(&e)),
    })?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|e| UpstreamError {
        status: 0,
        detail: format!("{aud} unreachable ({})", crate::err_name(&e)),
    })?;
    if status >= 400 {
        let detail = match json_of(&bytes) {
            Ok(Value::Object(o)) => match o.get("detail") {
                Some(d) if pyval::truthy(d) => pyval::py_str(d),
                _ => status.to_string(),
            },
            _ => status.to_string(),
        };
        return Err(UpstreamError { status, detail: format!("{aud}: {detail}") });
    }
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    json_of(&bytes).map_err(|_| UpstreamError { status: 0, detail: format!("{aud} unreachable (JSONDecodeError)") })
}

/// `request_facts_runs`: the runs list.
pub async fn request_facts_runs(
    s: &AppState,
    host_ids: &[String],
    requested_by: &str,
    approval: Option<&Value>,
) -> Res<Vec<Value>> {
    let body = json!({"host_ids": host_ids, "requested_by": requested_by, "approval": approval.cloned().unwrap_or(Value::Null)});
    let mut r = s
        .http
        .post(format!("{}/api/v1/internal/posture/facts-runs", s.cfg.automation_service_url))
        .timeout(Duration::from_secs(60))
        .header("content-type", "application/json")
        .body(pyval::dumps_response(&body));
    for (k, v) in s.headers_for("automation-service", Some(requested_by)) {
        r = r.header(k, v);
    }
    let resp = match r.send().await {
        Ok(r) => r,
        Err(e) => return upstream_error("automation-service", &e),
    };
    let st = resp.status().as_u16();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return upstream_error("automation-service", &e),
    };
    if st >= 300 {
        // exc.response.json().get("detail"): JSON that is not an object is an AttributeError (500)
        let detail = match json_of(&bytes) {
            Ok(Value::Object(o)) => o.get("detail").filter(|d| pyval::truthy(d)).map(pyval::py_str).unwrap_or_default(),
            Ok(_) => return Err(Fail::Unhandled),
            Err(()) => String::new(),
        };
        tracing::error!(target: "app.clients", "automation-service refused facts runs: {} {}", st, detail);
        let d = if detail.is_empty() { st.to_string() } else { detail };
        return http(502, format!("automation-service refused the facts run: {d}"));
    }
    match json_of(&bytes) {
        Ok(Value::Object(v)) => Ok(match v.get("runs") {
            Some(Value::Array(a)) => a.clone(),
            _ => vec![],
        }),
        _ => Err(Fail::Unhandled),
    }
}

/// `job_run`: None for 404; any other failure is an exception for the caller to log.
pub async fn job_run(s: &AppState, run_id: &str) -> Result<Option<Value>, String> {
    let mut r = s
        .http
        .get(format!("{}/api/v1/internal/job-runs/{run_id}", s.cfg.automation_service_url))
        .timeout(Duration::from_secs(15));
    for (k, v) in s.headers_for("automation-service", None) {
        r = r.header(k, v);
    }
    let resp = r.send().await.map_err(|e| crate::err_name(&e).to_string())?;
    if resp.status() == 404 {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err("HTTPStatusError".into());
    }
    let b = resp.bytes().await.map_err(|e| crate::err_name(&e).to_string())?;
    json_of(&b).map(Some).map_err(|_| "JSONDecodeError".to_string())
}

/// `_integration_state`: cached 30 s; a failed lookup keeps the last good answer.
async fn integration_state(s: &AppState) -> Option<Value> {
    {
        let g = s.integ.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, v)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(30) {
                return Some(v.clone());
            }
        }
    }
    let r = get(s, &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/integration-state", &[], Some(4.0)).await;
    match r {
        Ok(resp) if resp.status() == 200 => {
            if let Ok(b) = resp.bytes().await {
                if let Ok(v) = json_of(&b) {
                    let v = if pyval::truthy(&v) { v } else { json!({}) };
                    *s.integ.lock().unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), v));
                }
            }
        }
        Err(e) => tracing::warn!(target: "app.clients", "integration state fetch failed: {}", crate::err_name(&e)),
        _ => {}
    }
    s.integ.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(_, v)| v.clone())
}

pub async fn disabled_scanners(s: &AppState) -> BTreeSet<String> {
    let Some(v) = integration_state(s).await else { return BTreeSet::new() };
    match v.get("disabled").and_then(|d| d.get("scanners")) {
        Some(Value::Array(a)) => a.iter().map(pyval::py_str).collect(),
        _ => BTreeSet::new(),
    }
}

pub async fn module_enabled(s: &AppState, key: &str) -> bool {
    let v = integration_state(s).await;
    match v.as_ref().and_then(|v| v.get("modules_disabled")) {
        Some(Value::Array(a)) => !a.iter().map(pyval::py_str).any(|k| k == key),
        _ => true,
    }
}

pub fn svc() -> &'static str {
    SERVICE
}

pub fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(o) => o,
        _ => Map::new(),
    }
}
