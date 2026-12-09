//! Trigger bindings CRUD, manual runs and live Zabbix lookups (app/api/trigger_bindings.py).

use crate::deps::Deps;
use crate::fapi::{
    check_int_query, http, json_response, missing_query, model_input_error, read_body, Body_, Fail,
    Fields, Res, VErr,
};
use crate::models::{self, with_editor, Binding};
use crate::pyval::{self, py_int, py_str, py_strip, truthy};
use crate::state::S;
use crate::webhook;
use crate::Ctx;
use axum::{body::Body, http::StatusCode, response::Response};
use chrono::{DurationRound, Utc};
use serde_json::{json, Map, Value};
use std::time::Duration;

fn db_err(e: sqlx::Error) -> Fail {
    tracing::error!(target: "app.api.trigger_bindings", "database error: {e}");
    Fail::Unhandled
}

fn to_i32(n: i128) -> Res<i32> {
    // Postgres integer column: asyncpg raises DataError (500) for anything wider.
    i32::try_from(n).map_err(|_| Fail::Unhandled)
}

struct BindingIn {
    name: String,
    job_template_id: String,
    zabbix_triggerid: Option<String>,
    zabbix_trigger_name: Option<String>,
    zabbix_host_group: Option<String>,
    severity_min: i128,
    target_scope: String,
    post_result_to_zabbix: bool,
    extra_vars: Map<String, Value>,
    enabled: bool,
}

/// BindingCreate; errors are appended to `errs` in field order.
fn parse_create(body: &Body_, errs: &mut Vec<VErr>) -> Option<BindingIn> {
    if let Some(e) = model_input_error(body) {
        errs.push(e);
        return None;
    }
    let Body_::Json(Value::Object(o)) = body else {
        return None;
    };
    let mut f = Fields::new(o);
    let name = f.req_str("name", None, None);
    let job_template_id = f.req_str("job_template_id", None, None);
    let zabbix_triggerid = f.opt_str("zabbix_triggerid");
    let zabbix_trigger_name = f.opt_str("zabbix_trigger_name");
    let zabbix_host_group = f.opt_str("zabbix_host_group");
    let severity_min = f.def_int("severity_min", 0);
    let target_scope = f.def_str("target_scope", "affected_host", None);
    let post_result_to_zabbix = f.def_bool("post_result_to_zabbix", true);
    let extra_vars = f.def_dict("extra_vars");
    let enabled = f.def_bool("enabled", true);
    if !f.errs.is_empty() {
        errs.extend(f.errs);
        return None;
    }
    Some(BindingIn {
        name: name?,
        job_template_id: job_template_id?,
        zabbix_triggerid: zabbix_triggerid?,
        zabbix_trigger_name: zabbix_trigger_name?,
        zabbix_host_group: zabbix_host_group?,
        severity_min: severity_min?,
        target_scope: target_scope?,
        post_result_to_zabbix: post_result_to_zabbix?,
        extra_vars: extra_vars?,
        enabled: enabled?,
    })
}

#[derive(Default)]
struct BindingUp {
    name: Option<String>,
    zabbix_triggerid: Option<String>,
    zabbix_trigger_name: Option<String>,
    zabbix_host_group: Option<String>,
    severity_min: Option<i128>,
    target_scope: Option<String>,
    post_result_to_zabbix: Option<bool>,
    extra_vars: Option<Map<String, Value>>,
    enabled: Option<bool>,
}

/// BindingUpdate: every field optional, null counts as not sent (`exclude_none`).
fn parse_update(body: &Body_, errs: &mut Vec<VErr>) -> Option<BindingUp> {
    if let Some(e) = model_input_error(body) {
        errs.push(e);
        return None;
    }
    let Body_::Json(Value::Object(o)) = body else {
        return None;
    };
    let mut f = Fields::new(o);
    let name = f.opt_str("name");
    let zabbix_triggerid = f.opt_str("zabbix_triggerid");
    let zabbix_trigger_name = f.opt_str("zabbix_trigger_name");
    let zabbix_host_group = f.opt_str("zabbix_host_group");
    let severity_min = f.opt_int("severity_min");
    let target_scope = f.opt_str("target_scope");
    let post_result_to_zabbix = f.opt_bool("post_result_to_zabbix");
    let extra_vars = f.opt_dict("extra_vars");
    let enabled = f.opt_bool("enabled");
    if !f.errs.is_empty() {
        errs.extend(f.errs);
        return None;
    }
    Some(BindingUp {
        name: name?,
        zabbix_triggerid: zabbix_triggerid?,
        zabbix_trigger_name: zabbix_trigger_name?,
        zabbix_host_group: zabbix_host_group?,
        severity_min: severity_min?,
        target_scope: target_scope?,
        post_result_to_zabbix: post_result_to_zabbix?,
        extra_vars: extra_vars?,
        enabled: enabled?,
    })
}

pub async fn list_bindings(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    let rows = sqlx::query(&format!(
        "SELECT {} FROM za_zabbix_trigger_bindings ORDER BY created_at DESC",
        models::COLS
    ))
    .fetch_all(&c.s.db)
    .await
    .map_err(db_err)?;
    let out: Result<Vec<Value>, sqlx::Error> = rows
        .iter()
        .map(|r| Binding::from_row(r).map(|b| b.out()))
        .collect();
    Ok(json_response(200, &Value::Array(out.map_err(db_err)?)))
}

pub async fn create_binding(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    let parsed = parse_create(&body, &mut d.errs);
    d.finish()?;
    if role != "superadmin" {
        return http(403, "admin only");
    }
    let p = parsed.ok_or(Fail::Unhandled)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now()
        .duration_trunc(chrono::Duration::microseconds(1))
        .unwrap_or_else(|_| Utc::now());
    let b = Binding {
        id,
        name: p.name,
        job_template_id: p.job_template_id,
        zabbix_triggerid: p.zabbix_triggerid,
        zabbix_trigger_name: p.zabbix_trigger_name,
        zabbix_host_group: p.zabbix_host_group,
        severity_min: to_i32(p.severity_min)?,
        target_scope: p.target_scope,
        post_result_to_zabbix: p.post_result_to_zabbix,
        extra_vars: Value::Object(p.extra_vars),
        enabled: p.enabled,
        created_by: Some(user_id.clone()),
        editor_ids: Some(json!([user_id])),
        created_at: Some(now),
    };
    sqlx::query(
        "INSERT INTO za_zabbix_trigger_bindings (id, name, job_template_id, zabbix_triggerid, \
         zabbix_trigger_name, zabbix_host_group, severity_min, target_scope, post_result_to_zabbix, \
         extra_vars, enabled, created_by, editor_ids, created_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text::json,$11,$12,$13::text::json,$14)",
    )
    .bind(&b.id)
    .bind(&b.name)
    .bind(&b.job_template_id)
    .bind(&b.zabbix_triggerid)
    .bind(&b.zabbix_trigger_name)
    .bind(&b.zabbix_host_group)
    .bind(b.severity_min)
    .bind(&b.target_scope)
    .bind(b.post_result_to_zabbix)
    .bind(pyval::dumps_db(&b.extra_vars))
    .bind(b.enabled)
    .bind(&b.created_by)
    .bind(b.editor_ids.as_ref().map(pyval::dumps_db))
    .bind(b.created_at)
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    Ok(json_response(201, &b.out()))
}

pub async fn get_binding(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    match models::get_binding(&c.s.db, id).await.map_err(db_err)? {
        Some(b) => Ok(json_response(200, &b.out())),
        None => http(404, "Not Found"),
    }
}

pub async fn update_binding(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    let parsed = parse_update(&body, &mut d.errs);
    d.finish()?;
    if role != "superadmin" {
        return http(403, "admin only");
    }
    let Some(mut b) = models::get_binding(&c.s.db, id).await.map_err(db_err)? else {
        return http(404, "Not Found");
    };
    let p = parsed.ok_or(Fail::Unhandled)?;
    if let Some(v) = p.name {
        b.name = v;
    }
    if let Some(v) = p.zabbix_triggerid {
        b.zabbix_triggerid = Some(v);
    }
    if let Some(v) = p.zabbix_trigger_name {
        b.zabbix_trigger_name = Some(v);
    }
    if let Some(v) = p.zabbix_host_group {
        b.zabbix_host_group = Some(v);
    }
    if let Some(v) = p.severity_min {
        b.severity_min = to_i32(v)?;
    }
    if let Some(v) = p.target_scope {
        b.target_scope = v;
    }
    if let Some(v) = p.post_result_to_zabbix {
        b.post_result_to_zabbix = v;
    }
    if let Some(v) = p.extra_vars {
        b.extra_vars = Value::Object(v);
    }
    if let Some(v) = p.enabled {
        b.enabled = v;
    }
    b.editor_ids = Some(Value::Array(with_editor(&b.editor_ids, &user_id)));
    sqlx::query(
        "UPDATE za_zabbix_trigger_bindings SET name=$2, zabbix_triggerid=$3, zabbix_trigger_name=$4, \
         zabbix_host_group=$5, severity_min=$6, target_scope=$7, post_result_to_zabbix=$8, \
         extra_vars=$9::text::json, enabled=$10, editor_ids=$11::text::json WHERE id=$1",
    )
    .bind(&b.id)
    .bind(&b.name)
    .bind(&b.zabbix_triggerid)
    .bind(&b.zabbix_trigger_name)
    .bind(&b.zabbix_host_group)
    .bind(b.severity_min)
    .bind(&b.target_scope)
    .bind(b.post_result_to_zabbix)
    .bind(pyval::dumps_db(&b.extra_vars))
    .bind(b.enabled)
    .bind(b.editor_ids.as_ref().map(pyval::dumps_db))
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    Ok(json_response(200, &b.out()))
}

pub async fn delete_binding(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    d.finish()?;
    if role != "superadmin" {
        return http(403, "admin only");
    }
    if models::get_binding(&c.s.db, id)
        .await
        .map_err(db_err)?
        .is_none()
    {
        return http(404, "Not Found");
    }
    sqlx::query("DELETE FROM za_zabbix_trigger_bindings WHERE id = $1")
        .bind(id)
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::NO_CONTENT;
    // FastAPI's 204 still carries the route's default content type.
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

/// Bindings a Zabbix trigger can run, for the console's "Run from Zabbix" view.
pub async fn resolve_bindings(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let triggerid = c.query_last("triggerid");
    let mut severity = 0i128;
    if let Some(raw) = c.query_last("severity") {
        match check_int_query(&raw, "severity") {
            Ok(n) => severity = n,
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    let all = models::enabled_bindings(&c.s.db).await.map_err(db_err)?;
    let mut out = vec![];
    for b in all {
        if severity != 0 && severity < b.severity_min as i128 {
            continue;
        }
        if let (Some(bt), Some(t)) = (
            b.zabbix_triggerid.as_deref().filter(|x| !x.is_empty()),
            triggerid.as_deref().filter(|x| !x.is_empty()),
        ) {
            if bt != t {
                continue;
            }
        }
        out.push(b.out());
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn manual_trigger(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    // ManualTriggerPayload
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let binding_id = f.req_str("binding_id", None, None);
        let host_id = f.opt_str("host_id");
        let extra_params = f.def_dict("extra_params");
        let zbx_event_id = f.opt_str("zbx_event_id");
        if f.errs.is_empty() {
            parsed = Some((binding_id, host_id, extra_params, zbx_event_id));
        } else {
            d.errs.extend(f.errs);
        }
    }
    d.finish()?;
    let (Some(binding_id), Some(host_id), Some(extra_params), Some(zbx_event_id)) =
        parsed.ok_or(Fail::Unhandled)?
    else {
        return Err(Fail::Unhandled);
    };
    let s = &c.s;
    let binding = match models::get_binding(&s.db, &binding_id)
        .await
        .map_err(db_err)?
    {
        Some(b) if b.enabled => b,
        _ => return http(404, "binding not found or disabled"),
    };
    let targets: Vec<Value> = match host_id.filter(|h| !h.is_empty()) {
        Some(h) => vec![json!(h)],
        None => vec![],
    };
    let mut run_params = binding.extra_vars_map()?;
    for (k, v) in extra_params {
        run_params.insert(k, v);
    }
    let payload = json!({
        "job_template_id": binding.job_template_id,
        "triggered_by": format!("manual_trigger:{}:{}", binding.id, user_id),
        "params": Value::Object(run_params),
        "target_host_ids": targets,
        "accountable_user_ids": binding.accountable_ids(),
    });
    let mut req = s
        .http
        .post(format!(
            "{}/api/v1/internal/job-runs",
            s.cfg.automation_service_url
        ))
        .header("X-Service-Token", s.token("automation-service"))
        .header("Content-Type", "application/json")
        .body(pyval::dumps_db(&payload))
        .timeout(Duration::from_secs(30));
    if let Some((k, v)) = s.caller_header() {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| {
        tracing::error!(target: "app.api.trigger_bindings", "automation call failed: {}", crate::state::err_name(&e));
        Fail::Unhandled
    })?;
    let code = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
    if code != 200 && code != 202 {
        return http(
            502,
            format!(
                "automation dispatch failed: {}",
                String::from_utf8_lossy(&bytes)
            ),
        );
    }
    let result = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
    let Value::Object(res_obj) = &result else {
        return Err(Fail::Unhandled);
    };
    let run_id = res_obj.get("run_id").cloned().unwrap_or(Value::Null);

    // Launched from a Zabbix Problem: stream the full output back onto it.
    if let Some(ev) = zbx_event_id.filter(|e| !e.is_empty()) {
        if truthy(&run_id) {
            let playbook = webhook::playbook_label(s, &binding).await;
            let s2 = s.clone();
            tokio::spawn(async move {
                webhook::post_result_to_zabbix(
                    &s2,
                    run_id,
                    ev,
                    "▶ Manual remediation (console)",
                    &playbook,
                )
                .await;
            });
        }
    }
    Ok(json_response(202, &result))
}

// ---- live Zabbix lookups -------------------------------------------------

async fn zbx_creds(s: &S) -> Res<(String, String)> {
    let (url, token) = s.zabbix_creds().await?;
    if url.is_empty() || token.is_empty() {
        return http(
            502,
            "Zabbix API URL/token not configured (Settings → Integration)",
        );
    }
    Ok((
        format!("{}/api_jsonrpc.php", url.trim_end_matches('/')),
        token,
    ))
}

/// POST one JSON-RPC call; transport errors and non-2xx answers are unhandled in Python here.
async fn zbx_post(s: &S, api: &str, token: &str, body: &Value) -> Res<Value> {
    let resp = s
        .http
        .post(api)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(pyval::dumps_db(body))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| {
            tracing::error!(target: "app.api.trigger_bindings", "zabbix call failed: {}", crate::state::err_name(&e));
            Fail::Unhandled
        })?;
    if !resp.status().is_success() {
        return Err(Fail::Unhandled);
    }
    let b = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
    pyval::loads(&b).map_err(|_| Fail::Unhandled)
}

/// `if "error" in data: raise 502 f"Zabbix API error: {data['error'].get('data', data['error'])}"`.
fn zbx_error(data: &Value) -> Res<()> {
    let Value::Object(m) = data else {
        return Err(Fail::Unhandled);
    };
    if let Some(err) = m.get("error") {
        let Value::Object(e) = err else {
            return Err(Fail::Unhandled);
        };
        let shown = e.get("data").cloned().unwrap_or_else(|| err.clone());
        return http(502, format!("Zabbix API error: {}", py_str(&shown)));
    }
    Ok(())
}

/// `for t in data.get("result", [])`.
fn result_items(data: &Value) -> Res<Vec<Value>> {
    match data.get("result") {
        None => Ok(vec![]),
        Some(Value::Array(a)) => Ok(a.clone()),
        Some(Value::Object(m)) if m.is_empty() => Ok(vec![]),
        Some(Value::String(s)) if s.is_empty() => Ok(vec![]),
        _ => Err(Fail::Unhandled),
    }
}

fn obj_of(v: &Value) -> Res<&Map<String, Value>> {
    v.as_object().ok_or(Fail::Unhandled)
}

fn req<'a>(m: &'a Map<String, Value>, k: &str) -> Res<&'a Value> {
    m.get(k).ok_or(Fail::Unhandled)
}

/// `int(x.get("priority", 0) or 0)`.
fn int_or_zero(m: &Map<String, Value>, k: &str) -> Res<i64> {
    match m.get(k) {
        Some(v) if truthy(v) => py_int(v).map(|n| n as i64).map_err(|_| Fail::Unhandled),
        _ => Ok(0),
    }
}

/// First host of a `hosts` list: `hosts[0]` when the list is non-empty.
fn first_host(t: &Map<String, Value>) -> Res<Option<Value>> {
    match t.get("hosts") {
        None => Ok(None),
        Some(h) if !truthy(h) => Ok(None),
        Some(Value::Array(a)) => Ok(a.first().cloned()),
        Some(_) => Err(Fail::Unhandled),
    }
}

fn sublabel(host_name: &Value, tail: &str) -> String {
    if truthy(host_name) {
        format!("{} · {}", py_str(host_name), tail)
    } else {
        tail.to_string()
    }
}

pub async fn search_triggers(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let q = c.query_last("q").unwrap_or_default();
    let mut limit = 20i128;
    if let Some(raw) = c.query_last("limit") {
        match check_int_query(&raw, "limit") {
            Ok(n) => limit = n,
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    let s = &c.s;
    let (api, token) = zbx_creds(s).await?;
    let mut params = Map::new();
    params.insert(
        "output".into(),
        json!(["triggerid", "description", "priority"]),
    );
    params.insert("selectHosts".into(), json!(["hostid", "name"]));
    params.insert("sortfield".into(), json!("priority"));
    params.insert("sortorder".into(), json!("DESC"));
    params.insert("limit".into(), json!(limit.clamp(1, 50) as i64));
    if !py_strip(&q).is_empty() {
        // No searchWildcardsEnabled: Zabbix's default is already a case-insensitive substring match.
        params.insert("search".into(), json!({"description": py_strip(&q)}));
    }
    let data = zbx_post(
        s,
        &api,
        &token,
        &json!({"jsonrpc": "2.0", "method": "trigger.get", "id": 1, "params": Value::Object(params)}),
    )
    .await?;
    zbx_error(&data)?;
    let mut out = vec![];
    for t in result_items(&data)? {
        let t = obj_of(&t)?;
        let id = req(t, "triggerid")?.clone();
        let host_name = match first_host(t)? {
            Some(h) => req(obj_of(&h)?, "name")?.clone(),
            None => json!(""),
        };
        let prio_raw = t.get("priority").cloned().unwrap_or(json!(0));
        let sub = sublabel(&host_name, &format!("sev {}", py_str(&prio_raw)));
        out.push(json!({
            "id": id,
            "label": t.get("description").cloned().unwrap_or(json!("")),
            "sublabel": sub,
            "host_name": host_name,
            "priority": int_or_zero(t, "priority")?,
        }));
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn live_problems(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let q = c.query_last("q").unwrap_or_default();
    let (mut limit, mut min_severity) = (20i128, 0i128);
    if let Some(raw) = c.query_last("limit") {
        match check_int_query(&raw, "limit") {
            Ok(n) => limit = n,
            Err(e) => d.errs.push(e),
        }
    }
    if let Some(raw) = c.query_last("min_severity") {
        match check_int_query(&raw, "min_severity") {
            Ok(n) => min_severity = n,
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    let s = &c.s;
    let (api, token) = zbx_creds(s).await?;
    // problem.get rejects selectHosts on this Zabbix version: hosts come from a second trigger.get.
    let mut params = Map::new();
    params.insert(
        "output".into(),
        json!(["eventid", "objectid", "name", "severity", "clock"]),
    );
    params.insert("recent".into(), json!(false));
    params.insert("sortfield".into(), json!(["eventid"]));
    params.insert("sortorder".into(), json!("DESC"));
    params.insert("limit".into(), json!(limit.clamp(1, 50) as i64));
    if min_severity != 0 {
        let sev: Vec<i64> = ((min_severity as i64)..6).collect();
        params.insert("severities".into(), json!(sev));
    }
    if !py_strip(&q).is_empty() {
        params.insert("search".into(), json!({"name": py_strip(&q)}));
    }
    let data = zbx_post(
        s,
        &api,
        &token,
        &json!({"jsonrpc": "2.0", "method": "problem.get", "id": 1, "params": Value::Object(params)}),
    )
    .await?;
    zbx_error(&data)?;
    let problems = result_items(&data)?;

    let mut trigger_ids: Vec<String> = vec![];
    for p in &problems {
        let p = obj_of(p)?;
        if let Some(o) = p.get("objectid").filter(|v| truthy(v)) {
            let Value::String(o) = o else {
                return Err(Fail::Unhandled);
            };
            trigger_ids.push(o.clone());
        }
    }
    trigger_ids.sort();
    trigger_ids.dedup();
    let mut host_by_trigger: Vec<(String, Value)> = vec![];
    if !trigger_ids.is_empty() {
        let data2 = zbx_post(
            s,
            &api,
            &token,
            &json!({"jsonrpc": "2.0", "method": "trigger.get", "id": 2,
                "params": {"triggerids": trigger_ids, "output": ["triggerid"], "selectHosts": ["hostid", "name"]}}),
        )
        .await?;
        let Value::Object(m2) = &data2 else {
            return Err(Fail::Unhandled);
        };
        if !m2.contains_key("error") {
            for t in result_items(&data2)? {
                let t = obj_of(&t)?;
                if let Some(h) = first_host(t)? {
                    let key = match req(t, "triggerid")? {
                        Value::String(k) => k.clone(),
                        _ => return Err(Fail::Unhandled),
                    };
                    host_by_trigger.retain(|(k, _)| *k != key);
                    host_by_trigger.push((key, h));
                }
            }
        }
    }

    let mut out = vec![];
    for p in &problems {
        let p = obj_of(p)?;
        let objectid = p.get("objectid").cloned().unwrap_or(json!(""));
        let host = match &objectid {
            Value::String(k) => host_by_trigger
                .iter()
                .find(|(x, _)| x == k)
                .map(|(_, h)| h.clone()),
            _ => None,
        }
        .unwrap_or_else(|| json!({}));
        let host = obj_of(&host)?;
        let host_name = host.get("name").cloned().unwrap_or(json!(""));
        let severity = int_or_zero(p, "severity")?;
        let eventid = req(p, "eventid")?.clone();
        out.push(json!({
            "id": eventid,
            "label": p.get("name").cloned().unwrap_or(json!("")),
            "sublabel": sublabel(&host_name, &format!("sev {severity}")),
            "triggerid": objectid,
            "host_name": host_name,
            "hostid": host.get("hostid").cloned().unwrap_or(json!("")),
            "severity": severity,
            "eventid": eventid,
        }));
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn host_for_trigger(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let triggerid = c.query_last("triggerid");
    if triggerid.is_none() {
        d.errs.push(missing_query("triggerid"));
    }
    d.finish()?;
    let triggerid = triggerid.unwrap_or_default();
    let s = &c.s;
    let (api, token) = zbx_creds(s).await?;
    let data = zbx_post(
        s,
        &api,
        &token,
        &json!({"jsonrpc": "2.0", "method": "trigger.get", "id": 1,
            "params": {"triggerids": [triggerid], "output": ["triggerid"], "selectHosts": ["hostid", "name"]}}),
    )
    .await?;
    zbx_error(&data)?;
    let items = match data.get("result") {
        None => vec![],
        Some(Value::Array(a)) => a.clone(),
        _ => return Err(Fail::Unhandled),
    };
    let hosts = match items.first() {
        None => None,
        Some(t) => first_host(obj_of(t)?)?,
    };
    let Some(h) = hosts else {
        return http(404, "trigger has no associated host in Zabbix");
    };
    let h = obj_of(&h)?;
    Ok(json_response(
        200,
        &json!({"zabbix_hostid": req(h, "hostid")?, "zabbix_host_name": h.get("name").cloned().unwrap_or(json!(""))}),
    ))
}
