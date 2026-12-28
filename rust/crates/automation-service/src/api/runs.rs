//! app/api/job_runs.py (the HTTP routes; the log WebSocket is in ws.rs).

use super::projects::no_content;
use super::templates::accepted;
use crate::approval::{
    caller_waiver, log_action, AuditEntry, PRODUCTION, TEMPLATE, TEMPLATE_VERSION_PARAM, WAIVER_PARAM,
};
use crate::attribution::{accountable_ids, actor_user_id, is_requester, ACCOUNTABLE_PARAM};
use crate::deps::Deps;
use crate::exec::RunRequest;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{self, db_err, get_run, get_template, isoformat, now, Run, Template, RUN_COLS};
use crate::posture::{is_host_op_template, mutating_host_ops};
use crate::params::template_code_params;
use crate::pyval::{dumps_db, py_str, truthy};
use crate::runner::{self, ExecOpts};
use crate::util::{APPROVED_BY_PARAM, HOOK_TEMPLATE_PARAM, NO_RERUN_ACTIONS};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use sqlx::Row;

const FINISHED: [&str; 5] = ["success", "failed", "error", "timeout", "cancelled"];
const NO_TARGETS_DETAIL: &str = "this run has no recorded target hosts; reject it and request it again";

/// `_can_approve`: 'admin' (the default) means admin-or-above; 'superadmin' means superadmin only.
pub fn can_approve(role: &str, approver_role: Option<&str>) -> bool {
    let required = approver_role.filter(|r| !r.is_empty()).unwrap_or("admin");
    if required == "superadmin" {
        return role == "superadmin";
    }
    role == "admin" || role == "superadmin"
}

/// `_out`.
pub fn run_out(r: &Run, tmpl: Option<&Template>) -> Value {
    let params = r.params_map();
    let target_host_ids = match params.get("_target_host_ids").filter(|v| truthy(v)) {
        Some(v) => v.clone(),
        None => Value::Array(tmpl.map(|t| models::list_or_empty(&t.target_host_ids)).unwrap_or_default()),
    };
    let host_credentials = match params.get("_host_credentials").filter(|v| truthy(v)) {
        Some(v) => v.clone(),
        None => json!({}),
    };
    let tb = r.triggered_by.as_str();
    let kind = if tb.contains(':') { tb.split(':').next().unwrap_or("") } else { "" };
    let or_tmpl = |key: &str, t: Option<&Option<String>>| -> Value {
        match params.get(key).filter(|v| truthy(v)) {
            Some(v) => v.clone(),
            None => t.and_then(|x| x.as_ref()).map(|s| json!(s)).unwrap_or(Value::Null),
        }
    };
    let action_type = match tmpl {
        Some(t) => json!(t.action_type),
        None => params.get("action_type").cloned().unwrap_or(Value::Null),
    };
    let mut o = Map::new();
    o.insert("id".into(), json!(r.id));
    o.insert("job_template_id".into(), json!(r.job_template_id));
    o.insert("job_template_name".into(), tmpl.map(|t| json!(t.name)).unwrap_or(Value::Null));
    o.insert("action_type".into(), action_type);
    o.insert("triggered_by".into(), json!(r.triggered_by));
    o.insert("triggered_by_kind".into(), if kind.is_empty() { Value::Null } else { json!(kind) });
    o.insert("triggered_by_user_id".into(), json!(actor_user_id(Some(tb))));
    o.insert("status".into(), json!(r.status));
    o.insert("params".into(), Value::Object(params.clone()));
    o.insert("output_lines".into(), r.output_lines.clone());
    o.insert("exit_code".into(), json!(r.exit_code));
    o.insert("target_host_ids".into(), target_host_ids);
    o.insert("credential_id".into(), or_tmpl("_credential_id", tmpl.map(|t| &t.credential_id)));
    o.insert(
        "subject_credential_id".into(),
        or_tmpl("subject_credential_id", tmpl.map(|t| &t.subject_credential_id)),
    );
    o.insert("host_credentials".into(), host_credentials);
    o.insert(
        "approver_role".into(),
        tmpl.and_then(|t| t.approver_role.clone()).map(|s| json!(s)).unwrap_or(Value::Null),
    );
    o.insert("parent_run_id".into(), json!(r.parent_run_id));
    o.insert(
        "host_results".into(),
        if truthy(&r.host_results) { r.host_results.clone() } else { json!({}) },
    );
    o.insert(
        "diff_summary".into(),
        match &r.diff_summary {
            Some(v) if truthy(v) => v.clone(),
            _ => json!({}),
        },
    );
    o.insert("started_at".into(), models::iso_opt(r.started_at));
    o.insert("ended_at".into(), models::iso_opt(r.ended_at));
    Value::Object(o)
}

/// `_visible`: visible_runs for (run, its template) pairs; 503 when it cannot be checked.
async fn visible(c: &Ctx, user_id: &str, runs: &[(&Run, Option<&Template>)]) -> Res<Vec<bool>> {
    // The real role, defaulting to "user" as get_user_real_role does.
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role").unwrap_or_else(|| "user".to_string());
    let asked: Vec<(String, Vec<String>)> = runs
        .iter()
        .map(|(r, t)| (r.triggered_by.clone(), crate::run_authz::run_targets(&r.params, t.map(|t| &t.target_host_ids))))
        .collect();
    match crate::run_authz::visible_runs(&c.s, Some(real_role.as_str()), user_id, &asked).await {
        Ok(v) => Ok(v),
        Err((status, detail)) => http(status, detail),
    }
}

pub async fn list_runs(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let user_id = d.user_id();
    d.finish()?;
    let mut sql = format!("SELECT {RUN_COLS} FROM za_job_runs WHERE TRUE");
    let mut binds: Vec<String> = vec![];
    for (key, col) in [
        ("job_template_id", "job_template_id"),
        ("status", "status"),
        ("parent_run_id", "parent_run_id"),
    ] {
        if let Some(v) = c.query_last(key).filter(|v| !v.is_empty()) {
            binds.push(v);
            sql.push_str(&format!(" AND {col} = ${}", binds.len()));
        }
    }
    sql.push_str(" ORDER BY started_at DESC LIMIT 200");
    let mut q = sqlx::query(&sql);
    for b in &binds {
        q = q.bind(b);
    }
    let rows = q.fetch_all(&c.s.db).await.map_err(db_err)?;
    let mut runs = vec![];
    for r in &rows {
        runs.push(Run::from_row(r).map_err(db_err)?);
    }
    let mut ids: Vec<String> = runs.iter().map(|r| r.job_template_id.clone()).filter(|i| !i.is_empty()).collect();
    ids.sort();
    ids.dedup();
    let mut tmpls = std::collections::HashMap::new();
    if !ids.is_empty() {
        let q = format!("SELECT {} FROM za_job_templates WHERE id = ANY($1)", models::TEMPLATE_COLS);
        for r in sqlx::query(&q).bind(&ids).fetch_all(&c.s.db).await.map_err(db_err)? {
            let t = Template::from_row(&r).map_err(db_err)?;
            tmpls.insert(t.id.clone(), t);
        }
    }
    // A run record carries its output: a non-admin (real role) gets the runs they started and
    // those on hosts they hold a grant for, nothing else (run_authz, M-2).
    let pairs: Vec<(&Run, Option<&Template>)> = runs.iter().map(|r| (r, tmpls.get(&r.job_template_id))).collect();
    let seen = visible(c, &user_id, &pairs).await?;
    let out: Vec<Value> = pairs.iter().zip(&seen).filter(|(_, ok)| **ok).map(|((r, t), _)| run_out(r, *t)).collect();
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn get_run_route(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    let user_id = d.user_id();
    d.finish()?;
    let Some(run) = get_run(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    let tmpl = if run.job_template_id.is_empty() {
        None
    } else {
        get_template(&c.s.db, &run.job_template_id).await?
    };
    // Somebody else's run on hosts the caller holds no grant for does not exist for them.
    if !visible(c, &user_id, &[(&run, tmpl.as_ref())]).await?[0] {
        return http(404, "Not Found");
    }
    Ok(json_response(200, &run_out(&run, tmpl.as_ref())))
}

pub async fn cancel_run(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    // A signed-in person must be behind a cancel.
    d.require_user()?;
    d.finish()?;
    let Some(run) = get_run(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    if FINISHED.contains(&run.status.as_str()) || run.status == "rejected" {
        return http(400, "run already finished");
    }
    sqlx::query("UPDATE za_job_runs SET status='cancelled', ended_at=$2 WHERE id=$1")
        .bind(id)
        .bind(now())
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    c.s.redis
        .publish(
            &format!("job:{id}:log"),
            r#"{"type": "done", "status": "cancelled", "exit_code": null}"#,
        )
        .await?;
    Ok(no_content())
}

fn targets_of(params: &Map<String, Value>, tmpl: &Template) -> Vec<Value> {
    match params.get("_target_host_ids").filter(|v| truthy(v)) {
        Some(Value::Array(a)) => a.clone(),
        _ => tmpl.host_ids(),
    }
}

fn build_request(tmpl: &Template, params: &Map<String, Value>, targets: &[Value], triggered_by: String) -> RunRequest {
    let credential_id = match params.get("_credential_id") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) => None,
        Some(other) => Some(py_str(other)),
        None => tmpl.credential_id.clone(),
    };
    let mut p = params.clone();
    for (k, v) in template_code_params(tmpl) {
        p.insert(k, v);
    }
    RunRequest {
        action_type: tmpl.action_type.clone(),
        target_host_ids: targets.iter().map(py_str).collect(),
        credential_id,
        params: p,
        triggered_by: Some(triggered_by),
    }
}

fn opts_of(tmpl: &Template) -> ExecOpts {
    ExecOpts {
        timeout_seconds: tmpl.timeout_seconds.map(i64::from),
        template_name: tmpl.name.clone(),
        retry_count: i64::from(tmpl.retry_count),
        retry_delay_seconds: i64::from(tmpl.retry_delay_seconds),
    }
}

pub async fn rerun(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    // A signed-in person must be behind a re-run (the route's own dependency, so it runs
    // before the handler's parameters are resolved).
    d.require_user()?;
    let user_id = d.user_id();
    d.finish()?;
    let Some(orig) = get_run(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    let Some(tmpl) = get_template(&c.s.db, &orig.job_template_id).await? else {
        return http(400, "job template no longer exists");
    };
    if !tmpl.enabled {
        return http(400, "template is disabled");
    }
    if NO_RERUN_ACTIONS.contains(&tmpl.action_type.as_str()) {
        return http(400, "patch and reboot runs cannot be re-run; start them from Patching");
    }
    let mut params = orig.params_map();
    if params.get(HOOK_TEMPLATE_PARAM).is_some_and(truthy) {
        return http(400, "drain and undrain hooks belong to a rollout; use Retry or Release there");
    }
    if !FINISHED.contains(&orig.status.as_str()) {
        return http(400, format!("a run that is {} cannot be re-run", orig.status.replace('_', " ")));
    }
    params.remove(APPROVED_BY_PARAM);
    params.remove(WAIVER_PARAM);
    let prev: Vec<String> = match params.get(ACCOUNTABLE_PARAM) {
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => vec![],
    };
    let actor = actor_user_id(Some(&orig.triggered_by));
    let mut ids: Vec<Option<&str>> = prev.iter().map(|s| Some(s.as_str())).collect();
    ids.push(actor.as_deref());
    ids.push(Some(user_id.as_str()));
    params.insert(
        ACCOUNTABLE_PARAM.into(),
        Value::Array(accountable_ids(ids).into_iter().map(Value::String).collect()),
    );
    if tmpl.action_type == "chain" {
        params.insert("_chain_steps".into(), tmpl.chain_steps.clone());
    }
    let targets = targets_of(&params, &tmpl);
    // Recorded with the new run (a run from before targets were recorded has none): what is
    // gated below is what an approval will start.
    params.insert("_target_host_ids".into(), Value::Array(targets.clone()));
    // A re-run replays targets and credentials somebody else may have chosen: the person
    // pressing Re-run needs their own grant on each (run_authz), as for a first run.
    // x-user-real-role, never the write-vouched role.
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");
    // Replayed ansible_* values that are not the template's own were somebody's choice for the
    // original run: replaying them is a superadmin's to do, as setting them is.
    let chosen = crate::params::caller_reserved_vars(&params, &tmpl.default_params);
    if !chosen.is_empty() && real_role.as_deref() != Some("superadmin") {
        return http(400, crate::params::reserved_refusal(&chosen));
    }
    // The credential is the one the new run will use: the recorded one, else the template's.
    let mut legs = vec![crate::run_authz::Leg {
        target_host_ids: targets.clone(),
        mode: params.get("_credential_mode").and_then(Value::as_str).map(str::to_string),
        credential_id: params.get("_credential_id").cloned(),
        host_credentials: params.get("_host_credentials").cloned(),
        pinned_credential_id: match params.get("_credential_id") {
            Some(v) => Some(v.clone()),
            None => tmpl.credential_id.clone().map(Value::String),
        },
        params: Some(Value::Object(params.clone())),
        action_type: Some(tmpl.action_type.clone()),
    }];
    legs.extend(crate::run_authz::template_legs(&c.s, &tmpl).await?);
    crate::run_authz::authorize_run(&c.s, real_role.as_deref(), &user_id, &legs).await?;
    let production = crate::approval::any_production_hosts(&c.s, &targets).await?;
    let mut gated = tmpl.requires_approval || production;
    let mut skipped: Vec<String> = vec![];
    if tmpl.requires_approval {
        skipped.push(TEMPLATE.into());
    }
    if production {
        skipped.push(PRODUCTION.into());
    }
    if let Some(w) = caller_waiver(&c.headers, &skipped) {
        params.insert(WAIVER_PARAM.into(), w);
        gated = false;
    }
    let new_id = models::new_id();
    if params.get("_run_id").is_some_and(truthy) {
        params.insert("_run_id".into(), json!(new_id));
    }
    let triggered_by = format!("user:{user_id}");
    models::insert_run(
        &c.s.db,
        &new_id,
        &tmpl.id,
        &triggered_by,
        if gated { "pending_approval" } else { "pending" },
        params.clone(),
        None,
    )
    .await?;
    if gated {
        return Ok(accepted(json!({"run_id": new_id, "status": "pending_approval"})));
    }
    let Some(executor) = c.s.registry().get(&tmpl.action_type) else {
        return http(400, format!("no executor for action_type={}", tmpl.action_type));
    };
    let req = build_request(&tmpl, &params, &targets, triggered_by);
    tokio::spawn(runner::execute(c.s.clone(), new_id.clone(), executor, req, opts_of(&tmpl)));
    Ok(accepted(json!({"run_id": new_id, "status": "pending"})))
}

pub async fn approve_run(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.real_role();
    let user_id = d.user_id();
    let username = d.user_name();
    d.finish()?;
    let Some(run) = get_run(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    if run.status != "pending_approval" {
        return http(400, "run is not pending approval");
    }
    let Some(tmpl) = get_template(&c.s.db, &run.job_template_id).await? else {
        return http(400, "job template no longer exists");
    };
    if !can_approve(&role, tmpl.approver_role.as_deref()) {
        return http(403, "insufficient role to approve this run");
    }
    let params = run.params_map();
    let accountable: Vec<String> = match params.get(ACCOUNTABLE_PARAM) {
        Some(Value::Array(a)) => a.iter().map(py_str).collect(),
        _ => vec![],
    };
    if is_requester(Some(&run.triggered_by), Some(&user_id), &accountable) {
        return http(
            403,
            "the requester, or whoever configured the schedule/trigger that started it, cannot approve this run",
        );
    }
    if let Some(planned) = params.get(HOOK_TEMPLATE_PARAM).filter(|v| truthy(v)) {
        if planned.as_str() != Some(tmpl.updated_iso().as_str()) {
            return http(409, "the hook template changed after this run was requested; reject it");
        }
    }
    let Some(requested) = params.get(TEMPLATE_VERSION_PARAM) else {
        return http(409, "this run was requested before an upgrade; reject it and request it again");
    };
    if requested.as_str() != Some(models::template_version(&c.s.db, &tmpl.id).await?.as_str()) {
        return http(409, "the template changed after this run was requested; reject it and request it again");
    }
    // The approval gate was decided on the hosts recorded with the run. One without a record
    // cannot be started on the template's current hosts instead: they need not be the ones
    // that were gated.
    let Some(Value::Array(targets)) = params.get("_target_host_ids").cloned() else {
        return http(409, NO_TARGETS_DETAIL);
    };
    if is_host_op_template(&tmpl.action_type) {
        let hosts = match params.get("_target_host_ids") {
            Some(Value::Array(a)) => a.clone(),
            _ => vec![],
        };
        if let Some(h) = hosts.first() {
            if truthy(h) && !mutating_host_ops(&c.s, &py_str(h), id, "").await?.is_empty() {
                return http(409, "another package or reboot operation is active on this host");
            }
        }
    }
    let approver = tmpl.approver_role.clone().filter(|r| !r.is_empty()).unwrap_or_else(|| "admin".into());
    let requested_by = actor_user_id(Some(&run.triggered_by));
    let r = log_action(
        &c.s,
        AuditEntry {
            user_id: Some(&user_id),
            username: &username,
            action: "job.approve",
            resource_type: "job_run",
            resource_id: id,
            details: json!({"template": tmpl.name, "template_id": tmpl.id, "requested_by": requested_by,
                "accountable_user_ids": accountable, "triggered_by": run.triggered_by, "approver_role": approver}),
            result: Some("success"),
            critical: true,
        },
    )
    .await;
    if r.is_err() {
        return http(503, "approval could not be recorded in the audit log; the run was not started");
    }
    let mut np: Map<String, Value> = params.iter().filter(|(k, _)| k.as_str() != WAIVER_PARAM).map(|(k, v)| (k.clone(), v.clone())).collect();
    np.insert(APPROVED_BY_PARAM.into(), json!(user_id));
    // The transition is atomic, so of two concurrent approvals only one dispatches; the other
    // gets the "not pending" answer.
    let done = sqlx::query(
        "UPDATE za_job_runs SET status='pending', params=$2::text::json WHERE id=$1 AND status='pending_approval'",
    )
    .bind(id)
    .bind(dumps_db(&Value::Object(np.clone())))
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return http(400, "run is not pending approval");
    }
    let Some(executor) = c.s.registry().get(&tmpl.action_type) else {
        return http(400, format!("no executor for action_type={}", tmpl.action_type));
    };
    // The gated hosts, never the template's.
    let req = build_request(&tmpl, &np, &targets, run.triggered_by.clone());
    c.s.live_add(id);
    tokio::spawn(runner::execute(c.s.clone(), id.to_string(), executor, req, opts_of(&tmpl)));
    Ok(accepted(json!({"run_id": id, "status": "pending"})))
}

pub async fn reject_run(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.real_role();
    let user_id = d.user_id();
    let username = d.user_name();
    let mut reason: Option<String> = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        reason = f.def_str("reason", "", None);
        d.errs.extend(f.errs);
    }
    d.finish()?;
    let reason = reason.ok_or(Fail::Unhandled)?;
    let Some(run) = get_run(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    if run.status != "pending_approval" {
        return http(400, "run is not pending approval");
    }
    let tmpl = get_template(&c.s.db, &run.job_template_id).await?;
    let own = !user_id.is_empty() && actor_user_id(Some(&run.triggered_by)).as_deref() == Some(user_id.as_str());
    if !own && !can_approve(&role, tmpl.as_ref().and_then(|t| t.approver_role.as_deref())) {
        return http(403, "insufficient role to reject this run");
    }
    let mut params = run.params_map();
    if !reason.is_empty() {
        params.insert("_rejection_reason".into(), json!(reason));
    }
    // Atomic for the same reason as approve: a run approved meanwhile is not flipped to rejected.
    let done = sqlx::query(
        "UPDATE za_job_runs SET status='rejected', ended_at=$2, params=$3::text::json WHERE id=$1 AND status='pending_approval'",
    )
    .bind(id)
    .bind(now())
    .bind(dumps_db(&Value::Object(params)))
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return http(400, "run is not pending approval");
    }
    let _ = log_action(
        &c.s,
        AuditEntry {
            user_id: Some(&user_id),
            username: &username,
            action: "job.reject",
            resource_type: "job_run",
            resource_id: id,
            details: json!({"template": tmpl.as_ref().map(|t| t.name.clone()), "template_id": run.job_template_id,
                "requested_by": actor_user_id(Some(&run.triggered_by)), "triggered_by": run.triggered_by, "reason": reason}),
            result: Some("success"),
            critical: false,
        },
    )
    .await;
    Ok(json_response(200, &json!({"run_id": id, "status": "rejected"})))
}

#[allow(dead_code)]
fn _k(t: chrono::DateTime<chrono::Utc>) -> String {
    isoformat(t)
}
#[allow(dead_code)]
async fn _q(c: &Ctx) -> Option<String> {
    sqlx::query("select 1").fetch_optional(&c.s.db).await.ok()?.map(|r| r.get::<i32, _>(0).to_string())
}
