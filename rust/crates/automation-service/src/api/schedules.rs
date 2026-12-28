//! app/api/schedules.py.

use super::projects::{no_content, writer};
use crate::attribution::with_editor;
use crate::deps::Deps;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{self, db_err, get_schedule, now, Schedule, SCHEDULE_COLS};
use crate::pyval::{dumps_db, py_str};
use crate::Ctx;
use axum::response::Response;
use chrono::Utc;
use chrono_tz::Tz;
use serde_json::{json, Map, Value};

/// `_check_override`: "_" params are set by this service, a schedule may not store one.
fn check_override(p: &Map<String, Value>) -> Res<()> {
    let mut bad: Vec<&String> = p.keys().filter(|k| k.starts_with('_')).collect();
    bad.sort();
    if bad.is_empty() {
        return Ok(());
    }
    let joined = bad.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
    let cut: String = joined.chars().take(200).collect();
    http(400, format!("reserved parameter name(s): {cut}"))
}

/// `_authorize_author`: whoever creates or changes a schedule is held to what they could run
/// themselves right now (run_authz, real role), and only a superadmin stores an ansible_*
/// override. The scheduler asks again, for everyone on record, each time the schedule fires.
async fn authorize_author(c: &Ctx, user_id: &str, job_template_id: &str, params_override: &Value) -> Res<()> {
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");
    let names = params_override.as_object().map(crate::params::reserved_vars).unwrap_or_default();
    if !names.is_empty() && real_role.as_deref() != Some("superadmin") {
        return http(403, crate::params::reserved_refusal(&names));
    }
    let Some(tmpl) = models::get_template(&c.s.db, job_template_id).await? else {
        return Ok(());
    };
    let mut params = tmpl.default_params.as_object().cloned().unwrap_or_default();
    if let Value::Object(o) = params_override {
        params.extend(o.clone());
    }
    let mut legs = vec![crate::run_authz::Leg {
        target_host_ids: tmpl.host_ids(),
        mode: Some("default".into()),
        pinned_credential_id: tmpl.credential_id.clone().map(Value::String),
        params: Some(Value::Object(params)),
        action_type: Some(tmpl.action_type.clone()),
        ..Default::default()
    }];
    legs.extend(crate::run_authz::template_legs(&c.s, &tmpl).await?);
    crate::run_authz::authorize_run(&c.s, real_role.as_deref(), user_id, &legs).await
}

fn utc_now() -> chrono::DateTime<Tz> {
    Utc::now().with_timezone(&Tz::UTC)
}

/// `croniter(expr, now).get_next(datetime)` in UTC; an expression croniter cannot step is an
/// unhandled exception (500).
fn next_run(expr: &str) -> Res<chrono::DateTime<Utc>> {
    crate::cron::next_after(expr, utc_now())
        .map(|d| d.with_timezone(&Utc))
        .ok_or(Fail::Unhandled)
}

pub async fn list_schedules(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    let q = format!("SELECT {SCHEDULE_COLS} FROM za_schedules ORDER BY created_at DESC");
    let rows = sqlx::query(&q).fetch_all(&c.s.db).await.map_err(db_err)?;
    let mut out = vec![];
    for r in rows {
        out.push(Schedule::from_row(&r).map_err(db_err)?.out());
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_schedule(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let job_template_id = f.req_str("job_template_id", None, None);
        let name = f.req_str("name", None, None);
        let cron = f.req_str("cron_expression", None, None);
        let tz = f.def_str("timezone", "UTC", None);
        let po = f.def_dict("params_override");
        let enabled = f.def_bool("enabled", true);
        if f.errs.is_empty() {
            parsed = Some((job_template_id, name, cron, tz, po, enabled));
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let (Some(job_template_id), Some(name), Some(cron), Some(tz), Some(po), Some(enabled)) =
        parsed.ok_or(Fail::Unhandled)?
    else {
        return Err(Fail::Unhandled);
    };
    if !crate::cron::is_valid(&cron) {
        return http(400, "invalid cron_expression");
    }
    check_override(&po)?;
    authorize_author(c, &user_id, &job_template_id, &Value::Object(po.clone())).await?;
    let next = next_run(&cron)?;
    let id = models::new_id();
    sqlx::query(
        "INSERT INTO za_schedules (id, job_template_id, name, cron_expression, timezone, params_override, \
         enabled, next_run_at, created_by, editor_ids, created_at) \
         VALUES ($1,$2,$3,$4,$5,$6::text::json,$7,$8,$9,$10::text::json,$11)",
    )
    .bind(&id)
    .bind(&job_template_id)
    .bind(&name)
    .bind(&cron)
    .bind(&tz)
    .bind(dumps_db(&Value::Object(po)))
    .bind(enabled)
    .bind(next)
    .bind(&user_id)
    .bind(dumps_db(&json!([user_id])))
    .bind(now())
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let s = get_schedule(&c.s.db, &id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(201, &s.out()))
}

pub async fn get_schedule_route(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    match get_schedule(&c.s.db, id).await? {
        Some(s) => Ok(json_response(200, &s.out())),
        None => http(404, "Not Found"),
    }
}

pub async fn update_schedule(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    #[allow(clippy::type_complexity)]
    let mut parsed: Option<(
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Map<String, Value>>,
        Option<bool>,
    )> = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let name = f.opt_str("name");
        let cron = f.opt_str("cron_expression");
        let tz = f.opt_str("timezone");
        let po = f.opt_dict("params_override");
        let enabled = f.opt_bool("enabled");
        if f.errs.is_empty() {
            parsed = Some((
                name.flatten(),
                cron.flatten(),
                tz.flatten(),
                po.flatten(),
                enabled.flatten(),
            ));
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let Some(mut s) = get_schedule(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    let (name, cron, tz, po, enabled) = parsed.ok_or(Fail::Unhandled)?;
    // `if payload.cron_expression and not is_valid`: an empty string skips the check (and is stored).
    if let Some(cr) = cron.as_deref().filter(|c| !c.is_empty()) {
        if !crate::cron::is_valid(cr) {
            return http(400, "invalid cron_expression");
        }
    }
    if let Some(p) = &po {
        check_override(p)?;
    }
    // Judged on the schedule as it would be saved; whoever edits it answers for it from now on.
    let judged = po.clone().map(Value::Object).unwrap_or_else(|| s.params_override.clone());
    authorize_author(c, &user_id, &s.job_template_id, &judged).await?;
    if let Some(v) = name {
        s.name = v;
    }
    if let Some(v) = &cron {
        s.cron_expression = v.clone();
    }
    if let Some(v) = tz {
        s.timezone = v;
    }
    if let Some(v) = po {
        s.params_override = Value::Object(v);
    }
    if let Some(v) = enabled {
        s.enabled = v;
    }
    s.editor_ids = Some(Value::Array(with_editor(s.editor_ids.as_ref(), &user_id)));
    if let Some(cr) = cron.as_deref().filter(|c| !c.is_empty()) {
        s.next_run_at = Some(next_run(cr)?);
    }
    sqlx::query(
        "UPDATE za_schedules SET name=$2, cron_expression=$3, timezone=$4, params_override=$5::text::json, \
         enabled=$6, next_run_at=$7, editor_ids=$8::text::json WHERE id=$1",
    )
    .bind(id)
    .bind(&s.name)
    .bind(&s.cron_expression)
    .bind(&s.timezone)
    .bind(dumps_db(&s.params_override))
    .bind(s.enabled)
    .bind(s.next_run_at)
    .bind(s.editor_ids.as_ref().map(dumps_db))
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let s = get_schedule(&c.s.db, id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &s.out()))
}

pub async fn delete_schedule(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let r = sqlx::query("DELETE FROM za_schedules WHERE id = $1 RETURNING id")
        .bind(id)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?;
    if r.is_none() {
        return http(404, "Not Found");
    }
    Ok(no_content())
}

#[allow(dead_code)]
fn _keep(v: &Value) -> String {
    py_str(v)
}
