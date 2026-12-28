//! app/api/rotation.py: rotation policies, history, the manual rotate trigger and the due sweep.

use crate::deps;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{iso_z, isoformat, new_id, now_us, Policy};
use crate::pyval::{self, py_str, truthy};
use crate::state::{err_name, AppState};
use crate::util::Actor;
use crate::Ctx;
use axum::response::Response;
use chrono::{DateTime, Datelike, Duration as CDur, Utc};
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use std::time::Duration;

const AUTOMATION_INTERNAL_AUDIENCE: &str = sr_servicetoken::signed::AUTOMATION_INTERNAL_AUDIENCE;

async fn get_policy(c: &mut PgConnection, cid: &str) -> Res<Option<Policy>> {
    let rows = sqlx::query(&format!("SELECT {} FROM za_rotation_policies WHERE credential_id = $1", Policy::COLS)).bind(cid).fetch_all(&mut *c).await?;
    if rows.len() > 1 {
        return Err(Fail::Unhandled); // MultipleResultsFound
    }
    Ok(match rows.first() {
        Some(r) => Some(Policy::from_row(r)?),
        None => None,
    })
}

fn iso(t: Option<DateTime<Utc>>) -> Value {
    t.map_or(Value::Null, |t| json!(isoformat(t)))
}

fn policy_dict(p: Option<&Policy>, cid: &str, default_days: i64) -> Value {
    match p {
        None => json!({"id": null, "credential_id": cid, "rotation_days": default_days, "rotation_mode": "auto", "enabled": false, "last_rotated_at": null, "next_rotation_due": null}),
        Some(p) => json!({
            "id": p.id, "credential_id": p.credential_id, "rotation_days": p.rotation_days, "rotation_mode": p.rotation_mode,
            "enabled": p.enabled, "last_rotated_at": iso(p.last_rotated_at), "next_rotation_due": iso(p.next_rotation_due),
        }),
    }
}

/// `base + timedelta(days=n)` inside Python's datetime range (else OverflowError, an unhandled 500).
fn add_days(base: DateTime<Utc>, days: i128) -> Res<DateTime<Utc>> {
    let d = i64::try_from(days).ok().and_then(CDur::try_days).ok_or(Fail::Unhandled)?;
    let t = base.checked_add_signed(d).ok_or(Fail::Unhandled)?;
    if !(1..=9999).contains(&t.year()) {
        return Err(Fail::Unhandled);
    }
    Ok(t)
}

pub async fn get_rotation_policy(c: &Ctx, cid: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut conn = c.s.db.acquire().await?;
    let p = get_policy(&mut conn, cid).await?;
    Ok(json_response(200, &policy_dict(p.as_ref(), cid, c.s.cfg.rotation_default_days)))
}

pub async fn put_rotation_policy(c: &Ctx, cid: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    if let Some(e) = model_input_error(&body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = &body else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let days = f.def_int("rotation_days", 90);
    let mode = f.def_str("rotation_mode", "auto", None);
    let enabled = f.def_bool("enabled", true);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (days, mode, enabled) = (days.ok_or(Fail::Unhandled)?, mode.ok_or(Fail::Unhandled)?, enabled.ok_or(Fail::Unhandled)?);
    let mut tx = c.s.db.begin().await?;
    let last: Option<Option<DateTime<Utc>>> = sqlx::query_scalar("SELECT last_rotated_at FROM za_credentials WHERE id = $1").bind(cid).fetch_optional(&mut *tx).await?;
    let Some(cred_last) = last else { return http(404, "credential not found") };
    let policy = get_policy(&mut tx, cid).await?;
    let base = cred_last.unwrap_or_else(now_us);
    let next_due = add_days(base, days)?;
    let days32 = i32::try_from(days).map_err(|_| Fail::Unhandled)?;
    match &policy {
        None => {
            sqlx::query("INSERT INTO za_rotation_policies (id, credential_id, rotation_days, rotation_mode, enabled, last_rotated_at, next_rotation_due) VALUES ($1,$2,$3,$4,$5,$6,$7)")
                .bind(new_id())
                .bind(cid)
                .bind(days32)
                .bind(&mode)
                .bind(enabled)
                .bind(cred_last)
                .bind(next_due)
                .execute(&mut *tx)
                .await?;
        }
        Some(p) => {
            let changed = p.rotation_days != days32 || p.rotation_mode != mode || p.enabled != enabled || p.last_rotated_at != cred_last || p.next_rotation_due != Some(next_due);
            if changed {
                sqlx::query("UPDATE za_rotation_policies SET rotation_days=$1, rotation_mode=$2, enabled=$3, last_rotated_at=$4, next_rotation_due=$5, updated_at=now() WHERE id=$6")
                    .bind(days32)
                    .bind(&mode)
                    .bind(enabled)
                    .bind(cred_last)
                    .bind(next_due)
                    .bind(&p.id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let p = get_policy(&mut conn, cid).await?;
    Ok(json_response(200, &policy_dict(p.as_ref(), cid, c.s.cfg.rotation_default_days)))
}

pub async fn get_history(c: &Ctx, cid: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let rows = sqlx::query("SELECT id, credential_id, rotated_at, rotated_by FROM za_credential_history WHERE credential_id = $1 ORDER BY rotated_at DESC LIMIT 20")
        .bind(cid)
        .fetch_all(&c.s.db)
        .await?;
    let mut out = vec![];
    for r in rows {
        let at: DateTime<Utc> = r.try_get("rotated_at")?;
        let by: Option<String> = r.try_get("rotated_by")?;
        out.push(json!({"id": r.try_get::<String, _>("id")?, "credential_id": r.try_get::<String, _>("credential_id")?, "rotated_at": iso_z(at), "rotated_by": by}));
    }
    Ok(json_response(200, &Value::Array(out)))
}

/// `_DispatchError` or an unhandled failure.
enum Dispatch {
    Err(u16, String),
    Fail(Fail),
}
impl From<Fail> for Dispatch {
    fn from(f: Fail) -> Self {
        Dispatch::Fail(f)
    }
}
impl From<sqlx::Error> for Dispatch {
    fn from(e: sqlx::Error) -> Self {
        Dispatch::Fail(e.into())
    }
}

/// `str(httpx.HTTPError)`: the library's wording is not reproduced beyond the usual cases.
fn httpx_text(e: &reqwest::Error) -> String {
    match err_name(e) {
        "ConnectError" => "All connection attempts failed".into(),
        _ => String::new(),
    }
}

async fn dispatch_rotation(c: &Ctx, cid: &str, triggered_by: &str, template_id: Option<String>) -> Result<Option<Value>, Dispatch> {
    let s: &AppState = &c.s;
    let hosts: Vec<String> = sqlx::query_scalar("SELECT host_id FROM za_credential_host_links WHERE credential_id = $1").bind(cid).fetch_all(&s.db).await?;
    let token = s.token("automation-service");
    let base = &s.cfg.automation_service_url;
    let mut template_id = template_id.filter(|t| !t.is_empty());
    if template_id.is_none() {
        let mut req = s.http.get(format!("{base}/api/v1/job-templates")).header("X-Service-Token", &token).timeout(Duration::from_secs(10));
        if let Some((k, v)) = s.read_header("automation-service")? {
            req = req.header(k, v);
        }
        if let Ok(r) = req.send().await {
            if r.status() == 200 {
                let bytes = r.bytes().await.map_err(|_| Fail::Unhandled)?;
                let doc = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
                let items: Vec<Value> = match doc {
                    Value::Array(a) => a,
                    Value::Object(m) if m.is_empty() => vec![],
                    Value::String(s) if s.is_empty() => vec![],
                    _ => return Err(Fail::Unhandled.into()),
                };
                for t in &items {
                    let Value::Object(t) = t else { return Err(Fail::Unhandled.into()) };
                    let enabled = t.get("enabled").map_or(true, truthy);
                    if t.get("action_type") == Some(&json!("rotate_secret")) && enabled {
                        template_id = Some(match t.get("id") {
                            Some(Value::String(s)) => s.clone(),
                            _ => return Err(Fail::Unhandled.into()),
                        });
                        break;
                    }
                }
            }
        }
    }
    let Some(template_id) = template_id else {
        return Err(Dispatch::Err(400, "No rotate_secret job template configured in Automation".into()));
    };
    let mut req = s
        .http
        .post(format!("{base}/api/v1/internal/job-runs"))
        .header("X-Service-Token", &token)
        .timeout(Duration::from_secs(10))
        .json(&json!({"job_template_id": template_id, "triggered_by": triggered_by, "params": {"subject_credential_id": cid}, "target_host_ids": hosts}));
    if let Some((k, v)) = s.caller_header(AUTOMATION_INTERNAL_AUDIENCE)? {
        req = req.header(k, v);
    }
    let run = match req.send().await {
        Ok(r) => r,
        Err(e) => return Err(Dispatch::Err(502, format!("automation unreachable: {}", httpx_text(&e)))),
    };
    let code = run.status().as_u16();
    let bytes = run.bytes().await.map_err(|_| Fail::Unhandled)?;
    if code != 200 && code != 202 {
        let mut detail = format!("automation dispatch failed ({code})");
        if let Ok(Value::Object(m)) = pyval::loads(&bytes) {
            if let Some(d) = m.get("detail").filter(|d| truthy(d)) {
                detail = format!("automation rejected the rotation: {}", py_str(d));
            }
        }
        if (400..500).contains(&code) {
            return Err(Dispatch::Err(code, detail));
        }
        return Err(Dispatch::Err(502, detail));
    }
    let mut conn = s.db.acquire().await?;
    if let Some(p) = get_policy(&mut conn, cid).await? {
        let due = add_days(now_us(), p.rotation_days as i128)?;
        sqlx::query("UPDATE za_rotation_policies SET next_rotation_due=$1, updated_at=now() WHERE id=$2").bind(due).bind(&p.id).execute(&mut *conn).await?;
    }
    let doc = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
    let Value::Object(m) = doc else { return Err(Fail::Unhandled.into()) };
    Ok(Some(m.get("run_id").cloned().unwrap_or(Value::Null)))
}

pub async fn rotate_now(c: &Ctx, cid: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    if let Some(e) = model_input_error(&body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = &body else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let template_id = f.opt_str("template_id");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let template_id = template_id.ok_or(Fail::Unhandled)?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM za_credentials WHERE id = $1").bind(cid).fetch_optional(&c.s.db).await?;
    if exists.is_none() {
        return http(404, "credential not found");
    }
    let who = a.id.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "admin".into());
    match dispatch_rotation(c, cid, &format!("user:{who}"), template_id).await {
        Ok(run_id) => Ok(json_response(200, &json!({"run_id": run_id, "dispatched": true}))),
        Err(Dispatch::Err(code, d)) => http(code, d),
        Err(Dispatch::Fail(f)) => Err(f),
    }
}

async fn notify_due(c: &Ctx, cred_id: &str, label: &str) -> Res<()> {
    let s: &AppState = &c.s;
    let mut req = s
        .http
        .post(format!("{}/api/v1/internal/notifications", s.cfg.automation_service_url))
        .header("X-Service-Token", s.token("automation-service"))
        .timeout(Duration::from_secs(10))
        .json(&json!({
            "severity": "medium",
            "title": format!("Credential rotation due: {label}"),
            "message": "This credential's rotation policy is set to manual — rotate it in Admin → Credentials.",
            "source_type": "credential_rotation_due",
            "source_id": cred_id,
        }));
    if let Some((k, v)) = s.caller_header(AUTOMATION_INTERNAL_AUDIENCE)? {
        req = req.header(k, v);
    }
    let _ = req.send().await;
    Ok(())
}

pub async fn rotate_due(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    let t = now_us();
    let rows = sqlx::query(
        "SELECT za_credentials.id AS cid, za_credentials.name AS cname, za_credentials.username AS cuser, za_rotation_policies.rotation_mode AS mode \
         FROM za_rotation_policies JOIN za_credentials ON za_credentials.id = za_rotation_policies.credential_id \
         WHERE za_rotation_policies.enabled IS true AND za_rotation_policies.next_rotation_due IS NOT NULL AND za_rotation_policies.next_rotation_due <= $1",
    )
    .bind(t)
    .fetch_all(&c.s.db)
    .await?;
    let (mut rotated, mut notified, mut failed) = (0, 0, 0);
    for r in rows {
        let cid: String = r.try_get("cid")?;
        let mode: String = r.try_get("mode")?;
        if mode == "auto" {
            match dispatch_rotation(c, &cid, "system:rotation_due_sweep", None).await {
                Ok(_) => rotated += 1,
                Err(Dispatch::Err(..)) => failed += 1,
                Err(Dispatch::Fail(f)) => return Err(f),
            }
        } else {
            let name: String = r.try_get("cname")?;
            let user: String = r.try_get("cuser")?;
            notify_due(c, &cid, if name.is_empty() { &user } else { &name }).await?;
            notified += 1;
        }
    }
    Ok(json_response(200, &json!({"rotated": rotated, "notified": notified, "failed": failed})))
}
