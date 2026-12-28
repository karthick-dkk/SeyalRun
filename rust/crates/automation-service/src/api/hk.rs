//! app/api/housekeeping.py: the admin API over the housekeeping jobs.
//!
//! Dependency order: the router's service token, then the route's `_require_admin` (which
//! raises 403 on the spot, dropping any collected validation error), then the body.

use crate::deps::Deps;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{db_err, now, HkJob, HK_COLS};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};

/// `_require_admin`.
fn require_admin(d: &Deps) -> Res<()> {
    let role = d.role();
    if role != "admin" && role != "superadmin" {
        return http(403, "admin role required");
    }
    Ok(())
}

async fn job_by_key(c: &Ctx, key: &str) -> Res<Option<HkJob>> {
    let q = format!("SELECT {HK_COLS} FROM za_housekeeping_jobs WHERE job_key = $1");
    match sqlx::query(&q)
        .bind(key)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?
    {
        Some(r) => Ok(Some(HkJob::from_row(&r).map_err(db_err)?)),
        None => Ok(None),
    }
}

pub async fn list_jobs(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    require_admin(&d)?;
    d.finish()?;
    let q = format!("SELECT {HK_COLS} FROM za_housekeeping_jobs ORDER BY display_name");
    let rows = sqlx::query(&q)
        .fetch_all(&c.s.db)
        .await
        .map_err(db_err)?;
    let mut out = vec![];
    for r in rows {
        out.push(HkJob::from_row(&r).map_err(db_err)?.out());
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn update_job(c: &Ctx, key: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    require_admin(&d)?;
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let enabled = f.opt_bool("enabled");
        let cron_override = f.opt_str("cron_override");
        if f.errs.is_empty() {
            parsed = Some((enabled.flatten(), cron_override.flatten()));
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    let (enabled, cron_override) = parsed.ok_or(Fail::Unhandled)?;
    let Some(job) = job_by_key(c, key).await? else {
        return http(404, "job not found");
    };
    // The ORM writes (and bumps updated_at) only when a value really changes.
    let new_enabled = enabled.unwrap_or(job.enabled);
    let (new_override, new_next) = match cron_override {
        Some(o) => (Some(o).filter(|o| !o.is_empty()), None),
        None => (job.cron_override.clone(), job.next_run_at),
    };
    if new_enabled != job.enabled
        || new_override != job.cron_override
        || new_next != job.next_run_at
    {
        sqlx::query(
            "UPDATE za_housekeeping_jobs SET enabled = $2, cron_override = $3, next_run_at = $4, \
             updated_at = $5 WHERE id = $1",
        )
        .bind(&job.id)
        .bind(new_enabled)
        .bind(&new_override)
        .bind(new_next)
        .bind(now())
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    }
    let job = job_by_key(c, key).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &job.out()))
}

pub async fn trigger_job(c: &Ctx, key: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    require_admin(&d)?;
    d.finish()?;
    let Some(job) = job_by_key(c, key).await? else {
        return http(404, "job not found");
    };
    if !job.manual_trigger {
        sqlx::query(
            "UPDATE za_housekeeping_jobs SET manual_trigger = TRUE, updated_at = $2 WHERE id = $1",
        )
        .bind(&job.id)
        .bind(now())
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    }
    Ok(json_response(200, &json!({"job_key": key, "queued": true})))
}
