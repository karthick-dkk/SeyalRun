//! app/api/projects.py.

use crate::deps::Deps;
use crate::fapi::{http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{self, db_err, get_project, now, Project, PROJECT_COLS};
use crate::Ctx;
use axum::{body::Body, response::Response};
use serde_json::Value;
use sqlx::Row;

const WRITERS: [&str; 3] = ["superadmin", "admin", "automation"];

pub fn writer(role: &str) -> bool {
    WRITERS.contains(&role)
}

pub async fn list_projects(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    let q = format!("SELECT {PROJECT_COLS} FROM za_projects ORDER BY created_at DESC");
    let rows = sqlx::query(&q).fetch_all(&c.s.db).await.map_err(db_err)?;
    let mut out = vec![];
    for r in rows {
        out.push(Project::from_row(&r).map_err(db_err)?.out());
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_project(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let name = f.req_str("name", None, None);
        let description = f.def_str("description", "", None);
        let source_type = f.def_str("source_type", "local", None);
        let git_url = f.def_str("git_url", "", None);
        let git_branch = f.def_str("git_branch", "main", None);
        if f.errs.is_empty() {
            parsed = Some((name, description, source_type, git_url, git_branch));
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let (name, description, source_type, git_url, git_branch) = parsed.ok_or(Fail::Unhandled)?;
    let (name, description, source_type, git_url, git_branch) = (
        name.ok_or(Fail::Unhandled)?,
        description.ok_or(Fail::Unhandled)?,
        source_type.ok_or(Fail::Unhandled)?,
        git_url.ok_or(Fail::Unhandled)?,
        git_branch.ok_or(Fail::Unhandled)?,
    );
    let t = now();
    let id = models::new_id();
    sqlx::query(
        "INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$7)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&description)
    .bind(&source_type)
    .bind(&git_url)
    .bind(&git_branch)
    .bind(t)
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let p = get_project(&c.s.db, &id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(201, &p.out()))
}

pub async fn get_project_route(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.require_user()?;
    d.finish()?;
    match get_project(&c.s.db, id).await? {
        Some(p) => Ok(json_response(200, &p.out())),
        None => http(404, "Not Found"),
    }
}

pub async fn update_project(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let name = f.opt_str("name");
        let description = f.opt_str("description");
        if f.errs.is_empty() {
            parsed = Some((name.flatten(), description.flatten()));
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    if get_project(&c.s.db, id).await?.is_none() {
        return http(404, "Not Found");
    }
    let (name, description) = parsed.ok_or(Fail::Unhandled)?;
    // exclude_none: only what was sent (and not null) changes.
    sqlx::query(
        "UPDATE za_projects SET name = COALESCE($2, name), description = COALESCE($3, description), \
         updated_at = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(description)
    .bind(now())
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let p = get_project(&c.s.db, id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &p.out()))
}

pub async fn delete_project(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let r = sqlx::query("DELETE FROM za_projects WHERE id = $1 RETURNING id")
        .bind(id)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?;
    if r.is_none() {
        return http(404, "Not Found");
    }
    Ok(no_content())
}

pub fn no_content() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = axum::http::StatusCode::NO_CONTENT;
    // FastAPI answers a 204 route with an empty JSONResponse: the media type is still sent.
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    r
}

#[allow(dead_code)]
fn _unused(r: &sqlx::postgres::PgRow) -> Option<String> {
    r.try_get("id").ok()
}
