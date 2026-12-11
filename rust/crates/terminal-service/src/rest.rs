//! The session-lifecycle REST routes (api/sessions.py, api/internal.py, main.py's /health,
//! /metrics and plugin list) and the dependency chain they share (deps.py).
//!
//! Order of events in every handler is FastAPI's: a body that does not parse wins over everything,
//! then the router's service-token dependency, then the endpoint's user dependencies (each raises
//! at once), then validation of the endpoint's own query/body parameters (one 422 listing all).

use crate::db::{self, Sess};
use crate::fapi::{self, http, Body_, Fail, Fields, Res, VErr};
use crate::pyjwt::{decode_hs256, JwtErr};
use crate::pyval::{self, py_str, truthy};
use crate::up::{self, audit, identity_get, inventory_get, safe_path_id};
use crate::{Req, S};
use axum::response::Response;
use chrono::Utc;
use serde_json::{json, Value};

// ---------------------------------------------------------------- deps.py

/// `require_service_token`.
pub fn service_token(s: &S, req: &Req) -> Res<()> {
    let Some(tok) = req.h("x-service-token").filter(|t| !t.is_empty()) else {
        return http(401, "missing X-Service-Token");
    };
    match decode_hs256(
        &tok,
        crate::SERVICE,
        &s.cfg.service_jwt_secret,
        Utc::now().timestamp() as i128,
    ) {
        Ok(_) => Ok(()),
        Err(JwtErr::Invalid(m)) => http(401, format!("invalid service token: {m}")),
        Err(JwtErr::Unhandled) => Err(Fail::Unhandled),
    }
}

/// `current_user_id`.
pub fn user_id(req: &Req) -> Res<String> {
    match req.h("x-user-id") {
        Some(u) if !u.is_empty() => Ok(u),
        _ => http(401, "missing X-User-Id"),
    }
}
pub fn username(req: &Req) -> String {
    req.h("x-user-name").unwrap_or_default()
}
pub fn role(req: &Req) -> String {
    req.h("x-user-role")
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "user".into())
}
pub fn is_admin(role: &str) -> bool {
    role == "admin" || role == "superadmin"
}
pub fn elevated_until(req: &Req) -> String {
    req.h("x-elevated-until").unwrap_or_default()
}

pub fn elevation_active(v: &str) -> Res<bool> {
    sr_elevation::elevation_active(v).map_err(|_| Fail::Unhandled)
}

// ---------------------------------------------------------------- Python value helpers

/// `d.get(key)` on a decoded JSON value; a non-object is the AttributeError Python dies on.
pub fn pget<'a>(v: &'a Value, key: &str) -> Res<Option<&'a Value>> {
    match v {
        Value::Object(m) => Ok(m.get(key)),
        _ => Err(Fail::Unhandled),
    }
}

/// `d.get(key) or default`.
pub fn pget_or(v: &Value, key: &str, default: Value) -> Res<Value> {
    Ok(match pget(v, key)? {
        Some(x) if truthy(x) => x.clone(),
        _ => default,
    })
}

/// `needle in container`.
pub fn py_in(needle: &str, container: &Value) -> Res<bool> {
    match container {
        Value::Array(a) => Ok(a.iter().any(|x| x.as_str() == Some(needle))),
        Value::String(s) => Ok(s.contains(needle)),
        Value::Object(m) => Ok(m.contains_key(needle)),
        _ => Err(Fail::Unhandled),
    }
}

pub fn py_len(v: &Value) -> Res<usize> {
    match v {
        Value::Array(a) => Ok(a.len()),
        Value::String(s) => Ok(s.chars().count()),
        Value::Object(m) => Ok(m.len()),
        _ => Err(Fail::Unhandled),
    }
}

/// `authz_resolve.get("credential_ids") or ([x["credential_id"]] if x.get("credential_id") else [])`
pub fn cred_ids(resolve: &Value) -> Res<Value> {
    let ids = pget(resolve, "credential_ids")?;
    if let Some(i) = ids.filter(|i| truthy(i)) {
        return Ok(i.clone());
    }
    match pget(resolve, "credential_id")? {
        Some(c) if truthy(c) => Ok(json!([c])),
        _ => Ok(json!([])),
    }
}

/// Iterating a decoded JSON value as Python would (a list; a str yields its characters).
fn py_iter(v: &Value) -> Res<Vec<Value>> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::String(s) => Ok(s.chars().map(|c| json!(c.to_string())).collect()),
        Value::Object(m) => Ok(m.keys().map(|k| json!(k)).collect()),
        _ => Err(Fail::Unhandled),
    }
}

fn ok(v: &Value) -> Response {
    fapi::json_response(200, v)
}

fn db_err(e: sqlx::Error) -> Fail {
    tracing::error!("database error: {e}");
    Fail::Unhandled
}

// ---------------------------------------------------------------- main.py

pub async fn health(s: &S) -> Response {
    let db_ok = sqlx::query("SELECT 1").execute(&s.db).await.is_ok();
    ok(&json!({"status": if db_ok {"ok"} else {"degraded"}, "db": db_ok}))
}

pub fn metrics(s: &S) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let up = s.started.elapsed().map(|d| d.as_secs_f64()).unwrap_or(0.0);
    ok(&json!({
        "requests_total": s.requests.load(Relaxed),
        "errors_total": s.errors.load(Relaxed),
        "uptime_seconds": (up * 100.0).round() / 100.0,
    }))
}

pub fn plugins(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    // The discovered registry of the Python service: one command-filter matcher, no session brokers.
    Ok(ok(&json!({
        "service": "terminal-service",
        "plugins": [{
            "axis": "command_filters",
            "axis_label": "Command-filter matchers",
            "name": "regex",
            "service": "terminal-service",
            "module": "app.plugins.command_filters.regex_filter",
            "class": "RegexCommandFilterMatcher",
            "summary": "Matches a terminal command string against a command-group pattern set.",
            "togglable": true,
            "locked_reason": "",
        }],
    })))
}

// ---------------------------------------------------------------- GET /ssh/hosts

pub async fn hosts(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let authz = identity_get(
        s,
        "/internal/authz/host-ids",
        &[("user_id", &uid), ("strict", "true")],
    )
    .await
    .map_err(up::UpErr::into_fail)?;
    let allowed = pget_or(&authz, "host_ids", json!([]))?;
    if !truthy(&allowed) {
        return Ok(ok(&json!([])));
    }
    let mut out: Vec<Value> = vec![];
    for host_id in py_iter(&allowed)? {
        let hid = py_str(&host_id);
        // httpx's query encoding of a non-string value: None -> "", True/False -> "true"/"false"
        let hid_q = match &host_id {
            Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            _ => hid.clone(),
        };
        let resolve = match identity_get(
            s,
            "/internal/authz/resolve",
            &[("user_id", &uid), ("host_id", &hid_q)],
        )
        .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        let actions = pget_or(&resolve, "actions", json!([]))?;
        if truthy(&actions) && !py_in("ssh", &actions)? {
            continue;
        }
        let ids = cred_ids(&resolve)?;
        if !truthy(&ids) && !py_in("manual_account", &actions)? {
            continue;
        }
        if !safe_path_id(&hid) {
            continue;
        }
        let mut host = match inventory_get(s, &format!("/hosts/{hid}"), None).await {
            Ok(h) => h,
            Err(_) => continue,
        };
        let Value::Object(m) = &mut host else {
            return Err(Fail::Unhandled);
        };
        m.insert("login_count".into(), json!(py_len(&ids)?));
        m.insert(
            "manual_allowed".into(),
            json!(py_in("manual_account", &actions)?),
        );
        out.push(host);
    }
    // sorted by (name or "").lower(), stable
    let mut keyed = Vec::with_capacity(out.len());
    for h in out {
        let name = match pget(&h, "name")? {
            Some(n) if truthy(n) => match n {
                Value::String(x) => x.to_lowercase(),
                _ => return Err(Fail::Unhandled),
            },
            _ => String::new(),
        };
        keyed.push((name, h));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ok(&Value::Array(keyed.into_iter().map(|(_, h)| h).collect())))
}

// ---------------------------------------------------------------- GET /ssh/credentials

pub async fn credentials(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let Some(host_id) = req.q("host_id") else {
        return Err(Fail::Validation(vec![fapi::missing_query("host_id")]));
    };
    let resolve = identity_get(
        s,
        "/internal/authz/resolve",
        &[("user_id", &uid), ("host_id", &host_id)],
    )
    .await
    .map_err(up::UpErr::into_fail)?;
    let actions = pget_or(&resolve, "actions", json!([]))?;
    if truthy(&actions) && !py_in("ssh", &actions)? {
        return Ok(ok(&json!({"credentials": [], "manual_allowed": false})));
    }
    let ids = cred_ids(&resolve)?;
    let mut out = vec![];
    for cid in py_iter(&ids)? {
        let c = py_str(&cid);
        if !safe_path_id(&c) {
            continue;
        }
        // Metadata only: rendering a picker is not a secret access.
        let meta = match inventory_get(s, &format!("/internal/credentials/{c}"), Some(&uid)).await {
            Ok(m) => m,
            Err(up::UpErr::Status(..)) => continue,
            Err(e) => return Err(e.into_fail()),
        };
        let username = pget(&meta, "username")?.cloned().unwrap_or(json!(""));
        let name = match pget(&meta, "name")? {
            Some(n) if truthy(n) => n.clone(),
            _ => username.clone(),
        };
        let is_default = pget(&meta, "is_default")?.is_some_and(truthy);
        let is_sudo = pget(&meta, "is_sudo")?.is_some_and(truthy);
        out.push(json!({"id": cid, "username": username, "name": name,
                        "is_default": is_default, "is_sudo": is_sudo}));
    }
    let manual_allowed = py_in("manual_account", &actions)?;
    Ok(ok(&json!({"credentials": out, "manual_allowed": manual_allowed})))
}

// ---------------------------------------------------------------- POST /ssh/sessions

pub async fn create_session(s: &S, req: &Req, raw: axum::body::Bytes) -> Res<Response> {
    let body = fapi::read_body(&req.headers, &raw)?;
    service_token(s, req)?;
    let uid = user_id(req)?;
    let uname = username(req);
    let role = role(req);
    let elevated = elevated_until(req);
    // payload: SessionCreate
    let (host_id, credential_id, gateway_id) = {
        if let Some(e) = fapi::model_input_error(&body) {
            return Err(Fail::Validation(vec![e]));
        }
        let Body_::Json(Value::Object(obj)) = &body else {
            return Err(Fail::Unhandled);
        };
        let mut f = Fields::new(obj);
        let h = f.req_str("host_id", None, None);
        let c = f.opt_str("credential_id");
        let g = f.opt_str("gateway_id");
        if !f.errs.is_empty() {
            return Err(Fail::Validation(f.errs));
        }
        (h.unwrap(), c.unwrap(), g.unwrap())
    };
    let client_ip = req
        .h("x-real-ip")
        .unwrap_or_else(|| req.peer.map(|p| p.to_string()).unwrap_or_default());

    // 0. Kiosk binding: narrows, never widens.
    let kiosk_host_id = req.h("x-kiosk-host-id").filter(|k| !k.is_empty());
    if let Some(k) = &kiosk_host_id {
        if &host_id != k {
            return http(403, "kiosk session is bound to a different host");
        }
    }

    // 1. PAM check: strict, never role alone, unless an admin holds an active JIT elevation.
    let authz = identity_get(
        s,
        "/internal/authz/host-ids",
        &[("user_id", &uid), ("strict", "true")],
    )
    .await
    .map_err(up::UpErr::into_fail)?;
    let allowed = pget_or(&authz, "host_ids", json!([]))?;
    let mut elevation_used = false;
    let listed = match pget(&authz, "host_ids")? {
        Some(v) => py_in(&host_id, v)?,
        None => false,
    };
    let _ = allowed;
    if !listed {
        if is_admin(&role) && elevation_active(&elevated)? {
            elevation_used = true;
        } else {
            return http(403, "not authorized for this host");
        }
    }

    // 2. Login-ACL check
    let now_iso = format!("{}+00:00", Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f"));
    let acl = identity_get(
        s,
        "/internal/login-acls/check",
        &[("user_id", &uid), ("ip", &client_ip), ("now_iso", &now_iso)],
    )
    .await
    .map_err(up::UpErr::into_fail)?;
    if !pget(&acl, "allowed")?.map(truthy).unwrap_or(true) {
        let rule = pget(&acl, "matched_rule")?.map(py_str).unwrap_or("None".into());
        return http(403, format!("login denied by ACL: {rule}"));
    }

    // 3. "ssh" must be permitted, and the credential must be one the grant names.
    if !safe_path_id(&host_id) {
        return http(400, "invalid host_id");
    }
    let resolve = identity_get(
        s,
        "/internal/authz/resolve",
        &[("user_id", &uid), ("host_id", &host_id)],
    )
    .await
    .map_err(up::UpErr::into_fail)?;
    let actions = match pget(&resolve, "actions")? {
        Some(a) => a.clone(),
        None => json!([]),
    };
    if truthy(&actions) && !py_in("ssh", &actions)? && !elevation_used {
        return http(403, "ssh action not permitted for this host");
    }
    let authorized = cred_ids(&resolve)?;
    let mut credential_id = credential_id;
    if let Some(c) = credential_id.as_ref().filter(|c| !c.is_empty()) {
        if !py_in(c, &authorized)? && !elevation_used {
            return http(403, "credential not authorized for this host");
        }
    } else {
        credential_id = match &authorized {
            a if truthy(a) => py_iter(a)?.first().map(py_str),
            _ => None,
        };
    }
    let Some(credential_id) = credential_id.filter(|c| !c.is_empty()) else {
        if elevation_used {
            return http(
                400,
                "elevated access requires an explicit credential_id — no authorization exists to auto-resolve one",
            );
        }
        return http(
            403,
            "no authorized credential for this host — request access in Admin → Authorizations",
        );
    };

    // 4. host metadata
    let host_data = inventory_get(s, &format!("/hosts/{host_id}"), None)
        .await
        .map_err(up::UpErr::into_fail)?;
    let host_name = match pget(&host_data, "name")? {
        None => String::new(),
        Some(Value::String(n)) => n.clone(),
        Some(_) => return Err(Fail::Unhandled),
    };

    // 6. Kiosk: one live session per user and bound host; a drop within 2 minutes reuses the row.
    if kiosk_host_id.is_some() {
        let prior = db::latest_for(&s.db, &uid, &host_id).await.map_err(db_err)?;
        if let Some(p) = &prior {
            if p.status == "active" || p.status == "pending" {
                return http(403, "a kiosk session is already active for this host");
            }
            if p.status == "closed" {
                if let Some(ended) = p.ended_at {
                    if Utc::now() - ended < chrono::Duration::minutes(2) {
                        let row = db::reopen(&s.db, &p.id, &credential_id, gateway_id.as_deref(), &client_ip)
                            .await
                            .map_err(db_err)?;
                        audit(
                            s,
                            &uid,
                            &uname,
                            "session.kiosk_reuse",
                            "ssh_session",
                            &row.id,
                            json!({"host_id": host_id, "host_name": host_name}),
                            &client_ip,
                            Some(&row.id),
                            "success",
                        )
                        .await;
                        return Ok(fapi::json_response(201, &row.out()));
                    }
                }
            }
        }
    }

    // 7. Create the row (status=pending; the WebSocket handler flips it to active).
    let row = db::insert(
        &s.db,
        &uid,
        &uname,
        &host_id,
        &host_name,
        &credential_id,
        gateway_id.as_deref(),
        &client_ip,
        elevation_used,
    )
    .await
    .map_err(db_err)?;
    audit(
        s,
        &uid,
        &uname,
        "session.create",
        "ssh_session",
        &row.id,
        json!({"host_id": host_id, "host_name": host_name, "elevation_used": elevation_used}),
        &client_ip,
        Some(&row.id),
        "success",
    )
    .await;
    Ok(fapi::json_response(201, &row.out()))
}

// ---------------------------------------------------------------- GET /ssh/sessions ...

pub async fn list_sessions(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let role = role(req);
    let status_filter = req.q("status_filter").filter(|v| !v.is_empty());
    let host_id = req.q("host_id").filter(|v| !v.is_empty());
    let user_filter = req.q("user_id_filter").filter(|v| !v.is_empty());
    let owner = if !is_admin(&role) {
        Some(uid)
    } else {
        user_filter
    };
    let rows = db::list(&s.db, owner.as_deref(), host_id.as_deref(), status_filter.as_deref())
        .await
        .map_err(db_err)?;
    Ok(ok(&Value::Array(rows.iter().map(Sess::out).collect())))
}

/// The session row, the 404 and the owner-or-admin 403 shared by the per-session routes.
async fn owned(s: &S, req: &Req, uid: &str, role: &str) -> Res<Sess> {
    let id = &req.params[0];
    let Some(row) = db::get(&s.db, id).await.map_err(db_err)? else {
        return http(404, "session not found");
    };
    if !is_admin(role) && row.user_id != uid {
        return http(403, "forbidden");
    }
    Ok(row)
}

pub async fn get_session(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let role = role(req);
    let row = owned(s, req, &uid, &role).await?;
    Ok(ok(&row.out()))
}

pub async fn session_commands(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let role = role(req);
    let row = owned(s, req, &uid, &role).await?;
    let cmds = db::commands(&s.db, &row.id).await.map_err(db_err)?;
    Ok(ok(&Value::Array(cmds)))
}

pub async fn terminate_session(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let uid = user_id(req)?;
    let uname = username(req);
    let role = role(req);
    let row = owned(s, req, &uid, &role).await?;
    db::terminate(&s.db, &row.id).await.map_err(db_err)?;
    // Signal the WebSocket handler (if it runs in this process) to close the connection.
    let ev = s.terminate_events.lock().unwrap().get(&row.id).cloned();
    if let Some(ev) = ev {
        ev.set();
    }
    audit(
        s,
        &uid,
        &uname,
        "session.terminate",
        "ssh_session",
        &row.id,
        json!({"terminated_by": uid}),
        "",
        None,
        "success",
    )
    .await;
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = axum::http::StatusCode::NO_CONTENT;
    // FastAPI's default response class still names its media type on an empty 204
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

/// POST /internal/ssh/sessions/terminate-by-user: identity-service's deprovisioning webhook.
/// Service-token only; always acts on the explicit target, never on "the caller".
pub async fn terminate_by_user(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let Some(target) = req.q("target_user_id") else {
        return Err(Fail::Validation(vec![fapi::missing_query("target_user_id")]));
    };
    // What is LIVE is ended first and from memory, whatever the rows say: every terminate event
    // registered to the user, every spectator socket of theirs, every control they hold over
    // someone else's session. Then the rows.
    let set_event = |id: &str| {
        let ev = s.terminate_events.lock().unwrap().get(id).cloned();
        if let Some(ev) = ev {
            ev.set();
        }
    };
    let mut live = crate::term::live_sessions_of(s, &target);
    for id in &live {
        set_event(id);
    }
    crate::spectate::kick_user(s, &target);
    let controls: Vec<_> = s.controls.lock().unwrap().values().cloned().collect();
    let released: Vec<_> = controls
        .into_iter()
        .filter_map(|c| c.release_named(&target).map(|name| (c, name)))
        .collect();

    let rows = db::live_of_user(&s.db, &target).await.map_err(db_err)?;
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    for id in &ids {
        set_event(id);
    }
    // a session that connected while the rows were read
    for id in crate::term::live_sessions_of(s, &target) {
        if !live.contains(&id) {
            set_event(&id);
            live.push(id);
        }
    }
    if !ids.is_empty() {
        db::terminate_many(&s.db, &ids).await.map_err(db_err)?;
    }
    for (ctl, name) in &released {
        ctl.notify(&format!("\r\n\x1b[33m[SeyalRun]\x1b[0m {name} disconnected; control released.\r\n")).await;
    }
    // live sessions whose row was not active/pending (their handler writes the end)
    let mut extra: Vec<String> = live.into_iter().filter(|id| !ids.contains(id)).collect();
    extra.sort();
    let mut ended: Vec<(String, String)> = rows.iter().map(|r| (r.id.clone(), r.username.clone())).collect();
    if !extra.is_empty() {
        let more = db::by_ids(&s.db, &extra).await.map_err(db_err)?;
        ended.extend(more.into_iter().map(|r| (r.id, r.username)));
    }
    for (id, uname) in &ended {
        audit(
            s,
            &target,
            uname,
            "session.terminate",
            "ssh_session",
            id,
            json!({"terminated_by": "deprovision_webhook"}),
            "",
            None,
            "success",
        )
        .await;
    }
    Ok(ok(&json!({"terminated": ended.len()})))
}

pub async fn internal_session(s: &S, req: &Req) -> Res<Response> {
    service_token(s, req)?;
    let Some(row) = db::get(&s.db, &req.params[0]).await.map_err(db_err)? else {
        return http(404, "session not found");
    };
    Ok(ok(&row.info()))
}

#[allow(dead_code)]
fn _unused(_: VErr) {
    let _ = pyval::py_strip;
}
