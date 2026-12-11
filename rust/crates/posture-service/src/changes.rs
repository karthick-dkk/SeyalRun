//! Change requests over HTTP (app/api/changes.py, gateway segment `changes`).
//!
//! Read: anyone the gateway lets through; a caller who does not see every host sees only the
//! CRs they are on. Raise: a writer the policy names as raiser. Edit, postpone, cancel, start,
//! complete, updates: the raiser, the owner or an admin. Policies: admins. Approve / reject /
//! propose: only the mailed links handled by `email-action`.

#![allow(dead_code)]

#[path = "chg_body.rs"]
mod body;

use crate::changes_core as core;
use crate::changes_core::model::{self, cmp_dt, iso_out, PyDt, Row};
use crate::db::{row_map, Dbx};
use crate::deps::{self, Caller};
use crate::fapi::{check_int_query, json_response, Body_, Fail, Res, VErr};
use crate::pystr::{clip, split_ws};
use crate::pyval::{py_strip, truthy};
use crate::Ctx;
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

fn bad<T>(msg: impl Into<String>, code: u16) -> Res<T> {
    Err(Fail::Http(code, msg.into()))
}

// ── output ───────────────────────────────────────────────────────────────────

fn policy_out(p: &Map<String, Value>) -> Value {
    let g = |k: &str| p.get(k).cloned().unwrap_or(Value::Null);
    let or_empty = |k: &str, d: Value| if truthy(&g(k)) { g(k) } else { d };
    let mut me = core::default_mail_events();
    if let Value::Object(o) = g("mail_events") {
        for (k, v) in o {
            me.insert(k, v);
        }
    }
    json!({
        "id": g("id"), "name": g("name"), "activity": g("activity"), "group_ids": or_empty("group_ids", json!([])),
        "required": g("required"), "allowed_types": or_empty("allowed_types", json!(core::TYPES)),
        "notice_hours": g("notice_hours"), "expiry_hours": g("expiry_hours"), "consult_hours": g("consult_hours"),
        "raisers": or_empty("raisers", json!({})), "owners": or_empty("owners", json!({})), "consulted": or_empty("consulted", json!({})),
        "approver_steps": or_empty("approver_steps", json!([])), "notify": or_empty("notify", json!({})),
        "mail_events": Value::Object(me), "priority": g("priority"), "enabled": g("enabled"), "updated_at": iso_out(p.get("updated_at")),
    })
}

fn public_people(people: &Value) -> Value {
    let strip = |us: Option<&Value>| -> Value {
        match us {
            Some(Value::Array(a)) => Value::Array(a.iter().map(|u| json!({"id": u.get("id").cloned().unwrap_or(Value::Null), "name": u.get("name").cloned().unwrap_or(Value::Null)})).collect()),
            _ => json!([]),
        }
    };
    let steps: Vec<Value> = match people.get("steps") {
        Some(Value::Array(a)) => a.iter().map(|s| json!({"name": s.get("name").cloned().unwrap_or(Value::Null), "users": strip(s.get("users"))})).collect(),
        _ => vec![],
    };
    let me = people.get("mail_events").filter(|v| truthy(v)).cloned().unwrap_or_else(|| Value::Object(core::default_mail_events()));
    json!({"raiser": strip(people.get("raiser")), "owner": strip(people.get("owner")), "consulted": strip(people.get("consulted")),
           "notify": strip(people.get("notify")), "steps": steps, "mail_events": me})
}

fn may_manage(cr: &Row, caller: &Caller) -> bool {
    caller.is_admin() || core::is_raiser_side(cr, &caller.user_id)
}

fn on_cr(cr: &Row, user_id: &str) -> bool {
    if core::is_raiser_side(cr, user_id) {
        return true;
    }
    ["consulted", "approvers", "notify"].iter().any(|r| core::role_people(cr, r).iter().any(|u| u.get("id").and_then(|x| x.as_str()) == Some(user_id)))
}

fn cr_out(cr: &Row, caller: Option<&Caller>) -> Value {
    let g = |k: &str| cr.get(k).clone();
    let or_v = |k: &str, d: Value| if truthy(&g(k)) { g(k) } else { d };
    let status = cr.s("status");
    let activity = cr.s("activity");
    let fields: Vec<Value> = core::fields(cr).into_iter().map(|(k, v)| json!({"label": k, "value": v})).collect();
    let mut out = json!({
        "id": g("id"), "number": format!("CR-{}", cr.i("id")), "title": g("title"), "activity": g("activity"),
        "activity_name": core::activity_name(&activity).unwrap_or(&activity), "change_type": g("change_type"),
        "status": g("status"), "status_name": core::status_or(&status), "status_reason": g("status_reason"),
        "risk": g("risk"), "users_notice": g("users_notice"), "purpose": g("purpose"), "services": g("services"),
        "downtime_required": g("downtime_required"), "downtime": g("downtime"), "plan": g("plan"),
        "pre_check": g("pre_check"), "post_check": g("post_check"), "health_check": g("health_check"),
        "rollback": g("rollback"), "window_id": g("window_id"), "planned_start": iso_out(cr.cur.get("planned_start")),
    });
    let rest = json!({
        "planned_end": iso_out(cr.cur.get("planned_end")), "host_ids": or_v("host_ids", json!([])), "group_ids": or_v("group_ids", json!([])),
        "policy_id": g("policy_id"), "owner_id": g("owner_id"), "owner_name": g("owner_name"), "raised_by": g("raised_by"),
        "raised_by_name": g("raised_by_name"), "people": public_people(&or_v("people", json!({}))),
        "current_step": g("current_step"), "steps_total": core::steps_of(cr).len(), "revision": g("revision"),
        "linked_rollout_id": g("linked_rollout_id"), "result": or_v("result", json!({})),
        "submitted_at": iso_out(cr.cur.get("submitted_at")), "approved_at": iso_out(cr.cur.get("approved_at")), "started_at": iso_out(cr.cur.get("started_at")),
        "finished_at": iso_out(cr.cur.get("finished_at")), "created_at": iso_out(cr.cur.get("created_at")), "updated_at": iso_out(cr.cur.get("updated_at")),
        "mail_subject": core::subject(cr), "mail_fields": fields,
    });
    if let (Value::Object(o), Value::Object(r)) = (&mut out, rest) {
        o.extend(r);
    }
    if let Some(c) = caller {
        let mine = may_manage(cr, c);
        let st = status.as_str();
        let linked = truthy(&g("linked_rollout_id"));
        let live_or_draft = st == "draft" || core::LIVE.contains(&st);
        out["can"] = json!({
            "edit": mine && ["draft", "review", "approval", "scheduled"].contains(&st),
            "submit": mine && st == "draft",
            "postpone": mine && ["review", "approval", "scheduled"].contains(&st),
            "cancel": mine && live_or_draft && !(st == "in_progress" && linked),
            "start": mine && st == "scheduled" && !linked,
            "complete": mine && st == "in_progress" && !linked,
            "update": mine && ["scheduled", "in_progress"].contains(&st),
            "resend": mine && ["review", "approval"].contains(&st),
        });
    }
    out
}

fn needs_me(cr: &Row, user_id: &str) -> bool {
    let st = cr.s("status");
    if st == "review" {
        return core::may_decide(cr, core::CONSULT_STEP, user_id);
    }
    if st == "approval" || (st == "in_progress" && cr.s("change_type") == "emergency" && cr.dt("approved_at").is_none() && !truthy(cr.get("approved_at"))) {
        return core::may_decide(cr, cr.i("current_step"), user_id);
    }
    false
}

// ── request plumbing ─────────────────────────────────────────────────────────

fn parse_cid(s: &str, errs: &mut Vec<VErr>) -> Option<i128> {
    match check_int_query(s, "cid") {
        Ok(n) => Some(n),
        Err(mut e) => {
            e.loc = vec![json!("path"), json!("cid")];
            errs.push(e);
            None
        }
    }
}

fn model_errs(b: &Body_, errs: &mut Vec<VErr>) -> Option<Map<String, Value>> {
    if let Some(e) = crate::fapi::model_input_error(b) {
        errs.push(e);
        return None;
    }
    match b {
        Body_::Json(Value::Object(o)) => Some(o.clone()),
        _ => None,
    }
}

fn fail_if(errs: Vec<VErr>) -> Res<()> {
    if errs.is_empty() { Ok(()) } else { Err(Fail::Validation(errs)) }
}

fn big(cid: i128) -> Res<i64> {
    i64::try_from(cid).map_err(|_| {
        tracing::error!(target: "app.api.changes", "OverflowError: cid out of range");
        Fail::Unhandled
    })
}

async fn load(conn: &mut sqlx::PgConnection, cid: i64, caller: &Caller, lock: bool) -> Res<Row> {
    let cr = model::load(conn, "posture_change_requests", model::CR_COLS, &json!(cid), lock, true).await?;
    match cr {
        Some(cr) if caller.sees_all_hosts() || on_cr(&cr, &caller.user_id) => Ok(cr),
        _ => bad("change request not found", 404),
    }
}

fn require_manage(cr: &Row, caller: &Caller) -> Res<()> {
    if !may_manage(cr, caller) {
        return bad("only the raiser, the owner or an admin can do this", 403);
    }
    Ok(())
}

// ── people and policies ──────────────────────────────────────────────────────

async fn people(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    if !caller.sees_all_hosts() {
        return bad("not allowed", 403);
    }
    match core::people_directory(&c.s).await {
        Ok(v) => Ok(json_response(200, &v)),
        Err(e) => bad(e.detail, 502),
    }
}

async fn list_policies(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let rows = sqlx::query("SELECT * FROM posture_change_policies ORDER BY priority, name").fetch_all(&c.s.db).await.db()?;
    let ps: Vec<Value> = rows.iter().map(|r| policy_out(&row_map(r))).collect();
    Ok(json_response(200, &json!({"policies": ps, "activities": core::activity_names(), "mail_events": core::mail_event_names(),
        "roles": core::ROLES, "default_mail_events": Value::Object(core::default_mail_events())})))
}

fn policy_fields(p: &mut Row, b: &Map<String, Value>) {
    let name = py_strip(b["name"].as_str().unwrap_or("")).to_string();
    p.set("name", json!(name));
    for k in ["activity", "group_ids", "required", "allowed_types", "notice_hours", "expiry_hours", "consult_hours", "priority", "enabled",
              "raisers", "owners", "consulted", "notify", "approver_steps", "mail_events"] {
        p.set(k, b[k].clone());
    }
}

async fn create_policy(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    deps::admin(c)?;
    let mut errs = vec![];
    let obj = model_errs(&b, &mut errs);
    let body = match obj {
        Some(o) => match body::policy_in(&o) {
            Ok(x) => Some(x),
            Err(e) => {
                errs.extend(e);
                None
            }
        },
        None => None,
    };
    fail_if(errs)?;
    let body = body.unwrap();
    let mut tx = core::begin(&c.s).await?;
    let name = py_strip(body["name"].as_str().unwrap_or("")).to_string();
    let clash = sqlx::query("SELECT id FROM posture_change_policies WHERE name=$1").bind(&name).fetch_optional(&mut *tx).await.db()?;
    if clash.is_some() {
        return bad("a CR policy with this name exists", 409);
    }
    let now = PyDt::now();
    let mut p = Row::from_db("posture_change_policies", model::POLICY_COLS, Map::new(), true);
    p.set("id", json!(uuid::Uuid::new_v4().to_string()));
    policy_fields(&mut p, &body);
    p.set_dt("created_at", Some(now));
    p.set_dt("updated_at", Some(now));
    p.insert(&mut tx, false).await?;
    tx.commit().await.db()?;
    Ok(json_response(201, &policy_out(&p.cur)))
}

async fn update_policy(c: &Ctx, pid: &str, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    deps::admin(c)?;
    let mut errs = vec![];
    let body = match model_errs(&b, &mut errs) {
        Some(o) => match body::policy_in(&o) {
            Ok(x) => Some(x),
            Err(e) => {
                errs.extend(e);
                None
            }
        },
        None => None,
    };
    fail_if(errs)?;
    let body = body.unwrap();
    let mut tx = core::begin(&c.s).await?;
    let Some(mut p) = model::load(&mut tx, "posture_change_policies", model::POLICY_COLS, &json!(pid), false, true).await? else {
        return bad("CR policy not found", 404);
    };
    let name = py_strip(body["name"].as_str().unwrap_or("")).to_string();
    let clash = sqlx::query("SELECT id FROM posture_change_policies WHERE name=$1 AND id<>$2").bind(&name).bind(pid).fetch_optional(&mut *tx).await.db()?;
    if clash.is_some() {
        return bad("a CR policy with this name exists", 409);
    }
    policy_fields(&mut p, &body);
    p.flush(&mut tx).await?;
    tx.commit().await.db()?;
    Ok(json_response(200, &policy_out(&p.cur)))
}

async fn delete_policy(c: &Ctx, pid: &str) -> Res<Response> {
    deps::admin(c)?;
    let n = sqlx::query("DELETE FROM posture_change_policies WHERE id=$1").bind(pid).execute(&c.s.db).await.db()?;
    if n.rows_affected() == 0 {
        return bad("CR policy not found", 404);
    }
    Ok(crate::proxies::no_content())
}

async fn match_route(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let Some(activity) = c.query_last("activity") else {
        return Err(Fail::Validation(vec![crate::fapi::missing_query("activity")]));
    };
    if !core::ACTIVITIES.contains(&activity.as_str()) {
        return bad("unknown activity", 400);
    }
    let hosts: Vec<String> = c.query_last("host_ids").unwrap_or_default().split(',').filter(|h| !h.is_empty()).take(5000).map(String::from).collect();
    let mut conn = c.s.db.acquire().await.db()?;
    let Some(p) = core::match_policy(&c.s, &mut conn, &activity, &hosts).await? else {
        return Ok(json_response(200, &json!({"policy": null, "people": null})));
    };
    let people = core::freeze_people(&c.s, Some(&p), &json!(caller.user_id), &Value::Null).await?;
    let may = core::check_raiser(&c.s, Some(&p), &caller.user_id).await?;
    Ok(json_response(200, &json!({"policy": policy_out(&p), "people": public_people(&people), "may_raise": may})))
}

// ── list and summary ─────────────────────────────────────────────────────────

fn rows_of(rs: &[sqlx::postgres::PgRow]) -> Vec<Row> {
    rs.iter().map(|r| Row::from_db("posture_change_requests", model::CR_COLS, row_map(r), true)).collect()
}

async fn list_changes(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let status = c.query_last("status").unwrap_or_default();
    let scope = c.query_last("scope").unwrap_or_else(|| "all".into());
    let q = c.query_last("q").unwrap_or_default();
    let limit = match c.query_last("limit") {
        None => 200,
        Some(l) => {
            let n = check_int_query(&l, "limit").map_err(|e| Fail::Validation(vec![e]))?;
            crate::fapi::check_bounds(n, None, Some(1000), vec![json!("query"), json!("limit")], json!(l)).map_err(|e| Fail::Validation(vec![e]))?;
            n
        }
    };
    let rs = if status.is_empty() {
        sqlx::query("SELECT * FROM posture_change_requests ORDER BY id DESC LIMIT 2000").fetch_all(&c.s.db).await.db()?
    } else {
        let st: Vec<String> = status.split(',').filter(|s| !s.is_empty()).map(String::from).collect();
        sqlx::query("SELECT * FROM posture_change_requests WHERE status = ANY($1) ORDER BY id DESC LIMIT 2000").bind(st).fetch_all(&c.s.db).await.db()?
    };
    let mut rows = rows_of(&rs);
    if !caller.sees_all_hosts() {
        rows.retain(|r| on_cr(r, &caller.user_id));
    }
    if scope == "mine" {
        rows.retain(|r| core::is_raiser_side(r, &caller.user_id));
    } else if scope == "needs_me" {
        rows.retain(|r| needs_me(r, &caller.user_id));
    }
    if !q.is_empty() {
        let ql = q.to_lowercase();
        rows.retain(|r| r.s("title").to_lowercase().contains(&ql) || format!("cr-{}", r.i("id")).contains(&ql) || ql == r.i("id").to_string());
    }
    // rows[:limit] (Python slice: a negative limit drops from the end)
    let n = rows.len() as i128;
    let end = if limit < 0 { (n + limit).max(0) } else { limit.min(n) } as usize;
    let out: Vec<Value> = rows[..end]
        .iter()
        .map(|r| {
            let mut o = cr_out(r, None);
            o["needs_me"] = json!(needs_me(r, &caller.user_id));
            o
        })
        .collect();
    Ok(json_response(200, &json!({"changes": out})))
}

async fn summary(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let rs = sqlx::query("SELECT * FROM posture_change_requests WHERE status = ANY($1)")
        .bind(vec!["review", "approval", "scheduled", "in_progress", "failed"])
        .fetch_all(&c.s.db)
        .await
        .db()?;
    let mut rows = rows_of(&rs);
    if !caller.sees_all_hosts() {
        rows.retain(|r| on_cr(r, &caller.user_id));
    }
    let at = PyDt::now().utc;
    let week = at + chrono::Duration::days(7);
    let month_ago = at - chrono::Duration::days(30);
    let mut scheduled: Vec<&Row> = rows.iter().filter(|r| r.s("status") == "scheduled").collect();
    scheduled.sort_by_key(|r| r.dt("planned_start").map(|d| d.utc).unwrap_or(week));
    let nxt = scheduled.iter().find(|r| r.dt("planned_start").is_some_and(|d| d.utc >= at));
    let cnt = |st: &str| rows.iter().filter(|r| r.s("status") == st).count();
    Ok(json_response(200, &json!({
        "needs_me": rows.iter().filter(|r| needs_me(r, &caller.user_id)).count(),
        "review": cnt("review"),
        "approval": cnt("approval"),
        "scheduled_week": scheduled.iter().filter(|r| r.dt("planned_start").is_some_and(|d| d.utc <= week)).count(),
        "next_start": nxt.map(|r| iso_out(r.cur.get("planned_start"))).unwrap_or(Value::Null),
        "in_progress": cnt("in_progress"),
        "failed_30d": rows.iter().filter(|r| r.s("status") == "failed" && r.dt("finished_at").is_some_and(|d| d.utc >= month_ago)).count(),
        "timezone": core::apptime::zone_name(),
    })))
}

// ── create and edit ──────────────────────────────────────────────────────────

async fn apply(c: &Ctx, conn: &mut sqlx::PgConnection, cr: &mut Row, b: &body::ChangeIn, caller: &Caller) -> Res<Option<Map<String, Value>>> {
    if let (Some(s), Some(e)) = (&b.planned_start, &b.planned_end) {
        if cmp_dt(e, s)? != std::cmp::Ordering::Greater {
            return bad("the planned end must be after the planned start", 400);
        }
    }
    if !b.host_ids.is_empty() && !caller.sees_all_hosts() {
        if let Some(visible) = crate::clients::visible_host_ids(&c.s, caller).await? {
            let want: BTreeSet<String> = b.host_ids.iter().cloned().collect();
            if !want.is_subset(&visible) {
                return bad("you can only raise a change for hosts you can see", 403);
            }
        }
    }
    if let Some(w) = b.f["window_id"].as_str().filter(|w| !w.is_empty()) {
        let r = sqlx::query("SELECT id FROM posture_patch_windows WHERE id=$1").bind(w).fetch_optional(&mut *conn).await.db()?;
        if r.is_none() {
            return bad("maintenance window not found", 404);
        }
    }
    let activity = b.f["activity"].as_str().unwrap_or("").to_string();
    let ct = b.f["change_type"].as_str().unwrap_or("").to_string();
    let policy = core::match_policy(&c.s, conn, &activity, &b.host_ids).await?;
    if let Some(p) = &policy {
        let allowed = crate::db::arr(p, "allowed_types");
        let ok = if allowed.is_empty() { core::TYPES.contains(&ct.as_str()) } else { allowed.iter().any(|t| t.as_str() == Some(ct.as_str())) };
        if !ok {
            return bad(format!("policy {} does not allow {ct} changes", crate::db::s(p, "name")), 400);
        }
        if !core::check_raiser(&c.s, Some(p), &caller.user_id).await? {
            return bad(format!("policy {} does not let you raise this change", crate::db::s(p, "name")), 403);
        }
    }
    let mut owner_name = cr.s("owner_name");
    let owner = b.f["owner_id"].as_str().map(String::from);
    if let Some(o) = owner.as_ref().filter(|o| !o.is_empty()) {
        if cr.get("owner_id").as_str() != Some(o.as_str()) {
            let found = core::resolve_people(&c.s, &[json!(o)], &[]).await?;
            let Some(f) = found.first() else { return bad("owner not found or not active", 404) };
            owner_name = [f.get("display_name"), f.get("username")].into_iter().flatten().find(|v| truthy(v)).map(crate::pyval::py_str).unwrap_or_default();
        }
    }
    for k in ["title", "activity", "change_type", "purpose", "services", "users_notice", "downtime_required", "downtime", "plan", "pre_check",
              "post_check", "health_check", "rollback", "window_id", "host_ids", "group_ids", "owner_id"] {
        cr.set(k, b.f[k].clone());
    }
    cr.set_dt("planned_start", b.planned_start);
    cr.set_dt("planned_end", b.planned_end);
    if !b.f["downtime_required"].as_bool().unwrap_or(false) {
        cr.set("downtime", json!(""));
    }
    cr.set("title", json!(split_ws(b.f["title"].as_str().unwrap_or("")).join(" ")));
    let has_owner = owner.as_deref().is_some_and(|o| !o.is_empty());
    cr.set("owner_name", json!(if has_owner { owner_name } else { String::new() }));
    cr.set("risk", json!(core::risk_for(&ct, b.f["users_notice"].as_str().unwrap_or(""))));
    cr.set("policy_id", policy.as_ref().map(|p| json!(crate::db::s(p, "id"))).unwrap_or(Value::Null));
    Ok(policy)
}

fn check_submittable(cr: &Row, policy: Option<&Map<String, Value>>) -> Res<()> {
    let mut missing: Vec<&str> = [("purpose", "purpose"), ("plan", "plan"), ("rollback", "rollback")]
        .iter()
        .filter(|(_, k)| py_strip(&cr.s(k)).is_empty())
        .map(|(n, _)| *n)
        .collect();
    if cr.s("change_type") != "emergency" && (cr.dt("planned_start").is_none() || cr.dt("planned_end").is_none()) {
        missing.push("planned start and end");
    }
    if !missing.is_empty() {
        return bad(format!("fill in before submitting: {}", missing.join(", ")), 400);
    }
    if cr.s("change_type") == "normal" {
        if let (Some(p), Some(ps)) = (policy, cr.dt("planned_start")) {
            let nh = crate::db::i(p, "notice_hours");
            if nh != 0 && ps.utc < PyDt::now().utc + chrono::Duration::hours(nh) {
                return bad(
                    format!("policy {} needs {nh} h notice for a Normal change; pick a later start or raise an Emergency change", crate::db::s(p, "name")),
                    400,
                );
            }
        }
    }
    Ok(())
}

fn change_body(b: &Body_, errs: &mut Vec<VErr>) -> Option<body::ChangeIn> {
    match model_errs(b, errs) {
        Some(o) => match body::change_in(&o) {
            Ok(x) => Some(x),
            Err(e) => {
                errs.extend(e);
                None
            }
        },
        None => None,
    }
}

async fn create_change(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let body = change_body(&b, &mut errs);
    fail_if(errs)?;
    let body = body.unwrap();
    if !caller.sees_all_hosts() {
        return bad("only operators can raise a change request", 403);
    }
    let mut tx = core::begin(&c.s).await?;
    let now = PyDt::now();
    let mut m = Map::new();
    for (k, kind) in model::CR_COLS {
        let v = match *k {
            "title" => body.f["title"].clone(),
            "status" => json!("draft"),
            "raised_by" => json!(caller.user_id),
            "raised_by_name" => json!(caller.username),
            "activity" => json!("manual"),
            "change_type" => json!("normal"),
            "risk" => json!("medium"),
            "users_notice" => json!("internal"),
            "current_step" => json!(0),
            "revision" => json!(1),
            "downtime_required" => json!(false),
            "host_ids" | "group_ids" => json!([]),
            "people" | "result" => json!({}),
            "created_at" | "updated_at" => now.to_value(),
            _ => match kind {
                model::K::S => json!(""),
                _ => Value::Null,
            },
        };
        m.insert(k.to_string(), v);
    }
    let mut cr = Row::from_db("posture_change_requests", model::CR_COLS, Map::new(), true);
    cr.cur = m;
    let policy = apply(c, &mut tx, &mut cr, &body, &caller).await?;
    if body.submit {
        check_submittable(&cr, policy.as_ref())?;
    }
    cr.insert(&mut tx, true).await?;
    core::add_event(&mut tx, cr.i("id"), "created", &caller.username, &cr.s("title"), None).await?;
    if body.submit {
        core::submit(&c.s, &mut tx, &mut cr, &caller.username).await?;
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.create", cr.i("id"), Some(json!({"submit": body.submit}))).await;
    Ok(json_response(201, &cr_out(&cr, Some(&caller))))
}

/// The common start of the `/{cid}` writes: body decode, caller, then the validation errors.
async fn cid_route(c: &Ctx, cap: &str, raw: Option<&[u8]>) -> Res<(Caller, i64, Option<Body_>)> {
    let b = match raw {
        Some(r) => Some(crate::bodyv::read(&c.headers, r)?),
        None => None,
    };
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let cid = parse_cid(cap, &mut errs);
    Ok((caller, cid.map(|x| x as i64).unwrap_or(0), b)).and_then(|x| if errs.is_empty() || x.2.is_some() { Ok((x, errs)) } else { Err(Fail::Validation(errs)) }).map(|(x, errs)| {
        // errs with a body are merged by the caller
        PENDING.with(|p| *p.borrow_mut() = errs);
        x
    })
    .and_then(|x| {
        if let Some(n) = cid {
            big(n)?;
        }
        Ok(x)
    })
}

thread_local! {
    static PENDING: std::cell::RefCell<Vec<VErr>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_pending() -> Vec<VErr> {
    PENDING.with(|p| std::mem::take(&mut *p.borrow_mut()))
}

/// Validation of `cid` + a body model: path errors first, then the body's.
fn with_body<T>(c: &Ctx, cap: &str, raw: &[u8], f: impl FnOnce(&Map<String, Value>) -> Result<T, Vec<VErr>>) -> Res<(Caller, i64, T)> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let cid = parse_cid(cap, &mut errs);
    let mut out = None;
    if let Some(o) = model_errs(&b, &mut errs) {
        match f(&o) {
            Ok(x) => out = Some(x),
            Err(e) => errs.extend(e),
        }
    }
    fail_if(errs)?;
    let cid = big(cid.unwrap())?;
    Ok((caller, cid, out.unwrap()))
}

fn no_body(c: &Ctx, cap: &str) -> Res<(Caller, i64)> {
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let cid = parse_cid(cap, &mut errs);
    fail_if(errs)?;
    Ok((caller, big(cid.unwrap())?))
}

async fn edit_change(c: &Ctx, cap: &str, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let cid = parse_cid(cap, &mut errs);
    let body = change_body(&b, &mut errs);
    fail_if(errs)?;
    let (cid, body) = (big(cid.unwrap())?, body.unwrap());
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    let st = cr.s("status");
    if !["draft", "review", "approval", "scheduled"].contains(&st.as_str()) {
        return bad(format!("a change that is {} cannot be edited", core::status_or(&st).to_lowercase()), 409);
    }
    let was_live = core::LIVE.contains(&st.as_str());
    if let Some(rid) = cr.so("linked_rollout_id").filter(|x| !x.is_empty()) {
        let old_hosts: BTreeSet<String> = match cr.get("host_ids") {
            Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            _ => BTreeSet::new(),
        };
        let new_hosts: BTreeSet<String> = body.host_ids.iter().cloned().collect();
        if body.f["activity"] != *cr.get("activity") || body.f["change_type"] != *cr.get("change_type") || new_hosts != old_hosts {
            let r = sqlx::query("SELECT name, status FROM posture_rollouts WHERE id=$1").bind(&rid).fetch_optional(&mut *tx).await.db()?;
            if let Some(r) = r.map(|r| row_map(&r)) {
                if !["completed", "cancelled", "rejected"].contains(&crate::db::s(&r, "status").as_str()) {
                    return bad(format!("this CR belongs to patch rollout {}: its activity, type and hosts cannot change while the rollout is open", crate::db::s(&r, "name")), 409);
                }
            }
        }
    }
    let policy = apply(c, &mut tx, &mut cr, &body, &caller).await?;
    if was_live {
        check_submittable(&cr, policy.as_ref())?;
        core::resubmit(&c.s, &mut tx, &mut cr, &caller.username, "edited after submit: every approval is asked again").await?;
    } else {
        core::add_event(&mut tx, cid, "edited", &caller.username, "", None).await?;
        if body.submit {
            check_submittable(&cr, policy.as_ref())?;
            core::submit(&c.s, &mut tx, &mut cr, &caller.username).await?;
        }
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.edit", cid, Some(json!({"revision": cr.i("revision")}))).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn submit_change(c: &Ctx, cap: &str) -> Res<Response> {
    let (caller, cid) = no_body(c, cap)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if cr.s("status") != "draft" {
        return bad("only a draft can be submitted", 409);
    }
    let policy = match cr.so("policy_id").filter(|p| !p.is_empty()) {
        Some(p) => core::get_policy(&mut tx, &p).await?,
        None => None,
    };
    check_submittable(&cr, policy.as_ref())?;
    if truthy(cr.get("submitted_at")) {
        core::resubmit(&c.s, &mut tx, &mut cr, &caller.username, "submitted again after an objection").await?;
    } else {
        core::submit(&c.s, &mut tx, &mut cr, &caller.username).await?;
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.submit", cid, None).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn postpone(c: &Ctx, cap: &str, raw: &[u8]) -> Res<Response> {
    let (caller, cid, (start, pend, note)) = with_body(c, cap, raw, body::postpone_in)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if !["review", "approval", "scheduled"].contains(&cr.s("status").as_str()) {
        return bad("only a change that has not started can be postponed", 409);
    }
    let old_start = cr.dt("planned_start");
    let length = match (cr.dt("planned_start"), cr.dt("planned_end")) {
        (Some(s), Some(e)) => Some(e.utc - s.utc),
        _ => None,
    };
    let end = match pend {
        Some(e) => Some(e),
        None => match length {
            Some(l) if l != chrono::Duration::zero() => Some(PyDt { utc: start.utc + l, off: start.off }),
            _ => None,
        },
    };
    if let Some(e) = &end {
        if cmp_dt(e, &start)? != std::cmp::Ordering::Greater {
            return bad("the planned end must be after the planned start", 400);
        }
    }
    cr.set_dt("planned_start", Some(start));
    cr.set_dt("planned_end", end);
    let f = |d: Option<&PyDt>| core::apptime::fmt(d.map(|d| d.utc).as_ref(), core::apptime::DEFAULT_PATTERN);
    let why = format!("postponed from {} to {}", f(old_start.as_ref()), f(Some(&start))) + &if note.is_empty() { String::new() } else { format!(": {note}") };
    core::send(&c.s, &mut tx, &cr, "postponed", core::Mail {
        status_line: format!("Postponed by {} to {}.", caller.username, core::activity_time(&cr)),
        extra_text: if note.is_empty() { String::new() } else { format!("Note: {note}") },
        extra_html: if note.is_empty() { String::new() } else { format!("<p style=\"margin:14px 0 0\"><b>Note:</b> {}</p>", core::html_escape(&note)) },
        ..Default::default()
    })
    .await?;
    if cr.s("change_type") == "standard" {
        core::add_event(&mut tx, cid, "postponed", &caller.username, &why, None).await?;
        cr.set_dt("reminded_at", None);
    } else {
        core::resubmit(&c.s, &mut tx, &mut cr, &caller.username, &format!("{why}; approvers are asked again")).await?;
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.postpone", cid, Some(json!({"to": start.isoformat()}))).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn resend(c: &Ctx, cap: &str) -> Res<Response> {
    let (caller, cid) = no_body(c, cap)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if !["review", "approval"].contains(&cr.s("status").as_str()) {
        return bad("nothing is waiting for a decision", 409);
    }
    let step = cr.i("current_step");
    core::burn_links(&mut tx, cid, Some(step), None).await?;
    let d = if step >= 0 { format!("step {}", step + 1) } else { "L3 review".into() };
    core::add_event(&mut tx, cid, "links_resent", &caller.username, &d, None).await?;
    if step == core::CONSULT_STEP {
        core::ask_consulted(&c.s, &mut tx, &mut cr).await?;
    } else {
        core::ask_step(&c.s, &mut tx, &mut cr, step).await?;
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn start_change(c: &Ctx, cap: &str) -> Res<Response> {
    let (caller, cid) = no_body(c, cap)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if cr.s("status") != "scheduled" {
        return bad("only an approved, scheduled change can start", 409);
    }
    if truthy(cr.get("linked_rollout_id")) {
        return bad("this change follows its patch rollout and starts with it", 409);
    }
    core::start(&c.s, &mut tx, &mut cr, &caller.username).await?;
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.start", cid, None).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn complete_change(c: &Ctx, cap: &str, raw: &[u8]) -> Res<Response> {
    let (caller, cid, (outcome, note)) = with_body(c, cap, raw, body::complete_in)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if cr.s("status") != "in_progress" {
        return bad("only a change in progress can be completed", 409);
    }
    if truthy(cr.get("linked_rollout_id")) {
        return bad("this change completes when its patch rollout does", 409);
    }
    core::complete(&c.s, &mut tx, &mut cr, &caller.username, &outcome, &note, vec![]).await?;
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.complete", cid, Some(json!({"outcome": outcome}))).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn cancel_change(c: &Ctx, cap: &str, raw: &[u8]) -> Res<Response> {
    let (caller, cid, reason) = with_body(c, cap, raw, body::reason_in)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    let st = cr.s("status");
    if !(st == "draft" || core::LIVE.contains(&st.as_str())) {
        return bad("this change is already closed", 409);
    }
    if st == "in_progress" && truthy(cr.get("linked_rollout_id")) {
        return bad("cancel the running patch rollout instead; the change follows it", 409);
    }
    core::cancel(&c.s, &mut tx, &mut cr, &caller.username, &reason).await?;
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    core::audit_row(&c.s, Some(&caller.user_id), &caller.username, "changes.cancel", cid, None).await;
    Ok(json_response(200, &cr_out(&cr, Some(&caller))))
}

async fn send_update(c: &Ctx, cap: &str, raw: &[u8]) -> Res<Response> {
    let (caller, cid, (status, message, roles)) = with_body(c, cap, raw, body::update_in)?;
    let mut tx = core::begin(&c.s).await?;
    let mut cr = load(&mut tx, cid, &caller, true).await?;
    require_manage(&cr, &caller)?;
    if !["scheduled", "in_progress"].contains(&cr.s("status").as_str()) {
        return bad("updates are for a change that is scheduled or running", 409);
    }
    let (id, n) = core::post_update(&c.s, &mut tx, &mut cr, &caller.username, &status, py_strip(&message), &roles).await?;
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    Ok(json_response(201, &json!({"id": id, "recipients": n})))
}

// ── detail ───────────────────────────────────────────────────────────────────

async fn events_of(conn: &mut sqlx::PgConnection, cid: i64) -> Res<Vec<Map<String, Value>>> {
    let r = sqlx::query("SELECT * FROM posture_change_events WHERE change_id=$1 ORDER BY id").bind(cid).fetch_all(conn).await.db()?;
    Ok(r.iter().map(row_map).collect())
}

async fn get_change(c: &Ctx, cap: &str) -> Res<Response> {
    let (caller, cid) = no_body(c, cap)?;
    let mut conn = c.s.db.acquire().await.db()?;
    let cr = load(&mut conn, cid, &caller, false).await?;
    let events = events_of(&mut conn, cid).await?;
    let broken = core::verify_chain(&events);
    let q = |sql: &'static str| sqlx::query(sql).bind(cid);
    let decisions: Vec<Map<String, Value>> = q("SELECT * FROM posture_change_decisions WHERE change_id=$1 ORDER BY at").fetch_all(&mut *conn).await.db()?.iter().map(row_map).collect();
    let updates: Vec<Map<String, Value>> = q("SELECT * FROM posture_change_updates WHERE change_id=$1 ORDER BY at DESC").fetch_all(&mut *conn).await.db()?.iter().map(row_map).collect();
    let mails: Vec<Map<String, Value>> = q("SELECT * FROM posture_change_mails WHERE change_id=$1 ORDER BY id").fetch_all(&mut *conn).await.db()?.iter().map(row_map).collect();
    let pending: Vec<Map<String, Value>> = sqlx::query(
        "SELECT posture_change_tokens.user_id, posture_change_tokens.step, min(posture_change_tokens.expires_at) AS min_1 FROM posture_change_tokens \
         WHERE posture_change_tokens.change_id = $1 AND posture_change_tokens.used_at IS NULL AND posture_change_tokens.revision = $2 \
         GROUP BY posture_change_tokens.user_id, posture_change_tokens.step",
    )
    .bind(cid)
    .bind(cr.i("revision") as i32)
    .fetch_all(&mut *conn)
    .await
    .db()?
    .iter()
    .map(row_map)
    .collect();
    let rollout = match cr.so("linked_rollout_id").filter(|x| !x.is_empty()) {
        Some(r) => sqlx::query("SELECT id, name, status FROM posture_rollouts WHERE id=$1").bind(r).fetch_optional(&mut *conn).await.db()?.map(|r| Value::Object(row_map(&r))),
        None => None,
    };
    let window = match cr.so("window_id").filter(|x| !x.is_empty()) {
        Some(w) => sqlx::query("SELECT id, name FROM posture_patch_windows WHERE id=$1").bind(w).fetch_optional(&mut *conn).await.db()?.map(|r| Value::Object(row_map(&r))),
        None => None,
    };
    let s = crate::db::s;
    let mut out = cr_out(&cr, Some(&caller));
    let o = out.as_object_mut().unwrap();
    o.insert("window".into(), window.unwrap_or(Value::Null));
    o.insert(
        "events".into(),
        Value::Array(events.iter().map(|e| json!({"id": e["id"], "at": iso_out(e.get("at")), "event": s(e, "event"), "by": s(e, "by"), "detail": s(e, "detail"), "hash": clip(&s(e, "hash"), 12)})).collect()),
    );
    o.insert("chain".into(), json!({"ok": broken.is_none(), "entries": events.len(), "broken_at": broken}));
    o.insert(
        "decisions".into(),
        Value::Array(
            decisions
                .iter()
                .map(|d| json!({"step": d["step"], "user_name": s(d, "user_name"), "decision": s(d, "decision"), "note": s(d, "note"),
                    "proposed_start": iso_out(d.get("proposed_start")), "via": s(d, "via"), "at": iso_out(d.get("at")), "revision": d["revision"]}))
                .collect(),
        ),
    );
    o.insert(
        "updates".into(),
        Value::Array(
            updates
                .iter()
                .map(|u| {
                    let st = s(u, "status");
                    json!({"id": s(u, "id"), "status": st, "status_name": core::update_name(&st).unwrap_or(&st), "message": s(u, "message"), "by": s(u, "by"),
                        "roles": u["roles"], "recipients": u["recipients"], "at": iso_out(u.get("at"))})
                })
                .collect(),
        ),
    );
    o.insert(
        "mails".into(),
        Value::Array(mails.iter().map(|m| json!({"kind": s(m, "kind"), "subject": s(m, "subject"), "sent": m["sent"], "failed": m["failed"], "detail": s(m, "detail"), "at": iso_out(m.get("at"))})).collect()),
    );
    o.insert(
        "waiting_on".into(),
        Value::Array(pending.iter().map(|p| json!({"user_id": s(p, "user_id"), "step": p["step"], "expires_at": iso_out(p.get("min_1"))})).collect()),
    );
    o.insert("rollout".into(), rollout.unwrap_or(Value::Null));
    Ok(json_response(200, &out))
}

fn cell(v: &str) -> String {
    let t = v.trim_start_matches(crate::pyval::is_py_space);
    let formula = matches!(t.chars().next(), Some('=' | '+' | '-' | '@')) || v.starts_with('\t') || v.starts_with('\r');
    if formula { format!("'{v}") } else { v.to_string() }
}

/// csv.writer (excel dialect, QUOTE_MINIMAL, "\r\n").
fn csv_row(fields: &[String]) -> String {
    let f: Vec<String> = fields
        .iter()
        .map(|x| if x.contains([',', '"', '\r', '\n']) { format!("\"{}\"", x.replace('"', "\"\"")) } else { x.clone() })
        .collect();
    let line = if f.len() == 1 && f[0].is_empty() { "\"\"".to_string() } else { f.join(",") };
    line + "\r\n"
}

async fn audit_csv(c: &Ctx, cap: &str) -> Res<Response> {
    let (caller, cid) = no_body(c, cap)?;
    let mut conn = c.s.db.acquire().await.db()?;
    let cr = load(&mut conn, cid, &caller, false).await?;
    let events = events_of(&mut conn, cid).await?;
    let mut out = csv_row(&[
        "cr".into(), "time_utc".into(), format!("time_{}", core::apptime::abbr(None).to_lowercase()), "event".into(), "by".into(), "detail".into(), "prev_hash".into(), "hash".into(),
    ]);
    let s = crate::db::s;
    for e in &events {
        let at = model::dt_of(e.get("at")).map(|d| d.utc);
        out.push_str(&csv_row(&[
            format!("CR-{}", cr.i("id")),
            iso_out(e.get("at")).as_str().unwrap_or("").to_string(),
            core::apptime::fmt(at.as_ref(), "%Y-%m-%d %H:%M:%S"),
            cell(&s(e, "event")),
            cell(&s(e, "by")),
            cell(&s(e, "detail")),
            s(e, "prev_hash"),
            s(e, "hash"),
        ]));
    }
    let mut r = Response::new(Body::from(out));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"CR-{}-audit.csv\"", cr.i("id"))) {
        r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(r)
}

// ── mailed links (public: the token is the credential) ───────────────────────

const PAGE_CSS: &str = "body{font-family:Inter,Segoe UI,system-ui,sans-serif;max-width:640px;margin:56px auto;padding:0 24px;color:#111827;background:#F3F5F8}main{background:#fff;border:1px solid #DDE3EB;border-radius:12px;padding:26px}h1{font-size:21px;margin:0 0 6px}p{color:#334155;line-height:1.55}table{border-collapse:collapse;width:100%;font-size:14px;margin:16px 0}td{padding:7px 10px;border-bottom:1px solid #EEF1F5;vertical-align:top;white-space:pre-line}td:first-child{color:#536074;font-weight:600;width:130px;background:#F8FAFC}label{display:block;font-weight:600;font-size:14px;margin:14px 0 6px}textarea,input{width:100%;box-sizing:border-box;border:1px solid #C5CFDC;border-radius:7px;padding:9px 11px;font:14px inherit}textarea{min-height:90px}button{margin-top:18px;min-height:42px;padding:0 22px;border:0;border-radius:7px;font:600 15px inherit;color:#fff;cursor:pointer}.muted{color:#536074;font-size:13px}";

fn page(title: &str, message: &str, body: &str) -> Response {
    let e = core::html_escape;
    let html = format!(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><meta name='robots' content='noindex'><title>{}</title><style>{PAGE_CSS}</style></head><body><main><h1>{}</h1><p>{}</p>{body}</main></body></html>",
        e(title),
        e(title),
        e(message)
    );
    let mut r = Response::new(Body::from(html));
    *r.status_mut() = StatusCode::OK;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"));
    r
}

enum Valid {
    Ok(Map<String, Value>, Row, Value),
    Page(Response),
}

async fn validate(c: &Ctx, conn: &mut sqlx::PgConnection, token: &str, lock: bool) -> Res<Valid> {
    let tok = sqlx::query("SELECT * FROM posture_change_tokens WHERE token_hash=$1").bind(core::sha256_hex(token)).fetch_optional(&mut *conn).await.db()?.map(|r| row_map(&r));
    let Some(tok) = tok else { return Ok(Valid::Page(page("Link not found", "This link is not valid.", ""))) };
    let cid = crate::db::i(&tok, "change_id");
    let Some(cr) = model::load(conn, "posture_change_requests", model::CR_COLS, &json!(cid), lock, true).await? else {
        return Ok(Valid::Page(page("Not found", "This change request no longer exists.", "")));
    };
    let st = cr.s("status");
    if !tok.get("used_at").unwrap_or(&Value::Null).is_null() {
        return Ok(Valid::Page(page("Link already used", &format!("CR #{cid} has moved on: it is now {}. Nothing was changed.", core::status_or(&st).to_lowercase()), "")));
    }
    if model::dt_of(tok.get("expires_at")).is_some_and(|x| x.utc < PyDt::now().utc) {
        return Ok(Valid::Page(page("Link expired", &format!("Ask the raiser of CR #{cid} to send the approval mail again."), "")));
    }
    if crate::db::i(&tok, "revision") != cr.i("revision") {
        return Ok(Valid::Page(page("The CR has changed", &format!("CR #{cid} was edited after this mail. Use the newer mail."), "")));
    }
    let step = crate::db::i(&tok, "step");
    let expected: &[&str] = if step == core::CONSULT_STEP { &["review"] } else { &["approval", "in_progress"] };
    if !expected.contains(&st.as_str()) || (step != core::CONSULT_STEP && cr.i("current_step") != step) {
        return Ok(Valid::Page(page("Nothing to decide", &format!("CR #{cid} is {}. Nothing was changed.", core::status_or(&st).to_lowercase()), "")));
    }
    let tuid = crate::db::s(&tok, "user_id");
    if !core::may_decide(&cr, step, &tuid) {
        return Ok(Valid::Page(page("Not allowed", "You are no longer an approver for this change request.", "")));
    }
    let found = core::resolve_people(&c.s, &[json!(tuid)], &[]).await?;
    let Some(u) = found.first() else { return Ok(Valid::Page(page("Not allowed", "Your account is not active.", ""))) };
    let name = [u.get("display_name"), u.get("username")].into_iter().flatten().find(|v| truthy(v)).cloned().unwrap_or_else(|| json!(""));
    Ok(Valid::Ok(tok, cr, json!({"id": u.get("id").cloned().unwrap_or(Value::Null), "name": name})))
}

fn verb(a: &str) -> (&'static str, &'static str) {
    match a {
        "approve" => ("Approve", "#1C7A4C"),
        "reject" => ("Reject", "#B02F34"),
        "propose" => ("Propose this time", "#2459C9"),
        "no_objection" => ("No objection", "#1C7A4C"),
        _ => ("Object", "#B02F34"),
    }
}

fn token_param(c: &Ctx) -> Res<String> {
    deps::service_token(c)?;
    c.query_last("token").ok_or_else(|| Fail::Validation(vec![crate::fapi::missing_query("token")]))
}

async fn email_action(c: &Ctx) -> Res<Response> {
    let token = token_param(c)?;
    let mut conn = c.s.db.acquire().await.db()?;
    let (tok, cr, user) = match validate(c, &mut conn, &token, false).await? {
        Valid::Page(p) => return Ok(p),
        Valid::Ok(t, cr, u) => (t, cr, u),
    };
    let e = core::html_escape;
    let action = crate::db::s(&tok, "action");
    let (vb, color) = verb(&action);
    let rows: String = core::fields(&cr)
        .iter()
        .map(|(k, v)| {
            let v = py_strip(v);
            format!("<tr><td>{}</td><td>{}</td></tr>", e(k), e(if v.is_empty() { "-" } else { v }))
        })
        .collect();
    let mut extra = String::new();
    if action == "propose" {
        let ab = e(&core::apptime::abbr(None));
        extra = match cr.dt("planned_start") {
            Some(d) => {
                let l = core::apptime::local(&(d.utc + chrono::Duration::days(7)));
                format!("<label for='start'>New start ({ab})</label><input id='start' name='start' type='datetime-local' required value='{}'>", l.format("%Y-%m-%dT%H:%M"))
            }
            None => format!("<label for='start'>New start ({ab})</label><input id='start' name='start' type='datetime-local' required>"),
        };
    }
    let need_note = action == "reject" || action == "objection";
    extra.push_str(&format!(
        "<label for='note'>{}</label><textarea id='note' name='note' maxlength='2000'{}></textarea>",
        if need_note { "Reason" } else { "Note (optional)" },
        if need_note { " required" } else { "" }
    ));
    let form = format!(
        "<form method='post' action='email-action?token={}'>{extra}<button type='submit' style='background:{color}'>{}</button></form><p class='muted'>Signed in as {} through this link. It works once.</p>",
        e(&token),
        e(vb),
        e(&core::uname(&user))
    );
    let title = format!("CR #{} || {}", cr.i("id"), cr.s("title"));
    Ok(page(&title, &format!("{vb}: {}. Check the details, then confirm.", core::status_or(&cr.s("status"))), &format!("<table>{rows}</table>{form}")))
}

/// `await request.form()`: urlencoded or multipart (Starlette's parser, shared with the scan upload).
/// A file part reads as its filename (KNOWN-DIFF: Python would str() the UploadFile).
fn form_of(c: &Ctx, raw: &[u8]) -> Res<Vec<(String, String)>> {
    use crate::scanning::multipart::{read_form, FormVal};
    let f = read_form(&c.headers, raw)?;
    Ok(f.items
        .into_iter()
        .map(|(k, v)| match v {
            FormVal::Text(t) => (k, t),
            FormVal::File { filename, .. } => (k, filename),
        })
        .collect())
}

async fn email_action_confirm(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let token = token_param(c)?;
    let mut tx = core::begin(&c.s).await?;
    let (tok, mut cr, user) = match validate(c, &mut tx, &token, true).await? {
        Valid::Page(p) => return Ok(p),
        Valid::Ok(t, cr, u) => (t, cr, u),
    };
    let form = match form_of(c, raw) {
        Ok(f) => f,
        Err(e) => {
            drop(tx);
            return Err(e);
        }
    };
    let get = |k: &str| form.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let note = clip(py_strip(&get("note")), 2000);
    let action = crate::db::s(&tok, "action");
    let mut proposed = None;
    if (action == "reject" || action == "objection") && note.is_empty() {
        return Ok(page("Reason needed", "Go back and give a reason.", ""));
    }
    if action == "propose" {
        let Some((n, _)) = model::fromisoformat(&get("start")) else {
            return Ok(page("Time needed", "Go back and pick the new start time.", ""));
        };
        let d = core::apptime::attach_zone(&n);
        let p = PyDt { utc: d.with_timezone(&chrono::Utc), off: Some(*d.offset()) };
        if p.utc <= PyDt::now().utc {
            return Ok(page("Time in the past", "Go back and pick a time in the future.", ""));
        }
        proposed = Some(p);
    }
    sqlx::query("UPDATE posture_change_tokens SET used_at=$1 WHERE id=$2").bind(PyDt::now().utc).bind(crate::db::s(&tok, "id")).execute(&mut *tx).await.db()?;
    let message = core::decide(&c.s, &mut tx, &mut cr, &tok, &user, &note, proposed, "mail").await?;
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    let uid = user.get("id").and_then(|v| v.as_str()).map(String::from);
    core::audit_row(&c.s, uid.as_deref(), &core::uname(&user), &format!("changes.{action}"), cr.i("id"), Some(json!({"via": "mail", "step": crate::db::i(&tok, "step")}))).await;
    Ok(page(&format!("CR #{}: done", cr.i("id")), &message, ""))
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    let Some(p) = t.strip_prefix("/api/v1/changes") else { return None };
    let cap0 = cap.first().map(String::as_str).unwrap_or("");
    Some(match (m, p) {
        ("GET", "/email-action") => email_action(c).await,
        ("POST", "/email-action") => email_action_confirm(c, raw).await,
        ("GET", "/people") => people(c).await,
        ("GET", "/policies") => list_policies(c).await,
        ("POST", "/policies") => create_policy(c, raw).await,
        ("PUT", "/policies/{policy_id}") => update_policy(c, cap0, raw).await,
        ("DELETE", "/policies/{policy_id}") => delete_policy(c, cap0).await,
        ("GET", "/policies/match") => match_route(c).await,
        ("GET", "") => list_changes(c).await,
        ("GET", "/summary") => summary(c).await,
        ("POST", "") => create_change(c, raw).await,
        ("PUT", "/{cid}") => edit_change(c, cap0, raw).await,
        ("POST", "/{cid}/submit") => submit_change(c, cap0).await,
        ("POST", "/{cid}/postpone") => postpone(c, cap0, raw).await,
        ("POST", "/{cid}/resend") => resend(c, cap0).await,
        ("POST", "/{cid}/start") => start_change(c, cap0).await,
        ("POST", "/{cid}/complete") => complete_change(c, cap0, raw).await,
        ("POST", "/{cid}/cancel") => cancel_change(c, cap0, raw).await,
        ("POST", "/{cid}/updates") => send_update(c, cap0, raw).await,
        ("GET", "/{cid}") => get_change(c, cap0).await,
        ("GET", "/{cid}/audit.csv") => audit_csv(c, cap0).await,
        _ => return None,
    })
}
