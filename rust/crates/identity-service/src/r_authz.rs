//! api/authorizations.py, api/access_requests.py, api/access_review.py, api/command_filters.py,
//! api/login_acls.py and api/host_tree.py.

use crate::x_authz::*;
use crate::{audit, authdeps, fapi, store, util, HResult, Req, Router, S};
use chrono::{DateTime, Duration, Utc};
use fapi::{Fail, Fields, Res, VErr};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, Row};

// ------------------------------------------------------------------ registration

pub fn register_access_requests(r: &mut Router) {
    r.get("/api/v1/auth/access-requests", ar_list);
    r.get("/api/v1/auth/access-requests/options", ar_options);
    r.post("/api/v1/auth/access-requests", ar_create);
    r.post("/api/v1/auth/access-requests/{request_id}/cancel", ar_cancel);
}

pub fn register_host_tree(r: &mut Router) {
    r.get("/api/v1/authorizations/host-group-viewers", hv_list);
    r.post("/api/v1/authorizations/host-group-viewers", hv_add);
    r.delete("/api/v1/authorizations/host-group-viewers/{viewer_id}", hv_remove);
}

pub fn register_authorizations(r: &mut Router) {
    r.get("/api/v1/authorizations", az_list);
    r.get("/api/v1/authorizations/email-action", az_email_get);
    r.post("/api/v1/authorizations/email-action", az_email_post);
    r.post("/api/v1/authorizations", az_create);
    r.put("/api/v1/authorizations/{authz_id}", az_update);
    r.post("/api/v1/authorizations/{authz_id}/approve", az_approve);
    r.post("/api/v1/authorizations/{authz_id}/reject", az_reject);
    r.delete("/api/v1/authorizations/{authz_id}", az_delete);
}

pub fn register_command_filters(r: &mut Router) {
    r.get("/api/v1/command-groups", cg_list);
    r.post("/api/v1/command-groups", cg_create);
    r.put("/api/v1/command-groups/{group_id}", cg_update);
    r.delete("/api/v1/command-groups/{group_id}", cg_delete);
    r.get("/api/v1/command-filters", cf_list);
    r.post("/api/v1/command-filters", cf_create);
    r.put("/api/v1/command-filters/{filter_id}", cf_update);
    r.delete("/api/v1/command-filters/{filter_id}", cf_delete);
}

pub fn register_login_acls(r: &mut Router) {
    r.get("/api/v1/login-acls", la_list);
    r.post("/api/v1/login-acls", la_create);
    r.put("/api/v1/login-acls/{acl_id}", la_update);
    r.delete("/api/v1/login-acls/{acl_id}", la_delete);
}

pub fn register_access_review(r: &mut Router) {
    r.get("/api/v1/access-reviews", rv_list);
    r.post("/api/v1/access-reviews", rv_create);
    r.get("/api/v1/access-reviews/{campaign_id}/items", rv_items);
    r.post("/api/v1/access-reviews/{campaign_id}/items/{item_id}/decide", rv_decide);
    r.post("/api/v1/access-reviews/{campaign_id}/complete", rv_complete);
}

// ------------------------------------------------------------------ helpers

fn actor_id(r: &Req) -> Option<String> {
    r.header("x-user-id")
}
fn actor_name(r: &Req) -> String {
    r.header("x-user-name").unwrap_or_default()
}

async fn audit_as(
    s: &S,
    uid: Option<&str>,
    uname: &str,
    action: &str,
    rtype: &str,
    rid: &str,
    details: Option<Value>,
) -> Res<()> {
    audit::log_action(
        s,
        &audit::Entry {
            user_id: uid,
            username: uname,
            action,
            resource_type: rtype,
            resource_id: rid,
            details,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await
}

/// Audit as the request's actor (`X-User-Id` / `X-User-Name`).
async fn audit_actor(
    s: &S,
    r: &Req,
    action: &str,
    rtype: &str,
    rid: &str,
    details: Option<Value>,
) -> Res<()> {
    let id = actor_id(r);
    audit_as(s, id.as_deref(), &actor_name(r), action, rtype, rid, details).await
}

fn fields_of(body: &fapi::Body_) -> Res<Fields<'_>> {
    Ok(Fields::new(fapi::body_object(body)?))
}

fn opt_str_max(f: &mut Fields, name: &str, max: usize) -> Option<Option<String>> {
    match f.obj.get(name) {
        None | Some(Value::Null) => Some(None),
        Some(v) => match fapi::check_str(v, fapi::body_loc(name), None, Some(max)) {
            Ok(s) => Some(Some(s)),
            Err(e) => {
                f.errs.push(e);
                None
            }
        },
    }
}

fn list_max(f: &mut Fields, name: &str, max: usize) -> Option<Vec<String>> {
    let v = f.list_str(name, false)?;
    if v.len() > max {
        let input = f.obj.get(name).cloned().unwrap_or(Value::Null);
        f.errs.push(
            VErr::new(
                "too_long",
                fapi::body_loc(name),
                format!("List should have at most {max} items after validation, not {}", v.len()),
                input,
            )
            .with_ctx(json!({"field_type": "List", "max_length": max, "actual_length": v.len()})),
        );
        return None;
    }
    Some(v)
}

fn opt_dt(f: &mut Fields, name: &str) -> Option<Option<DateTime<Utc>>> {
    match f.obj.get(name) {
        None => Some(None),
        Some(v) => match parse_datetime(v, fapi::body_loc(name)) {
            Ok(d) => Some(d),
            Err(e) => {
                f.errs.push(e);
                None
            }
        },
    }
}

fn to_i32(n: i128) -> Res<i32> {
    i32::try_from(n).map_err(|_| Fail::Unhandled)
}

fn int_array(v: &[i128]) -> Res<Value> {
    let mut out = Vec::new();
    for n in v {
        out.push(json!(i64::try_from(*n).map_err(|_| Fail::Unhandled)?));
    }
    Ok(Value::Array(out))
}

fn qloc(name: &str) -> Vec<Value> {
    vec![json!("query"), json!(name)]
}

fn jv(r: &PgRow, c: &str) -> Res<Value> {
    let v: Option<Value> = r.try_get(c)?;
    Ok(v.unwrap_or_else(|| json!([])))
}

// ------------------------------------------------------------------ command groups

fn group_out(r: &PgRow) -> Res<Value> {
    Ok(json!({
        "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<Option<String>, _>("description")?.unwrap_or_default(),
        "patterns": jv(r, "patterns")?,
        "match_type": r.try_get::<Option<String>, _>("match_type")?.unwrap_or_default(),
        "id": r.try_get::<String, _>("id")?,
        "created_at": util::iso_z_opt(r.try_get("created_at")?),
    }))
}
const GROUP_COLS: &str = "id, name, description, patterns, match_type, created_at";

async fn cg_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {GROUP_COLS} FROM za_command_groups"))
        .fetch_all(&s.db)
        .await?;
    let out: Res<Vec<Value>> = rows.iter().map(group_out).collect();
    util::ok(200, &Value::Array(out?))
}

struct GroupIn {
    name: String,
    description: String,
    patterns: Vec<String>,
    match_type: String,
}

fn group_in(body: &fapi::Body_) -> Res<GroupIn> {
    let mut f = fields_of(body)?;
    let name = f.req_str("name", None, None);
    let description = f.def_str("description", "", None);
    let patterns = f.list_str("patterns", false);
    let match_type = f.def_str("match_type", "regex", None);
    f.done()?;
    Ok(GroupIn {
        name: name.unwrap(),
        description: description.unwrap(),
        patterns: patterns.unwrap(),
        match_type: match_type.unwrap(),
    })
}

async fn cg_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let g = group_in(&body)?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_groups WHERE name = $1")
        .bind(&g.name)
        .fetch_optional(&s.db)
        .await?;
    if exists.is_some() {
        return fapi::http(409, "command group name already exists");
    }
    let row = sqlx::query(&format!(
        "INSERT INTO za_command_groups (id, name, description, patterns, match_type, created_at) \
         VALUES ($1,$2,$3,$4::text::json,$5,now()) RETURNING {GROUP_COLS}"
    ))
    .bind(util::new_id())
    .bind(&g.name)
    .bind(&g.description)
    .bind(util::json_text(&json!(g.patterns)))
    .bind(&g.match_type)
    .fetch_one(&s.db)
    .await?;
    util::ok(201, &group_out(&row)?)
}

async fn cg_update(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let g = group_in(&body)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_groups WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "command group not found");
    }
    let row = sqlx::query(&format!(
        "UPDATE za_command_groups SET name=$2, description=$3, patterns=$4::text::json, match_type=$5 \
         WHERE id=$1 RETURNING {GROUP_COLS}"
    ))
    .bind(&id)
    .bind(&g.name)
    .bind(&g.description)
    .bind(util::json_text(&json!(g.patterns)))
    .bind(&g.match_type)
    .fetch_one(&s.db)
    .await?;
    util::ok(200, &group_out(&row)?)
}

async fn cg_delete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let id = r.param(0);
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_groups WHERE id = $1")
        .bind(id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "command group not found");
    }
    sqlx::query("DELETE FROM za_command_groups WHERE id = $1")
        .bind(id)
        .execute(&s.db)
        .await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ command filters

const FILTER_COLS: &str = "id, name, command_group_id, user_id, user_group_id, host_id, host_group_id, \
action, priority, enabled, created_at";

fn filter_out(r: &PgRow) -> Res<Value> {
    Ok(json!({
        "name": r.try_get::<String, _>("name")?,
        "command_group_id": r.try_get::<String, _>("command_group_id")?,
        "user_id": r.try_get::<Option<String>, _>("user_id")?,
        "user_group_id": r.try_get::<Option<String>, _>("user_group_id")?,
        "host_id": r.try_get::<Option<String>, _>("host_id")?,
        "host_group_id": r.try_get::<Option<String>, _>("host_group_id")?,
        "action": r.try_get::<Option<String>, _>("action")?.unwrap_or_default(),
        "priority": r.try_get::<Option<i32>, _>("priority")?.unwrap_or(0),
        "enabled": r.try_get::<Option<bool>, _>("enabled")?.unwrap_or(false),
        "id": r.try_get::<String, _>("id")?,
        "created_at": util::iso_z_opt(r.try_get("created_at")?),
    }))
}

async fn cf_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {FILTER_COLS} FROM za_command_filters"))
        .fetch_all(&s.db)
        .await?;
    let out: Res<Vec<Value>> = rows.iter().map(filter_out).collect();
    util::ok(200, &Value::Array(out?))
}

struct FilterIn {
    name: String,
    command_group_id: String,
    user_id: Option<String>,
    user_group_id: Option<String>,
    host_id: Option<String>,
    host_group_id: Option<String>,
    action: String,
    priority: i128,
    enabled: bool,
}

fn filter_in(body: &fapi::Body_) -> Res<FilterIn> {
    let mut f = fields_of(body)?;
    let name = f.req_str("name", None, None);
    let cg = f.req_str("command_group_id", None, None);
    let user_id = f.opt_str("user_id");
    let user_group_id = f.opt_str("user_group_id");
    let host_id = f.opt_str("host_id");
    let host_group_id = f.opt_str("host_group_id");
    let action = f.def_str("action", "deny", None);
    let priority = f.def_int("priority", 50);
    let enabled = f.def_bool("enabled", true);
    f.done()?;
    Ok(FilterIn {
        name: name.unwrap(),
        command_group_id: cg.unwrap(),
        user_id: user_id.unwrap(),
        user_group_id: user_group_id.unwrap(),
        host_id: host_id.unwrap(),
        host_group_id: host_group_id.unwrap(),
        action: action.unwrap(),
        priority: priority.unwrap(),
        enabled: enabled.unwrap(),
    })
}

async fn cf_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let f = filter_in(&body)?;
    let g: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_groups WHERE id = $1")
        .bind(&f.command_group_id)
        .fetch_optional(&s.db)
        .await?;
    if g.is_none() {
        return fapi::http(400, "command_group_id does not exist");
    }
    let prio = to_i32(f.priority)?;
    let row = sqlx::query(&format!(
        "INSERT INTO za_command_filters (id, name, command_group_id, user_id, user_group_id, host_id, \
         host_group_id, action, priority, enabled, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()) \
         RETURNING {FILTER_COLS}"
    ))
    .bind(util::new_id())
    .bind(&f.name)
    .bind(&f.command_group_id)
    .bind(&f.user_id)
    .bind(&f.user_group_id)
    .bind(&f.host_id)
    .bind(&f.host_group_id)
    .bind(&f.action)
    .bind(prio)
    .bind(f.enabled)
    .fetch_one(&s.db)
    .await?;
    let id: String = row.try_get("id")?;
    audit_actor(&s, &r, "command_filter.create", "command_filter", &id, Some(json!({"name": f.name}))).await?;
    util::ok(201, &filter_out(&row)?)
}

async fn cf_update(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let f = filter_in(&body)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_filters WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "command filter not found");
    }
    let prio = to_i32(f.priority)?;
    let row = sqlx::query(&format!(
        "UPDATE za_command_filters SET name=$2, command_group_id=$3, user_id=$4, user_group_id=$5, \
         host_id=$6, host_group_id=$7, action=$8, priority=$9, enabled=$10 WHERE id=$1 RETURNING {FILTER_COLS}"
    ))
    .bind(&id)
    .bind(&f.name)
    .bind(&f.command_group_id)
    .bind(&f.user_id)
    .bind(&f.user_group_id)
    .bind(&f.host_id)
    .bind(&f.host_group_id)
    .bind(&f.action)
    .bind(prio)
    .bind(f.enabled)
    .fetch_one(&s.db)
    .await?;
    audit_actor(&s, &r, "command_filter.update", "command_filter", &id, None).await?;
    util::ok(200, &filter_out(&row)?)
}

async fn cf_delete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_command_filters WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "command filter not found");
    }
    sqlx::query("DELETE FROM za_command_filters WHERE id = $1")
        .bind(&id)
        .execute(&s.db)
        .await?;
    audit_actor(&s, &r, "command_filter.delete", "command_filter", &id, None).await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ login ACLs

const ACL_COLS: &str = "id, name, user_id, user_group_id, ip_cidr, time_start, time_end, days_of_week, \
action, priority, enabled, created_at";

fn acl_out(r: &PgRow) -> Res<Value> {
    let days: Option<Value> = r.try_get("days_of_week")?;
    Ok(json!({
        "name": r.try_get::<String, _>("name")?,
        "user_id": r.try_get::<Option<String>, _>("user_id")?,
        "user_group_id": r.try_get::<Option<String>, _>("user_group_id")?,
        "ip_cidr": r.try_get::<Option<String>, _>("ip_cidr")?,
        "time_start": r.try_get::<Option<String>, _>("time_start")?,
        "time_end": r.try_get::<Option<String>, _>("time_end")?,
        "days_of_week": days.unwrap_or_else(|| json!([])),
        "action": r.try_get::<Option<String>, _>("action")?.unwrap_or_default(),
        "priority": r.try_get::<Option<i32>, _>("priority")?.unwrap_or(0),
        "enabled": r.try_get::<Option<bool>, _>("enabled")?.unwrap_or(false),
        "id": r.try_get::<String, _>("id")?,
        "created_at": util::iso_z_opt(r.try_get("created_at")?),
    }))
}

struct AclIn {
    name: String,
    user_id: Option<String>,
    user_group_id: Option<String>,
    ip_cidr: Option<String>,
    time_start: Option<String>,
    time_end: Option<String>,
    days: Vec<i128>,
    action: String,
    priority: i128,
    enabled: bool,
}

fn acl_in(body: &fapi::Body_) -> Res<AclIn> {
    let mut f = fields_of(body)?;
    let name = f.req_str("name", None, None);
    let user_id = f.opt_str("user_id");
    let user_group_id = f.opt_str("user_group_id");
    let ip_cidr = f.opt_str("ip_cidr");
    let time_start = f.opt_str("time_start");
    let time_end = f.opt_str("time_end");
    let days = f.def_list_int("days_of_week", vec![0, 1, 2, 3, 4, 5, 6]);
    let action = f.def_str("action", "allow", None);
    let priority = f.def_int("priority", 50);
    let enabled = f.def_bool("enabled", true);
    f.done()?;
    Ok(AclIn {
        name: name.unwrap(),
        user_id: user_id.unwrap(),
        user_group_id: user_group_id.unwrap(),
        ip_cidr: ip_cidr.unwrap(),
        time_start: time_start.unwrap(),
        time_end: time_end.unwrap(),
        days: days.unwrap(),
        action: action.unwrap(),
        priority: priority.unwrap(),
        enabled: enabled.unwrap(),
    })
}

async fn la_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {ACL_COLS} FROM za_login_acls"))
        .fetch_all(&s.db)
        .await?;
    let out: Res<Vec<Value>> = rows.iter().map(acl_out).collect();
    util::ok(200, &Value::Array(out?))
}

async fn la_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let a = acl_in(&body)?;
    if a.user_id.as_deref().unwrap_or("").is_empty() && a.user_group_id.as_deref().unwrap_or("").is_empty() {
        return fapi::http(400, "user_id or user_group_id required");
    }
    let prio = to_i32(a.priority)?;
    let days = util::json_text(&int_array(&a.days)?);
    let row = sqlx::query(&format!(
        "INSERT INTO za_login_acls (id, name, user_id, user_group_id, ip_cidr, time_start, time_end, \
         days_of_week, action, priority, enabled, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text::json,$9,$10,$11,now()) \
         RETURNING {ACL_COLS}"
    ))
    .bind(util::new_id())
    .bind(&a.name)
    .bind(&a.user_id)
    .bind(&a.user_group_id)
    .bind(&a.ip_cidr)
    .bind(&a.time_start)
    .bind(&a.time_end)
    .bind(days)
    .bind(&a.action)
    .bind(prio)
    .bind(a.enabled)
    .fetch_one(&s.db)
    .await?;
    let id: String = row.try_get("id")?;
    audit_actor(&s, &r, "login_acl.create", "login_acl", &id, Some(json!({"name": a.name}))).await?;
    util::ok(201, &acl_out(&row)?)
}

async fn la_update(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let a = acl_in(&body)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_login_acls WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "login ACL not found");
    }
    let prio = to_i32(a.priority)?;
    let days = util::json_text(&int_array(&a.days)?);
    let row = sqlx::query(&format!(
        "UPDATE za_login_acls SET name=$2, user_id=$3, user_group_id=$4, ip_cidr=$5, time_start=$6, \
         time_end=$7, days_of_week=$8::text::json, action=$9, priority=$10, enabled=$11 WHERE id=$1 RETURNING {ACL_COLS}"
    ))
    .bind(&id)
    .bind(&a.name)
    .bind(&a.user_id)
    .bind(&a.user_group_id)
    .bind(&a.ip_cidr)
    .bind(&a.time_start)
    .bind(&a.time_end)
    .bind(days)
    .bind(&a.action)
    .bind(prio)
    .bind(a.enabled)
    .fetch_one(&s.db)
    .await?;
    audit_actor(&s, &r, "login_acl.update", "login_acl", &id, None).await?;
    util::ok(200, &acl_out(&row)?)
}

async fn la_delete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_login_acls WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "login ACL not found");
    }
    sqlx::query("DELETE FROM za_login_acls WHERE id = $1")
        .bind(&id)
        .execute(&s.db)
        .await?;
    audit_actor(&s, &r, "login_acl.delete", "login_acl", &id, None).await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ access review

const CAMPAIGN_COLS: &str = "id, name, due_date, created_by, status, created_at, completed_at";

async fn campaign_out(s: &S, r: &PgRow) -> Res<Value> {
    let id: String = r.try_get("id")?;
    let (total, pending): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE decision = 'pending') FROM za_access_review_items WHERE campaign_id = $1",
    )
    .bind(&id)
    .fetch_one(&s.db)
    .await?;
    Ok(json!({
        "id": id,
        "name": r.try_get::<String, _>("name")?,
        "due_date": util::iso_z_opt(r.try_get("due_date")?),
        "created_by": r.try_get::<Option<String>, _>("created_by")?,
        "status": r.try_get::<String, _>("status")?,
        "created_at": util::iso_z_opt(r.try_get("created_at")?),
        "completed_at": util::iso_z_opt(r.try_get("completed_at")?),
        "total_items": total,
        "pending_items": pending,
    }))
}

fn item_out(r: &PgRow) -> Res<Value> {
    Ok(json!({
        "id": r.try_get::<String, _>("id")?,
        "campaign_id": r.try_get::<String, _>("campaign_id")?,
        "authorization_id": r.try_get::<String, _>("authorization_id")?,
        "authorization_name": r.try_get::<Option<String>, _>("authorization_name")?.unwrap_or_default(),
        "decision": r.try_get::<String, _>("decision")?,
        "reviewed_by": r.try_get::<Option<String>, _>("reviewed_by")?,
        "reviewed_at": util::iso_z_opt(r.try_get("reviewed_at")?),
    }))
}
const ITEM_COLS: &str = "id, campaign_id, authorization_id, authorization_name, decision, reviewed_by, reviewed_at";

async fn rv_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let rows = sqlx::query(&format!(
        "SELECT {CAMPAIGN_COLS} FROM za_access_review_campaigns ORDER BY created_at DESC"
    ))
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(campaign_out(&s, row).await?);
    }
    util::ok(200, &Value::Array(out))
}

async fn rv_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let mut f = fields_of(&body)?;
    let name = f.req_str("name", None, None);
    let due = opt_dt(&mut f, "due_date");
    f.done()?;
    let (name, due) = (name.unwrap(), due.unwrap());
    let created_by = actor_id(&r);
    let mut tx = s.db.begin().await?;
    let cid = util::new_id();
    sqlx::query(
        "INSERT INTO za_access_review_campaigns (id, name, due_date, created_by, status, created_at) \
         VALUES ($1,$2,$3,$4,'open',now())",
    )
    .bind(&cid)
    .bind(&name)
    .bind(due)
    .bind(&created_by)
    .execute(&mut *tx)
    .await?;
    let active = sqlx::query("SELECT id, name FROM za_authorizations WHERE enabled IS TRUE")
        .fetch_all(&mut *tx)
        .await?;
    for a in &active {
        sqlx::query(
            "INSERT INTO za_access_review_items (id, campaign_id, authorization_id, authorization_name, decision) \
             VALUES ($1,$2,$3,$4,'pending')",
        )
        .bind(util::new_id())
        .bind(&cid)
        .bind(a.try_get::<String, _>("id")?)
        .bind(a.try_get::<String, _>("name")?)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    audit_actor(&s, &r, "access_review.create", "access_review_campaign", &cid, Some(json!({"name": name}))).await?;
    let row = sqlx::query(&format!("SELECT {CAMPAIGN_COLS} FROM za_access_review_campaigns WHERE id = $1"))
        .bind(&cid)
        .fetch_one(&s.db)
        .await?;
    util::ok(201, &campaign_out(&s, &row).await?)
}

async fn rv_items(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let rows = sqlx::query(&format!(
        "SELECT {ITEM_COLS} FROM za_access_review_items WHERE campaign_id = $1"
    ))
    .bind(r.param(0))
    .fetch_all(&s.db)
    .await?;
    let out: Res<Vec<Value>> = rows.iter().map(item_out).collect();
    util::ok(200, &Value::Array(out?))
}

async fn rv_decide(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let mut f = fields_of(&body)?;
    let decision = f.req_str("decision", None, None);
    f.done()?;
    let decision = decision.unwrap();
    if decision != "keep" && decision != "revoke" {
        return fapi::http(400, "decision must be 'keep' or 'revoke'");
    }
    let (cid, iid) = (r.param(0).to_string(), r.param(1).to_string());
    let item = sqlx::query(&format!(
        "SELECT {ITEM_COLS} FROM za_access_review_items WHERE id = $1 AND campaign_id = $2"
    ))
    .bind(&iid)
    .bind(&cid)
    .fetch_optional(&s.db)
    .await?;
    let Some(item) = item else {
        return fapi::http(404, "review item not found");
    };
    let authz_id: String = item.try_get("authorization_id")?;
    let actor = actor_id(&r);
    let mut tx = s.db.begin().await?;
    let updated = sqlx::query(&format!(
        "UPDATE za_access_review_items SET decision=$2, reviewed_by=$3, reviewed_at=$4 WHERE id=$1 RETURNING {ITEM_COLS}"
    ))
    .bind(&iid)
    .bind(&decision)
    .bind(&actor)
    .bind(Utc::now())
    .fetch_one(&mut *tx)
    .await?;
    if decision == "revoke" {
        sqlx::query("UPDATE za_authorizations SET enabled = false, status = 'revoked' WHERE id = $1")
            .bind(&authz_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    audit_actor(
        &s,
        &r,
        "access_review.decide",
        "access_review_item",
        &iid,
        Some(json!({"decision": decision, "authorization_id": authz_id})),
    )
    .await?;
    util::ok(200, &item_out(&updated)?)
}

async fn rv_complete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let cid = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_access_review_campaigns WHERE id = $1")
        .bind(&cid)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "campaign not found");
    }
    let row = sqlx::query(&format!(
        "UPDATE za_access_review_campaigns SET status='completed', completed_at=$2 WHERE id=$1 RETURNING {CAMPAIGN_COLS}"
    ))
    .bind(&cid)
    .bind(Utc::now())
    .fetch_one(&s.db)
    .await?;
    audit_actor(&s, &r, "access_review.complete", "access_review_campaign", &cid, None).await?;
    util::ok(200, &campaign_out(&s, &row).await?)
}

// ------------------------------------------------------------------ host tree viewers

/// `require_real_admin`.
fn require_real_admin(r: &Req) -> Res<()> {
    let real = r.header("x-user-real-role");
    let eff = match real {
        Some(v) => v,
        None => r.header("x-user-role").unwrap_or_default(),
    };
    if eff == "admin" || eff == "superadmin" {
        Ok(())
    } else {
        fapi::http(403, "admin role required")
    }
}

fn viewer_out(r: &PgRow) -> Res<Value> {
    let created: Option<DateTime<Utc>> = r.try_get("created_at")?;
    Ok(json!({
        "id": r.try_get::<String, _>("id")?,
        "host_group_id": r.try_get::<Option<String>, _>("host_group_id")?,
        "tag_selector": r.try_get::<Option<String>, _>("tag_selector")?,
        "user_id": r.try_get::<Option<String>, _>("user_id")?,
        "user_group_id": r.try_get::<Option<String>, _>("user_group_id")?,
        "created_by": r.try_get::<Option<String>, _>("created_by")?,
        "created_at": util::isoformat_opt(created),
    }))
}
const VIEWER_COLS: &str = "id, host_group_id, tag_selector, user_id, user_group_id, created_by, created_at";

fn viewer_resource(r: &PgRow) -> Res<(&'static str, String)> {
    let sel: Option<String> = r.try_get("tag_selector")?;
    if sel.map(|x| !x.is_empty()).unwrap_or(false) {
        Ok(("host_tag_viewer", r.try_get("id")?))
    } else {
        Ok(("host_group", r.try_get::<Option<String>, _>("host_group_id")?.unwrap_or_default()))
    }
}

async fn hv_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    require_real_admin(&r)?;
    let mut errs = Vec::new();
    let hg = r.q("host_group_id").map(str::to_string);
    if let Some(h) = &hg {
        if let Err(e) = fapi::check_str_len(h, qloc("host_group_id"), None, Some(36)) {
            errs.push(e);
        }
    }
    let mut tags = false;
    if let Some(t) = r.q("tags") {
        match fapi::check_bool(&json!(t), qloc("tags")) {
            Ok(b) => tags = b,
            Err(e) => errs.push(e),
        }
    }
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let mut sql = format!("SELECT {VIEWER_COLS} FROM za_host_group_viewers WHERE true");
    let hg = hg.filter(|h| !h.is_empty());
    if hg.is_some() {
        sql.push_str(" AND host_group_id = $1");
    }
    if tags {
        sql.push_str(" AND tag_selector IS NOT NULL");
    }
    sql.push_str(" ORDER BY created_at");
    let mut q = sqlx::query(&sql);
    if let Some(h) = &hg {
        q = q.bind(h);
    }
    let rows = q.fetch_all(&s.db).await?;
    let out: Res<Vec<Value>> = rows.iter().map(viewer_out).collect();
    util::ok(200, &Value::Array(out?))
}

async fn hv_add(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    require_real_admin(&r)?;
    let mut f = fields_of(&body)?;
    let host_group_id = opt_str_max(&mut f, "host_group_id", 36);
    let tag_selector = opt_str_max(&mut f, "tag_selector", 2000);
    let user_ids = list_max(&mut f, "user_ids", 500);
    let group_ids = list_max(&mut f, "user_group_ids", 500);
    f.done()?;
    let (host_group_id, tag_selector) = (host_group_id.unwrap(), tag_selector.unwrap());
    let dedupe = |v: Vec<String>| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for x in v.into_iter().filter(|x| !x.is_empty()) {
            if !out.contains(&x) {
                out.push(x);
            }
        }
        out
    };
    let user_ids = dedupe(user_ids.unwrap());
    let group_ids = dedupe(group_ids.unwrap());
    if user_ids.is_empty() && group_ids.is_empty() {
        return fapi::http(400, "at least one user or user group is required");
    }
    let host_group_id = host_group_id.filter(|h| !h.is_empty());
    let tag_selector = tag_selector.filter(|t| !t.is_empty());
    if host_group_id.is_some() == tag_selector.is_some() {
        return fapi::http(400, "give exactly one of host_group_id or tag_selector");
    }
    let mut selector: Option<String> = None;
    if let Some(t) = &tag_selector {
        match sr_hosttags::canonical_selector(t) {
            Ok(c) => selector = Some(c),
            Err(e) => return fapi::http(400, e.to_string()),
        }
    } else if !host_group_exists(&s, host_group_id.as_deref().unwrap_or("")).await? {
        return fapi::http(404, "host group not found");
    }
    if !user_ids.is_empty() {
        let known: Vec<String> = sqlx::query_scalar("SELECT id FROM za_users WHERE id = ANY($1)")
            .bind(&user_ids)
            .fetch_all(&s.db)
            .await?;
        if user_ids.iter().any(|u| !known.contains(u)) {
            return fapi::http(400, "unknown user id(s)");
        }
    }
    if !group_ids.is_empty() {
        let known: Vec<String> = sqlx::query_scalar("SELECT id FROM za_user_groups WHERE id = ANY($1)")
            .bind(&group_ids)
            .fetch_all(&s.db)
            .await?;
        if group_ids.iter().any(|u| !known.contains(u)) {
            return fapi::http(400, "unknown user group id(s)");
        }
    }
    let existing = if let Some(h) = &host_group_id {
        sqlx::query(&format!("SELECT {VIEWER_COLS} FROM za_host_group_viewers WHERE host_group_id = $1"))
            .bind(h)
            .fetch_all(&s.db)
            .await?
    } else {
        sqlx::query(&format!("SELECT {VIEWER_COLS} FROM za_host_group_viewers WHERE tag_selector = $1"))
            .bind(&selector)
            .fetch_all(&s.db)
            .await?
    };
    let mut have_users = Vec::new();
    let mut have_groups = Vec::new();
    for e in &existing {
        if let Some(u) = e.try_get::<Option<String>, _>("user_id")?.filter(|u| !u.is_empty()) {
            have_users.push(u);
        }
        if let Some(g) = e.try_get::<Option<String>, _>("user_group_id")?.filter(|u| !u.is_empty()) {
            have_groups.push(g);
        }
    }
    let creator = actor_id(&r);
    let mut todo: Vec<(Option<&String>, Option<&String>)> = Vec::new();
    for u in user_ids.iter().filter(|u| !have_users.contains(u)) {
        todo.push((Some(u), None));
    }
    for g in group_ids.iter().filter(|g| !have_groups.contains(g)) {
        todo.push((None, Some(g)));
    }
    let mut tx = s.db.begin().await?;
    let mut created: Vec<PgRow> = Vec::new();
    for (u, g) in todo {
        let row = sqlx::query(&format!(
            "INSERT INTO za_host_group_viewers (id, host_group_id, tag_selector, user_id, user_group_id, created_by, created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,now()) RETURNING {VIEWER_COLS}"
        ))
        .bind(util::new_id())
        .bind(&host_group_id)
        .bind(&selector)
        .bind(u)
        .bind(g)
        .bind(&creator)
        .fetch_one(&mut *tx)
        .await?;
        created.push(row);
    }
    tx.commit().await?;
    for v in &created {
        let (rtype, rid) = viewer_resource(v)?;
        let details = json!({
            "viewer_id": v.try_get::<String, _>("id")?,
            "user_id": v.try_get::<Option<String>, _>("user_id")?,
            "user_group_id": v.try_get::<Option<String>, _>("user_group_id")?,
            "tag_selector": v.try_get::<Option<String>, _>("tag_selector")?,
            "access": "view",
        });
        audit_actor(&s, &r, "host_group_viewer.add", rtype, &rid, Some(details)).await?;
    }
    let out: Res<Vec<Value>> = created.iter().map(viewer_out).collect();
    util::ok(201, &Value::Array(out?))
}

async fn hv_remove(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    require_real_admin(&r)?;
    let id = r.param(0).to_string();
    let row = sqlx::query(&format!("SELECT {VIEWER_COLS} FROM za_host_group_viewers WHERE id = $1"))
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    let Some(v) = row else {
        return fapi::http(404, "viewer not found");
    };
    let details = json!({
        "viewer_id": v.try_get::<String, _>("id")?,
        "user_id": v.try_get::<Option<String>, _>("user_id")?,
        "user_group_id": v.try_get::<Option<String>, _>("user_group_id")?,
        "tag_selector": v.try_get::<Option<String>, _>("tag_selector")?,
    });
    let (rtype, rid) = viewer_resource(&v)?;
    sqlx::query("DELETE FROM za_host_group_viewers WHERE id = $1")
        .bind(&id)
        .execute(&s.db)
        .await?;
    audit_actor(&s, &r, "host_group_viewer.remove", rtype, &rid, Some(details)).await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ authorizations

struct AuthzIn {
    name: String,
    user_id: Option<String>,
    user_group_id: Option<String>,
    host_id: Option<String>,
    host_group_id: Option<String>,
    user_ids: Vec<String>,
    user_group_ids: Vec<String>,
    host_ids: Vec<String>,
    host_group_ids: Vec<String>,
    host_tag_selectors: Vec<String>,
    credential_id: Option<String>,
    credential_ids: Vec<String>,
    actions: Vec<String>,
    date_start: Option<DateTime<Utc>>,
    date_expired: Option<DateTime<Utc>>,
}

fn authz_in(body: &fapi::Body_) -> Res<AuthzIn> {
    let mut f = fields_of(body)?;
    let name = f.req_str("name", None, None);
    let user_id = f.opt_str("user_id");
    let user_group_id = f.opt_str("user_group_id");
    let host_id = f.opt_str("host_id");
    let host_group_id = f.opt_str("host_group_id");
    let user_ids = f.list_str("user_ids", false);
    let user_group_ids = f.list_str("user_group_ids", false);
    let host_ids = f.list_str("host_ids", false);
    let host_group_ids = f.list_str("host_group_ids", false);
    let tags = if matches!(f.obj.get("host_tag_selectors"), Some(Value::Null)) {
        Some(vec![])
    } else {
        f.list_str("host_tag_selectors", false)
    };
    let credential_id = f.opt_str("credential_id");
    let credential_ids = f.list_str("credential_ids", false);
    let actions = if f.obj.contains_key("actions") {
        f.list_str("actions", false)
    } else {
        Some(vec!["ssh".to_string()])
    };
    let date_start = opt_dt(&mut f, "date_start");
    let date_expired = opt_dt(&mut f, "date_expired");
    f.done()?;
    Ok(AuthzIn {
        name: name.unwrap(),
        user_id: user_id.unwrap(),
        user_group_id: user_group_id.unwrap(),
        host_id: host_id.unwrap(),
        host_group_id: host_group_id.unwrap(),
        user_ids: user_ids.unwrap(),
        user_group_ids: user_group_ids.unwrap(),
        host_ids: host_ids.unwrap(),
        host_group_ids: host_group_ids.unwrap(),
        host_tag_selectors: tags.unwrap(),
        credential_id: credential_id.unwrap(),
        credential_ids: credential_ids.unwrap(),
        actions: actions.unwrap(),
        date_start: date_start.unwrap(),
        date_expired: date_expired.unwrap(),
    })
}

/// `_merge(arr, scalar)`.
fn merge(arr: &[String], scalar: &Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in arr.iter().chain(scalar.iter().filter(|s| !s.is_empty())) {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

async fn default_ttl_days(s: &S) -> Res<i64> {
    let platform = store::merged(store::platform_defaults(), store::setting_value(s, "platform").await?);
    match platform.get("authorization_default_ttl_days") {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.trunc() as i64))
            .ok_or(Fail::Unhandled),
        Some(Value::String(t)) => crate::pyval::int_from_str(t).map(|v| v as i64).ok_or(Fail::Unhandled),
        Some(Value::Bool(b)) => Ok(*b as i64),
        _ => Err(Fail::Unhandled),
    }
}

/// `_apply_and_require_reapproval`: returns the audit note when approval was waived.
fn apply_reapproval(
    a: &mut Authz,
    p: &AuthzIn,
    ttl_days: i64,
    actor: &str,
    real_role: Option<&str>,
) -> Res<Option<&'static str>> {
    let users = merge(&p.user_ids, &p.user_id);
    let ugroups = merge(&p.user_group_ids, &p.user_group_id);
    let hosts = merge(&p.host_ids, &p.host_id);
    let hgroups = merge(&p.host_group_ids, &p.host_group_id);
    let tag_sels = match sr_hosttags::canonical_selectors(&p.host_tag_selectors) {
        Ok(t) => t,
        Err(e) => return fapi::http(400, e.to_string()),
    };
    if users.is_empty() && ugroups.is_empty() {
        return fapi::http(400, "at least one user or user group is required");
    }
    if hosts.is_empty() && hgroups.is_empty() && tag_sels.is_empty() {
        return fapi::http(400, "at least one host, host group or tag selector is required");
    }
    a.name = p.name.clone();
    a.user_id = users.first().cloned();
    a.user_group_id = ugroups.first().cloned();
    a.host_id = hosts.first().cloned();
    a.host_group_id = hgroups.first().cloned();
    a.user_ids = users;
    a.user_group_ids = ugroups;
    a.host_ids = hosts;
    a.host_group_ids = hgroups;
    a.host_tag_selectors = tag_sels;
    let creds = merge(&p.credential_ids, &p.credential_id);
    a.credential_id = creds.first().cloned();
    a.credential_ids = creds;
    a.actions = p.actions.clone();
    a.date_start = p.date_start;
    a.date_expired = Some(
        p.date_expired
            .unwrap_or_else(|| Utc::now() + Duration::days(ttl_days)),
    );
    let waived = sr_adminapproval::is_admin_role(real_role);
    a.requested_by = Some(actor.to_string());
    if waived {
        a.status = "active".into();
        a.enabled = true;
        a.approved_by = Some(actor.to_string());
        a.approved_at = Some(Utc::now());
        Ok(Some(sr_adminapproval::NOT_REQUIRED))
    } else {
        a.status = "pending_approval".into();
        a.enabled = false;
        a.approved_by = None;
        a.approved_at = None;
        Ok(None)
    }
}

fn scope_details(a: &Authz) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("host_ids".into(), json!(a.host_ids));
    m.insert("host_group_ids".into(), json!(a.host_group_ids));
    m.insert("host_tag_selectors".into(), json!(a.host_tag_selectors));
    m
}

async fn az_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {AUTHZ_COLS} FROM za_authorizations"))
        .fetch_all(&s.db)
        .await?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(Authz::from_row(row)?.to_out());
    }
    util::ok(200, &Value::Array(out))
}

async fn az_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let p = authz_in(&body)?;
    let actor = match actor_id(&r).filter(|a| !a.is_empty()) {
        Some(a) => a,
        None => return fapi::http(401, "user identity required"),
    };
    let ttl = default_ttl_days(&s).await?;
    let mut a = Authz {
        id: util::new_id(),
        ..Default::default()
    };
    let waived = apply_reapproval(&mut a, &p, ttl, &actor, r.header("x-user-real-role").as_deref())?;
    let a = insert_authz(&s, &a).await?;
    let mut d = serde_json::Map::new();
    d.insert("name".into(), json!(a.name));
    d.insert("auto_approved".into(), json!(a.status == "active"));
    d.extend(scope_details(&a));
    if let Some(w) = waived {
        d.insert("approval".into(), json!(w));
    }
    audit_actor(&s, &r, "authorization.create", "authorization", &a.id, Some(Value::Object(d))).await?;
    if a.status == "pending_approval" {
        send_approval_request_emails(&s, &a).await;
    }
    util::ok(201, &a.to_out())
}

async fn az_update(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let p = authz_in(&body)?;
    let actor = match actor_id(&r).filter(|a| !a.is_empty()) {
        Some(a) => a,
        None => return fapi::http(401, "user identity required"),
    };
    let Some(mut a) = fetch_authz(&s, r.param(0)).await? else {
        return fapi::http(404, "authorization not found");
    };
    if a.request_kind.as_deref() == Some(USER_REQUEST) {
        return fapi::http(
            409,
            "access requests cannot be edited — approve or reject it, or create a separate rule",
        );
    }
    let ttl = default_ttl_days(&s).await?;
    let waived = apply_reapproval(&mut a, &p, ttl, &actor, r.header("x-user-real-role").as_deref())?;
    let a = save_authz(&s.db, &a).await?;
    let mut d = serde_json::Map::new();
    d.insert("auto_approved".into(), json!(a.status == "active"));
    d.extend(scope_details(&a));
    if let Some(w) = waived {
        d.insert("approval".into(), json!(w));
    }
    audit_actor(&s, &r, "authorization.update", "authorization", &a.id, Some(Value::Object(d))).await?;
    if a.status == "pending_approval" {
        send_approval_request_emails(&s, &a).await;
    }
    util::ok(200, &a.to_out())
}

/// Take a still-pending authorization out of `pending_approval`, atomically (Python: claim_pending).
/// Every path that decides one read the row, checked `status` and wrote it back unconditionally, so
/// two racing requests both passed the check and both decided. This conditional UPDATE is the check:
/// exactly one of them changes a pending row (and holds its lock until the transaction ends); the
/// loser gets `false`, must roll back and refuse.
async fn claim_pending(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, id: &str, new_status: &str) -> Res<bool> {
    let done = sqlx::query("UPDATE za_authorizations SET status = $2 WHERE id = $1 AND status = 'pending_approval'")
        .bind(id)
        .bind(new_status)
        .execute(&mut **tx)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Current status of an authorization after a lost claim (None: the row is gone).
async fn status_now(s: &S, id: &str) -> Res<Option<String>> {
    Ok(sqlx::query_scalar("SELECT status FROM za_authorizations WHERE id = $1")
        .bind(id)
        .fetch_optional(&s.db)
        .await?)
}

async fn az_decide(s: S, r: Req, approve: bool) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let actor = match actor_id(&r).filter(|a| !a.is_empty()) {
        Some(a) => a,
        None => return fapi::http(401, "user identity required"),
    };
    let Some(mut a) = fetch_authz(&s, r.param(0)).await? else {
        return fapi::http(404, "authorization not found");
    };
    if a.status != "pending_approval" {
        return fapi::http(400, format!("authorization is {}, not pending approval", a.status));
    }
    if a.requested_by.as_deref() == Some(actor.as_str()) {
        return fapi::http(
            403,
            if approve {
                "the requester cannot approve their own authorization"
            } else {
                "the requester cannot reject their own authorization"
            },
        );
    }
    if a.guard_decision(Some(&actor)).is_err() {
        return fapi::http(403, GUARD_MSG);
    }
    let now = Utc::now();
    if approve {
        if a.start_window(now).is_err() {
            return fapi::http(409, "access request has no duration");
        }
        a.status = "active".into();
        a.enabled = true;
        a.approved_at = Some(now);
    } else {
        a.status = "rejected".into();
        a.enabled = false;
        a.approved_at = Some(Utc::now());
    }
    a.approved_by = Some(actor);
    // The status check above is a read; only the conditional claim decides.
    let mut tx = s.db.begin().await?;
    if !claim_pending(&mut tx, &a.id, &a.status).await? {
        tx.rollback().await?;
        return match status_now(&s, &a.id).await? {
            None => fapi::http(404, "authorization not found"),
            Some(st) => fapi::http(400, format!("authorization is {st}, not pending approval")),
        };
    }
    let a = save_authz(&mut *tx, &a).await?;
    tx.commit().await?;
    audit_actor(
        &s,
        &r,
        if approve { "authorization.approve" } else { "authorization.reject" },
        "authorization",
        &a.id,
        Some(json!({"requested_by": a.requested_by, "request_kind": a.request_kind})),
    )
    .await?;
    util::ok(200, &a.to_out())
}

async fn az_approve(s: S, r: Req) -> HResult {
    az_decide(s, r, true).await
}
async fn az_reject(s: S, r: Req) -> HResult {
    az_decide(s, r, false).await
}

async fn az_delete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let id = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_authorizations WHERE id = $1")
        .bind(&id)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "authorization not found");
    }
    sqlx::query("DELETE FROM za_authorizations WHERE id = $1")
        .bind(&id)
        .execute(&s.db)
        .await?;
    audit_actor(&s, &r, "authorization.delete", "authorization", &id, None).await?;
    Ok(util::no_content())
}

// ---- email-action

struct Tok {
    id: String,
    authorization_id: String,
    approver_user_id: String,
    action: String,
}

type Validated = Result<(Tok, Authz, store::UserRow), axum::response::Response>;

async fn validate_email_token(s: &S, token: &str) -> Res<Validated> {
    let page = |t: &str, m: &str| Ok(Err(html_page(t, m)));
    let row = sqlx::query(
        "SELECT id, authorization_id, approver_user_id, action, expires_at, used_at \
         FROM za_authz_approval_tokens WHERE token_hash = $1",
    )
    .bind(sha256_hex(token))
    .fetch_optional(&s.db)
    .await?;
    let Some(row) = row else {
        return page("Link not found", "This approval link is invalid.");
    };
    let used: Option<DateTime<Utc>> = row.try_get("used_at")?;
    if used.is_some() {
        return page("Already used", "This approval link has already been used.");
    }
    let expires: DateTime<Utc> = row.try_get("expires_at")?;
    if expires < Utc::now() {
        return page(
            "Link expired",
            "This approval link has expired — please review the request in the SeyalRun console.",
        );
    }
    let tok = Tok {
        id: row.try_get("id")?,
        authorization_id: row.try_get("authorization_id")?,
        approver_user_id: row.try_get("approver_user_id")?,
        action: row.try_get("action")?,
    };
    let Some(authz) = fetch_authz(s, &tok.authorization_id).await? else {
        return page("Not found", "The related authorization request no longer exists.");
    };
    if authz.status != "pending_approval" {
        return page(
            "Already handled",
            &format!("This request is already '{}' — no action was taken.", authz.status),
        );
    }
    let approver = store::user_by_id(s, &tok.approver_user_id).await?;
    let Some(approver) = approver.filter(|u| u.is_active) else {
        return page("Not authorized", "This approver account is no longer active.");
    };
    if !sr_rbaccore::bypasses_authz(&crate::rbac::effective_roles(s, &approver.id).await?) {
        return page("Not authorized", "This account no longer has approval privileges.");
    }
    if authz.requested_by.as_deref() == Some(approver.id.as_str()) {
        return page("Not allowed", "The requester cannot approve their own authorization.");
    }
    if authz.guard_decision(Some(&approver.id)).is_err() {
        return page("Not allowed", "The requester cannot decide their own access request.");
    }
    Ok(Ok((tok, authz, approver)))
}

fn email_token(r: &Req) -> Res<String> {
    match r.q("token") {
        Some(t) => Ok(t.to_string()),
        None => Err(Fail::Validation(vec![fapi::missing_query("token")])),
    }
}

async fn az_email_get(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let token = email_token(&r)?;
    match validate_email_token(&s, &token).await? {
        Err(page) => Ok(page),
        Ok((tok, authz, _)) => {
            let verb = if tok.action == "approve" { "Approve" } else { "Reject" };
            Ok(confirm_page(verb, &authz.name, &token))
        }
    }
}

async fn az_email_post(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let token = email_token(&r)?;
    let (tok, mut authz, approver) = match validate_email_token(&s, &token).await? {
        Err(page) => return Ok(page),
        Ok(v) => v,
    };
    let now = Utc::now();
    if tok.action == "approve" {
        if authz.start_window(now).is_err() {
            return fapi::http(409, "access request has no duration");
        }
        authz.status = "active".into();
        authz.enabled = true;
    } else {
        authz.status = "rejected".into();
        authz.enabled = false;
    }
    // The validation above is a read; two POSTs (a double click, two approvers) can both pass it.
    // What decides is conditional: the request must still be pending (claimed first, so concurrent
    // links for one request queue on its row instead of deadlocking on each other's tokens) and this
    // token still unused. Losing either rolls everything back and answers with the page a later
    // click gets ("Already used" / "Already handled").
    let used_at = Utc::now();
    let mut tx = s.db.begin().await?;
    let mut decided = claim_pending(&mut tx, &authz.id, &authz.status).await?;
    if decided {
        decided = sqlx::query("UPDATE za_authz_approval_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL")
            .bind(&tok.id)
            .bind(used_at)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1;
    }
    if !decided {
        tx.rollback().await?;
        return Ok(match validate_email_token(&s, &token).await? {
            Err(page) => page,
            Ok(_) => html_page("Already used", "This approval link has already been used."),
        });
    }
    sqlx::query(
        "UPDATE za_authz_approval_tokens SET used_at = $3 WHERE authorization_id = $1 AND id <> $2 AND used_at IS NULL",
    )
    .bind(&authz.id)
    .bind(&tok.id)
    .bind(used_at)
    .execute(&mut *tx)
    .await?;
    authz.approved_by = Some(approver.id.clone());
    authz.approved_at = Some(now);
    let _ = &tok.authorization_id;
    let authz = save_authz(&mut *tx, &authz).await?;
    tx.commit().await?;
    audit_as(
        &s,
        Some(&approver.id),
        &approver.username,
        &format!("authorization.{}_via_email", tok.action),
        "authorization",
        &authz.id,
        Some(json!({"requested_by": authz.requested_by, "request_kind": authz.request_kind})),
    )
    .await?;
    let verb = if tok.action == "approve" { "approved" } else { "rejected" };
    Ok(html_page(
        &format!("Request {verb}"),
        &format!("'{}' has been {verb}. You can close this window.", authz.name),
    ))
}

// ------------------------------------------------------------------ access requests

fn ar_out(a: &Authz, now: DateTime<Utc>) -> Value {
    json!({
        "id": a.id, "name": a.name, "host_id": a.host_id, "credential_id": a.credential_id,
        "reason": a.reason, "duration_minutes": a.request_duration_minutes,
        "status": a.display_status(now),
        "created_at": util::isoformat_opt(a.created_at),
        "approved_at": util::isoformat_opt(a.approved_at),
        "date_start": util::isoformat_opt(a.date_start),
        "date_expired": util::isoformat_opt(a.date_expired),
    })
}

async fn ar_list(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!(
        "SELECT {AUTHZ_COLS} FROM za_authorizations WHERE request_kind = $1 AND requested_by = $2 \
         ORDER BY created_at DESC LIMIT 200"
    ))
    .bind(USER_REQUEST)
    .bind(&uid)
    .fetch_all(&s.db)
    .await?;
    let now = Utc::now();
    let mut items = Vec::new();
    for row in &rows {
        items.push(ar_out(&Authz::from_row(row)?, now));
    }
    util::ok(200, &json!({ "items": items }))
}

async fn pending_for(s: &S, uid: &str, host_id: &str) -> Res<Vec<Authz>> {
    let rows = sqlx::query(&format!(
        "SELECT {AUTHZ_COLS} FROM za_authorizations WHERE request_kind = $1 AND requested_by = $2 \
         AND status = 'pending_approval' AND host_id = $3"
    ))
    .bind(USER_REQUEST)
    .bind(uid)
    .bind(host_id)
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(Authz::from_row(r)?);
    }
    Ok(out)
}

async fn ar_options(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let host_id = match r.q("host_id") {
        None => return Err(Fail::Validation(vec![fapi::missing_query("host_id")])),
        Some(h) => {
            if let Err(e) = fapi::check_str_len(h, qloc("host_id"), Some(1), Some(36)) {
                return Err(Fail::Validation(vec![e]));
            }
            h.to_string()
        }
    };
    let kiosk = r.header("x-kiosk-host-id");
    if !can_see_host(&s, &uid, &host_id, kiosk.as_deref()).await? {
        return fapi::http(404, "host not found");
    }
    let inv = host_accounts(&s, &host_id).await?;
    let pending: Vec<Option<String>> = pending_for(&s, &uid, &host_id)
        .await?
        .into_iter()
        .map(|a| a.credential_id)
        .collect();
    let accounts: Vec<Value> = inv
        .accounts
        .iter()
        .map(|(id, name, username)| {
            json!({"id": id, "name": name, "username": username,
                   "pending": pending.iter().any(|p| p.as_deref() == Some(id.as_str()))})
        })
        .collect();
    let durations: Vec<Value> = DURATIONS
        .iter()
        .map(|(k, m, l)| json!({"value": k, "minutes": m, "label": l}))
        .collect();
    let has_access = has_login(&s, &uid, &host_id).await?;
    util::ok(
        200,
        &json!({
            "host": {"id": host_id, "name": inv.host_name},
            "accounts": accounts, "durations": durations, "has_access": has_access,
        }),
    )
}

/// accessrequest.py AUTO_APPROVE_ROLE: only a requester whose effective roles include this one has
/// their own request approved on creation. A role, not a permission: admin, support and custom roles
/// that can open Access rules still wait.
const AUTO_APPROVE_ROLE: &str = "superadmin";

/// Is this requester approved on creation? (Python: `AUTO_APPROVE_ROLE in effective_roles`.)
fn auto_approves(effective_roles: &[String]) -> bool {
    effective_roles.iter().any(|r| r == AUTO_APPROVE_ROLE)
}

/// (status, enabled, approved_by, approved_at) of a new request: what approve writes, with the
/// requester as the approver, for a superadmin; pending and inert for everyone else.
fn request_approval(
    auto_approved: bool,
    uid: &str,
    now: DateTime<Utc>,
) -> (&'static str, bool, Option<String>, Option<DateTime<Utc>>) {
    if auto_approved {
        ("active", true, Some(uid.to_string()), Some(now))
    } else {
        ("pending_approval", false, None, None)
    }
}

/// The audit details of `access_request.create`; an approval without a second person says so.
fn request_audit_details(mut details: Value, auto_approved: bool, uid: &str) -> Value {
    if auto_approved {
        if let Some(o) = details.as_object_mut() {
            o.insert("auto_approved".into(), json!(true));
            o.insert("basis".into(), json!(AUTO_APPROVE_ROLE));
            o.insert("approved_by".into(), json!(uid));
        }
    }
    details
}

async fn ar_create(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let mut f = fields_of(&body)?;
    let host_id = f.req_str("host_id", Some(1), Some(36));
    let credential_id = f.req_str("credential_id", Some(1), Some(36));
    let mut duration: Option<String> = None;
    match f.obj.get("duration") {
        None => f.errs.push(VErr::new(
            "missing",
            fapi::body_loc("duration"),
            "Field required",
            Value::Object(f.obj.clone()),
        )),
        Some(v) => match v.as_str().filter(|d| DURATIONS.iter().any(|(k, _, _)| k == d)) {
            Some(d) => duration = Some(d.to_string()),
            None => {
                let e = VErr::new(
                    "literal_error",
                    fapi::body_loc("duration"),
                    "Input should be '1h', '8h', '1d', '7d', '30d' or '30y'",
                    v.clone(),
                )
                .with_ctx(json!({"expected": "'1h', '8h', '1d', '7d', '30d' or '30y'"}));
                f.errs.push(e);
            }
        },
    }
    let reason = f.req_str("reason", None, None).and_then(|rs| match clean_reason(&rs) {
        Ok(v) => Some(v),
        Err(m) => {
            f.errs.push(
                VErr::new(
                    "value_error",
                    fapi::body_loc("reason"),
                    format!("Value error, {m}"),
                    json!(rs),
                )
                .with_ctx(json!({"error": {}})),
            );
            None
        }
    });
    f.done()?;
    let (host_id, credential_id, duration, reason) =
        (host_id.unwrap(), credential_id.unwrap(), duration.unwrap(), reason.unwrap());
    let user = match store::user_by_id(&s, &uid).await? {
        Some(u) if u.is_active => u,
        _ => return fapi::http(401, "user identity required"),
    };
    let kiosk = r.header("x-kiosk-host-id");
    if !can_see_host(&s, &uid, &host_id, kiosk.as_deref()).await? {
        return fapi::http(404, "host not found");
    }
    let inv = host_accounts(&s, &host_id).await?;
    let Some((_, _, acct_username)) = inv.accounts.iter().find(|a| a.0 == credential_id).cloned() else {
        return fapi::http(400, "that account does not belong to this host");
    };
    if has_login(&s, &uid, &host_id).await? {
        return fapi::http(409, "you already have login access to this host");
    }
    if pending_for(&s, &uid, &host_id)
        .await?
        .iter()
        .any(|a| a.credential_id.as_deref() == Some(credential_id.as_str()))
    {
        return fapi::http(409, "you already have a pending request for this account on this host");
    }
    let (_, minutes, label) = DURATIONS.iter().find(|(k, _, _)| *k == duration).copied().unwrap();
    let now = Utc::now();
    // Who needs an approval: only a superadmin does not. Resolved from the database (effective roles,
    // direct or through a group), never from a header. Everyone else, admin and support included, is
    // pending and inert until someone else approves.
    let auto_approved = auto_approves(&crate::rbac::effective_roles(&s, &uid).await?);
    let (status, enabled, approved_by, approved_at) = request_approval(auto_approved, &uid, now);
    let host_name = if inv.host_name.is_empty() { host_id.clone() } else { inv.host_name.clone() };
    let name: String = format!(
        "Access request: {} → {} as {} ({})",
        user.username, host_name, acct_username, label
    )
    .chars()
    .take(200)
    .collect();
    let a = Authz {
        id: util::new_id(),
        name,
        user_id: Some(uid.clone()),
        user_ids: vec![uid.clone()],
        host_id: Some(host_id.clone()),
        host_ids: vec![host_id.clone()],
        credential_id: Some(credential_id.clone()),
        credential_ids: vec![credential_id.clone()],
        actions: vec!["ssh".into()],
        date_start: Some(now),
        date_expired: Some(now + Duration::minutes(minutes)),
        status: status.into(),
        enabled,
        requested_by: Some(uid.clone()),
        approved_by,
        approved_at,
        request_kind: Some(USER_REQUEST.into()),
        reason: Some(reason.clone()),
        request_duration_minutes: Some(minutes as i32),
        ..Default::default()
    };
    let a = insert_authz(&s, &a).await?;
    let uname = r.header("x-user-name").filter(|n| !n.is_empty()).unwrap_or(user.username.clone());
    audit_as(
        &s,
        Some(&uid),
        &uname,
        "access_request.create",
        "authorization",
        &a.id,
        Some(request_audit_details(
            json!({"host_id": host_id, "host_name": host_name, "credential_id": credential_id,
                   "account": acct_username, "duration": duration, "reason": reason}),
            auto_approved,
            &uid,
        )),
    )
    .await?;
    if !auto_approved {
        // Nothing to decide on an approved request: no approver is mailed a link.
        send_approval_request_emails(&s, &a).await;
    }
    util::ok(201, &ar_out(&a, now))
}

async fn ar_cancel(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let found = fetch_authz(&s, r.param(0)).await?;
    let Some(mut a) = found.filter(|a| {
        a.request_kind.as_deref() == Some(USER_REQUEST) && a.requested_by.as_deref() == Some(uid.as_str())
    }) else {
        return fapi::http(404, "access request not found");
    };
    if a.status != "pending_approval" {
        return fapi::http(409, format!("access request is {}, not pending", a.status));
    }
    a.status = "cancelled".into();
    a.enabled = false;
    // Conditional, like every decision: a cancel racing an approval must not both win.
    let mut tx = s.db.begin().await?;
    if !claim_pending(&mut tx, &a.id, "cancelled").await? {
        tx.rollback().await?;
        return match status_now(&s, &a.id).await? {
            None => fapi::http(404, "access request not found"),
            Some(st) => fapi::http(409, format!("access request is {st}, not pending")),
        };
    }
    let a = save_authz(&mut *tx, &a).await?;
    tx.commit().await?;
    audit_as(
        &s,
        Some(&uid),
        &actor_name(&r),
        "access_request.cancel",
        "authorization",
        &a.id,
        Some(json!({"host_id": a.host_id, "credential_id": a.credential_id})),
    )
    .await?;
    util::ok(200, &ar_out(&a, Utc::now()))
}

#[cfg(test)]
mod access_request_tests {
    use super::*;

    #[test]
    fn a_superadmin_is_approved_on_creation() {
        let now = Utc::now();
        let (status, enabled, by, at) = request_approval(true, "u-super", now);
        assert_eq!((status, enabled), ("active", true));
        assert_eq!((by.as_deref(), at), (Some("u-super"), Some(now)));
    }

    #[test]
    fn everyone_else_is_pending_and_inert() {
        let (status, enabled, by, at) = request_approval(false, "u-user", Utc::now());
        assert_eq!((status, enabled), ("pending_approval", false));
        assert!(by.is_none() && at.is_none());
    }

    #[test]
    fn only_the_superadmin_role_skips_the_approval() {
        let r = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(AUTO_APPROVE_ROLE, "superadmin");
        assert!(auto_approves(&r(&["superadmin"])));
        assert!(auto_approves(&r(&["user", "superadmin"])));
        // admin and support open Access rules and decide other requests; their own still waits
        for roles in [r(&[]), r(&["admin"]), r(&["support"]), r(&["user"]), r(&["admin", "support", "user"]),
                      r(&["Superadmin"]), r(&["superadmin "]), r(&["super-admin"]), r(&["approver"])] {
            assert!(!auto_approves(&roles), "{roles:?}");
        }
    }

    #[test]
    fn the_auto_approval_is_audited_and_only_then() {
        let base = json!({"host_id": "h", "reason": "r"});
        assert_eq!(request_audit_details(base.clone(), false, "u"), base);
        let d = request_audit_details(base, true, "u");
        // key order is the Python dict's: the request first, then the approval marker
        assert_eq!(
            d.to_string(),
            r#"{"host_id":"h","reason":"r","auto_approved":true,"basis":"superadmin","approved_by":"u"}"#
        );
    }
}
