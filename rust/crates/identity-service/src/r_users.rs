//! api/users.py: users, roles, user groups (members/roles/policies/ip-restriction/notify-config),
//! login lockouts + admin unlock, deprovision, MFA reset, Zabbix user sync.
//! Registered in the Python file's order (Starlette: first full match wins).

use crate::{
    audit, authdeps, fapi,
    fapi::{Fail, Fields, Res},
    lockout, pyval, rbac, security, store, util,
    x_users::*,
    HResult, Req, Router, S,
};
use serde_json::{json, Value};
use sqlx::Row;
use std::{collections::HashSet, time::Duration};

pub fn register(r: &mut Router) {
    let g = "/api/v1/users/groups/{group_id}";
    r.get(&format!("{g}/roles"), get_group_roles);
    r.put(&format!("{g}/roles"), set_group_roles);
    r.put(&format!("{g}/policies"), set_group_policies);
    r.get(&format!("{g}/ip-restriction"), get_group_ip_restriction);
    r.put(&format!("{g}/ip-restriction"), put_group_ip_restriction);
    r.get(&format!("{g}/notify-config"), get_group_notify_config);
    r.put(&format!("{g}/notify-config"), put_group_notify_config);
    r.get("/api/v1/roles", list_roles);
    r.post("/api/v1/roles", create_role);
    r.put("/api/v1/roles/{role_id}", update_role);
    r.delete("/api/v1/roles/{role_id}", delete_role);
    r.get("/api/v1/users", list_users);
    r.post("/api/v1/users", create_user);
    r.put("/api/v1/users/{user_id}", update_user);
    r.delete("/api/v1/users/{user_id}", delete_user);
    r.post("/api/v1/users/{user_id}/deprovision", deprovision_user);
    r.post("/api/v1/users/{user_id}/mfa/reset", reset_user_mfa);
    r.get("/api/v1/users/lockouts", list_login_lockouts);
    r.post("/api/v1/users/lockouts/{username}/unlock", unlock_login_lockout);
    r.get("/api/v1/users/groups", list_groups);
    r.post("/api/v1/users/groups", create_group);
    r.put("/api/v1/users/groups/{group_id}", update_group);
    r.delete("/api/v1/users/groups/{group_id}", delete_group);
    r.post("/api/v1/users/sync-from-zabbix", sync_users_from_zabbix);
    r.get(&format!("{g}/members"), get_group_members);
    r.put(&format!("{g}/members"), set_group_members);
}

/// Body models: JSON decode errors first, then the router-level service token.
macro_rules! body_then_token {
    ($s:expr, $r:expr, $body:ident) => {
        let $body = fapi::read_body(&$r.headers, &$r.body)?;
        authdeps::require_service_token(&$s, &$r)?;
    };
}

async fn log(s: &S, a: &Actor, action: &str, rtype: &str, rid: &str, details: Option<Value>) -> Res<()> {
    audit::log_action(
        s,
        &audit::Entry {
            user_id: a.id.as_deref(),
            username: &a.name,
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

fn jstrs(v: &[String]) -> Value {
    json!(v)
}

// ------------------------------------------------------------------ group roles / policies / ip / notify

async fn get_group_roles(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let gid = r.param(0);
    let ids: Vec<String> = sqlx::query_scalar("SELECT role_id FROM za_group_roles WHERE group_id = $1")
        .bind(gid)
        .fetch_all(&s.db)
        .await?;
    util::ok(200, &json!({"group_id": gid, "role_ids": ids}))
}

async fn set_group_roles(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let role_ids = f.list_str("role_ids", true);
    f.done()?;
    let role_ids = role_ids.unwrap();
    let gid = r.param(0).to_string();
    let a = actor(&r);
    let mut tx = s.db.begin().await?;
    if !group_exists(&mut tx, &gid).await? {
        return fapi::http(404, "group not found");
    }
    let real = real_actor(&s, &a).await?;
    let sid = superadmin_role_id(&mut tx).await?;
    guard_superadmin_bind(&role_ids, &sid, real.role())?;
    guard_group(&s, &gid, &real, DENY_GROUP).await?; // what the group carries today
    guard_grant(&s, &role_ids, &real).await?; // what it would carry
    sqlx::query("DELETE FROM za_group_roles WHERE group_id = $1").bind(&gid).execute(&mut *tx).await?;
    for rid in dedup(&role_ids) {
        sqlx::query("INSERT INTO za_group_roles (group_id, role_id) VALUES ($1, $2)")
            .bind(&gid)
            .bind(rid)
            .execute(&mut *tx)
            .await?;
    }
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    log(&s, &a, "group.roles.set", "user-group", &gid, Some(json!({"role_ids": jstrs(&role_ids)}))).await?;
    util::ok(200, &json!({"group_id": gid, "role_ids": role_ids}))
}

async fn set_group_policies(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let mfa = f.def_bool("mfa_enforced", false);
    let wiz = f.def_bool("setup_wizard", false);
    let notif = f.def_bool("notifications_enabled", false);
    let single = f.def_bool("single_session_enabled", false);
    let ipr = f.def_bool("ip_restriction_enabled", false);
    f.done()?;
    let (mfa, wiz, notif, single, ipr) = (mfa.unwrap(), wiz.unwrap(), notif.unwrap(), single.unwrap(), ipr.unwrap());
    let gid = r.param(0).to_string();
    let a = actor(&r);
    let row = sqlx::query("SELECT policies FROM za_user_groups WHERE id = $1")
        .bind(&gid)
        .fetch_optional(&s.db)
        .await?;
    let Some(row) = row else {
        return fapi::http(404, "group not found");
    };
    let cur: Option<Value> = row.try_get("policies")?;
    let cur_mfa = cur.as_ref().and_then(|p| p.get("mfa_enforced")).is_some_and(pyval::truthy);
    let real = real_actor(&s, &a).await?;
    guard_group_mfa_enforce(cur_mfa, mfa, real.role())?;
    // Switching the group's IP restriction on or off is an IP setting of every member.
    let cur_ipr = cur.as_ref().and_then(|p| p.get("ip_restriction_enabled")).is_some_and(pyval::truthy);
    if cur_ipr != ipr {
        guard_users(&s, &group_member_ids(&s, &gid).await?, &real, DENY_GROUP_IP).await?;
    }
    let was = |k: &str| cur.as_ref().and_then(|p| p.get(k)).is_some_and(pyval::truthy);
    if was("setup_wizard") != wiz || was("notifications_enabled") != notif || was("single_session_enabled") != single {
        guard_group_settings(&s, &gid, &real).await?;
    }
    let pol = json!({
        "mfa_enforced": mfa, "setup_wizard": wiz, "notifications_enabled": notif,
        "single_session_enabled": single, "ip_restriction_enabled": ipr,
    });
    sqlx::query("UPDATE za_user_groups SET policies = $2::text::json WHERE id = $1")
        .bind(&gid)
        .bind(util::json_text(&pol))
        .execute(&s.db)
        .await?;
    log(&s, &a, "group.policies.set", "user-group", &gid, Some(pol)).await?;
    let row = sqlx::query(&format!("SELECT {GROUP_COLS} FROM za_user_groups WHERE id = $1"))
        .bind(&gid)
        .fetch_one(&s.db)
        .await?;
    util::ok(200, &group_out(&row)?)
}

async fn get_or_create_ip(c: &mut sqlx::PgConnection, gid: &str) -> Res<Value> {
    let row = sqlx::query("SELECT cidrs FROM za_group_ip_restrictions WHERE group_id = $1")
        .bind(gid)
        .fetch_optional(&mut *c)
        .await?;
    if let Some(r) = row {
        let v: Option<Value> = r.try_get("cidrs")?;
        return Ok(v.unwrap_or(Value::Null));
    }
    sqlx::query("INSERT INTO za_group_ip_restrictions (group_id, cidrs, updated_at) VALUES ($1, '[]'::text::json, now())")
        .bind(gid)
        .execute(&mut *c)
        .await?;
    Ok(json!([]))
}

async fn get_group_ip_restriction(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let gid = r.param(0);
    let mut c = s.db.acquire().await?;
    if !group_exists(&mut c, gid).await? {
        return fapi::http(404, "group not found");
    }
    let cidrs = get_or_create_ip(&mut c, gid).await?;
    util::ok(200, &json!({"cidrs": cidrs}))
}

async fn put_group_ip_restriction(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let cidrs = f.list_str("cidrs", false);
    f.done()?;
    let cidrs = cidrs.unwrap();
    let gid = r.param(0).to_string();
    let a = actor(&r);
    let mut c = s.db.acquire().await?;
    if !group_exists(&mut c, &gid).await? {
        return fapi::http(404, "group not found");
    }
    // The group's allowlist is an IP setting of every member: a changed list needs every member
    // to be below the caller. Checked before anything is created or written.
    let stored: Option<Option<Value>> = sqlx::query_scalar("SELECT cidrs FROM za_group_ip_restrictions WHERE group_id = $1")
        .bind(&gid)
        .fetch_optional(&mut *c)
        .await?;
    let stored = stored.flatten().filter(pyval::truthy).unwrap_or_else(|| json!([]));
    if stored != jstrs(&cidrs) {
        let real = real_actor(&s, &a).await?;
        guard_users(&s, &group_member_ids(&s, &gid).await?, &real, DENY_GROUP_IP).await?;
    }
    let cur = get_or_create_ip(&mut c, &gid).await?;
    let new = jstrs(&cidrs);
    if cur != new {
        sqlx::query("UPDATE za_group_ip_restrictions SET cidrs = $2::text::json, updated_at = now() WHERE group_id = $1")
            .bind(&gid)
            .bind(util::json_text(&new))
            .execute(&mut *c)
            .await?;
    }
    drop(c);
    log(&s, &a, "group.ip_restriction.set", "user-group", &gid, Some(json!({"cidrs": new}))).await?;
    util::ok(200, &json!({"cidrs": new}))
}

async fn get_or_create_notify(c: &mut sqlx::PgConnection, gid: &str) -> Res<(Value, String)> {
    let row = sqlx::query("SELECT emails, min_severity FROM za_group_notify_config WHERE group_id = $1")
        .bind(gid)
        .fetch_optional(&mut *c)
        .await?;
    if let Some(r) = row {
        let v: Option<Value> = r.try_get("emails")?;
        return Ok((v.unwrap_or(Value::Null), r.try_get("min_severity")?));
    }
    sqlx::query("INSERT INTO za_group_notify_config (group_id, emails, min_severity, updated_at) VALUES ($1, '[]'::text::json, 'medium', now())")
        .bind(gid)
        .execute(&mut *c)
        .await?;
    Ok((json!([]), "medium".into()))
}

async fn get_group_notify_config(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let gid = r.param(0);
    let mut c = s.db.acquire().await?;
    if !group_exists(&mut c, gid).await? {
        return fapi::http(404, "group not found");
    }
    let (emails, sev) = get_or_create_notify(&mut c, gid).await?;
    util::ok(200, &json!({"emails": emails, "min_severity": sev}))
}

async fn put_group_notify_config(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let emails = f.list_str("emails", false);
    let sev = f.def_str("min_severity", "medium", None);
    f.done()?;
    let (emails, sev) = (emails.unwrap(), sev.unwrap());
    let gid = r.param(0).to_string();
    let a = actor(&r);
    let mut c = s.db.acquire().await?;
    if !group_exists(&mut c, &gid).await? {
        return fapi::http(404, "group not found");
    }
    let new_e = jstrs(&emails);
    // Checked before anything is created or written.
    let stored = sqlx::query("SELECT emails, min_severity FROM za_group_notify_config WHERE group_id = $1")
        .bind(&gid)
        .fetch_optional(&mut *c)
        .await?;
    let (was_e, was_s): (Option<Value>, String) = match stored {
        Some(row) => (row.try_get("emails")?, row.try_get("min_severity")?),
        None => (None, "medium".into()),
    };
    if was_e.filter(pyval::truthy).unwrap_or_else(|| json!([])) != new_e || was_s != sev {
        guard_group_settings(&s, &gid, &real_actor(&s, &a).await?).await?;
    }
    let (cur_e, cur_s) = get_or_create_notify(&mut c, &gid).await?;
    if cur_e != new_e || cur_s != sev {
        sqlx::query("UPDATE za_group_notify_config SET emails = $2::text::json, min_severity = $3, updated_at = now() WHERE group_id = $1")
            .bind(&gid)
            .bind(util::json_text(&new_e))
            .bind(&sev)
            .execute(&mut *c)
            .await?;
    }
    drop(c);
    log(&s, &a, "group.notify_config.set", "user-group", &gid, Some(json!({"emails": new_e, "min_severity": sev}))).await?;
    util::ok(200, &json!({"emails": new_e, "min_severity": sev}))
}

// ------------------------------------------------------------------ roles

async fn list_roles(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {ROLE_COLS} FROM za_roles")).fetch_all(&s.db).await?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(role_out(row)?);
    }
    util::ok(200, &Value::Array(out))
}

async fn create_role(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let name = f.req_str("name", None, None);
    let desc = f.def_str("description", "", None);
    let perms = f.def_dict("permissions");
    f.done()?;
    let (name, desc, perms) = (name.unwrap(), desc.unwrap(), Value::Object(perms.unwrap()));
    let a = actor(&r);
    let real = real_actor(&s, &a).await?;
    guard_grants_allpower(&perms, real.role())?;
    let name = pyval::py_strip(&name).to_lowercase();
    if name.is_empty() {
        return fapi::http(400, "role name required");
    }
    if RESERVED_ROLE_NAMES.contains(&name.as_str()) {
        return fapi::http(409, "that name is reserved for a built-in role");
    }
    let ex: Option<String> = sqlx::query_scalar("SELECT id FROM za_roles WHERE name = $1")
        .bind(&name)
        .fetch_optional(&s.db)
        .await?;
    if ex.is_some() {
        return fapi::http(409, "role name already exists");
    }
    guard_role_definition(&name, &perms, &real)?;
    let id = util::new_id();
    sqlx::query("INSERT INTO za_roles (id, name, description, permissions, is_builtin) VALUES ($1,$2,$3,$4::text::json,false)")
        .bind(&id)
        .bind(&name)
        .bind(&desc)
        .bind(util::json_text(&perms))
        .execute(&s.db)
        .await?;
    log(&s, &a, "role.create", "role", &id, Some(json!({"name": name}))).await?;
    let row = sqlx::query(&format!("SELECT {ROLE_COLS} FROM za_roles WHERE id = $1")).bind(&id).fetch_one(&s.db).await?;
    util::ok(201, &role_out(&row)?)
}

async fn update_role(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let desc = f.opt_str("description");
    let perms = f.opt_dict("permissions");
    f.done()?;
    let (desc, perms) = (desc.unwrap(), perms.unwrap());
    let id = r.param(0).to_string();
    let a = actor(&r);
    let row = sqlx::query(&format!("SELECT {ROLE_COLS} FROM za_roles WHERE id = $1")).bind(&id).fetch_optional(&s.db).await?;
    let Some(row) = row else {
        return fapi::http(404, "role not found");
    };
    if row.try_get::<bool, _>("is_builtin")? {
        return fapi::http(403, "built-in roles cannot be edited");
    }
    let name: String = row.try_get("name")?;
    let cur_desc: String = row.try_get("description")?;
    let cur_perms: Option<Value> = row.try_get("permissions")?;
    let real = real_actor(&s, &a).await?;
    guard_role_change(&name, cur_perms.as_ref().unwrap_or(&Value::Null), &real, true)?;
    let mut new_desc = cur_desc.clone();
    if let Some(d) = desc {
        new_desc = d;
    }
    let mut new_perms = cur_perms.clone();
    if let Some(p) = perms {
        let p = Value::Object(p);
        guard_grants_allpower(&p, real.role())?;
        guard_role_definition(&name, &p, &real)?;
        new_perms = Some(p);
    }
    if new_desc != cur_desc || new_perms != cur_perms {
        sqlx::query("UPDATE za_roles SET description = $2, permissions = $3::text::json WHERE id = $1")
            .bind(&id)
            .bind(&new_desc)
            .bind(util::json_text(&new_perms.unwrap_or(Value::Null)))
            .execute(&s.db)
            .await?;
    }
    log(&s, &a, "role.update", "role", &id, Some(json!({"name": name}))).await?;
    let row = sqlx::query(&format!("SELECT {ROLE_COLS} FROM za_roles WHERE id = $1")).bind(&id).fetch_one(&s.db).await?;
    util::ok(200, &role_out(&row)?)
}

async fn delete_role(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let id = r.param(0).to_string();
    let a = actor(&r);
    let row = sqlx::query("SELECT name, permissions, is_builtin FROM za_roles WHERE id = $1").bind(&id).fetch_optional(&s.db).await?;
    let Some(row) = row else {
        return fapi::http(404, "role not found");
    };
    if row.try_get::<bool, _>("is_builtin")? {
        return fapi::http(403, "built-in roles cannot be deleted");
    }
    let name: String = row.try_get("name")?;
    let cur_perms: Option<Value> = row.try_get("permissions")?;
    guard_role_change(&name, cur_perms.as_ref().unwrap_or(&Value::Null), &real_actor(&s, &a).await?, false)?;
    let mut tx = s.db.begin().await?;
    // the ORM nulls role_id on the loaded users (an UPDATE, so updated_at moves) before the DELETE
    sqlx::query("UPDATE za_users SET role_id = NULL, updated_at = now() WHERE role_id = $1").bind(&id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_roles WHERE id = $1").bind(&id).execute(&mut *tx).await?;
    tx.commit().await?;
    log(&s, &a, "role.delete", "role", &id, Some(json!({"name": name}))).await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ users

async fn list_users(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_users", store::USER_COLS)).fetch_all(&s.db).await?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(user_out(&s, &store::UserRow::from_row(row)?).await?);
    }
    util::ok(200, &Value::Array(out))
}

async fn create_user(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let username = f.req_str("username", None, None);
    let display = f.def_str("display_name", "", None);
    let email = f.def_str("email", "", None);
    let password = f.req_str("password", None, None);
    let role_id = f.opt_str("role_id");
    let role_ids = f.list_str("role_ids", false);
    let is_sa = f.def_bool("is_service_account", false);
    f.done()?;
    let (username, display, email, password, role_id, role_ids, is_sa) = (
        username.unwrap(), display.unwrap(), email.unwrap(), password.unwrap(),
        role_id.unwrap(), role_ids.unwrap(), is_sa.unwrap(),
    );
    let a = actor(&r);
    let ex: Option<String> = sqlx::query_scalar("SELECT id FROM za_users WHERE username = $1")
        .bind(&username)
        .fetch_optional(&s.db)
        .await?;
    if ex.is_some() {
        return fapi::http(409, "username already exists");
    }
    let rid_nonempty = role_id.clone().filter(|x| !x.is_empty());
    let role_ids: Vec<String> = if !role_ids.is_empty() {
        role_ids
    } else {
        rid_nonempty.iter().cloned().collect()
    };
    let sid = {
        let mut c = s.db.acquire().await?;
        superadmin_role_id(&mut c).await?
    };
    let real = real_actor(&s, &a).await?;
    guard_superadmin_bind(&role_ids, &sid, real.role())?;
    let mut granted = role_ids.clone();
    granted.extend(rid_nonempty.iter().cloned());
    guard_grant(&s, &granted, &real).await?;
    let hash = security::hash_password(&password).await;
    let legacy_role = rid_nonempty.or_else(|| role_ids.first().cloned());
    let id = util::new_id();
    let mut tx = s.db.begin().await?;
    sqlx::query(
        "INSERT INTO za_users (id, username, display_name, email, zabbix_userid, role_id, password_hash, must_change_password, is_active, totp_secret, totp_enabled, setup_completed, allowed_ips, ip_restriction_enabled, single_session_enabled, is_service_account, account_type, created_at, updated_at) \
         VALUES ($1,$2,$3,$4,NULL,$5,$6,false,true,'',false,false,'[]'::text::json,false,false,$7,$8,now(),now())",
    )
    .bind(&id)
    .bind(&username)
    .bind(&display)
    .bind(&email)
    .bind(&legacy_role)
    .bind(&hash)
    .bind(is_sa)
    .bind(if is_sa { "service" } else { "human" })
    .execute(&mut *tx)
    .await?;
    if !role_ids.is_empty() {
        set_user_roles(&mut tx, &id, &role_ids).await?;
    }
    tx.commit().await?;
    log(&s, &a, "user.create", "user", &id, Some(json!({"username": username}))).await?;
    let u = store::user_by_id(&s, &id).await?.ok_or(Fail::Unhandled)?;
    util::ok(201, &user_out(&s, &u).await?)
}

async fn update_user(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let display = f.opt_str("display_name");
    let email = f.opt_str("email");
    let password = f.opt_str("password");
    let role_id = f.opt_str("role_id");
    let role_ids = f.opt_list_str("role_ids");
    let is_active = f.opt_bool("is_active");
    let allowed = f.opt_list_str("allowed_ips");
    let ipr = f.opt_bool("ip_restriction_enabled");
    let single = f.opt_bool("single_session_enabled");
    let is_sa = f.opt_bool("is_service_account");
    f.done()?;
    let (display, email, password, role_id, role_ids, is_active, allowed, ipr, single, is_sa) = (
        display.unwrap(), email.unwrap(), password.unwrap(), role_id.unwrap(), role_ids.unwrap(),
        is_active.unwrap(), allowed.unwrap(), ipr.unwrap(), single.unwrap(), is_sa.unwrap(),
    );
    let uid = r.param(0).to_string();
    let a = actor(&r);
    let Some(user) = store::user_by_id(&s, &uid).await? else {
        return fapi::http(404, "user not found");
    };
    let pw_truthy = password.as_ref().is_some_and(|p| !p.is_empty());
    let real = real_actor(&s, &a).await?;
    if pw_truthy || is_active.is_some() || role_ids.is_some() || role_id.is_some() {
        let is_super = rbac::effective_roles(&s, &uid).await?.iter().any(|x| x == "superadmin");
        guard_superadmin_target(is_super, real.role())?;
    }
    // The same for every rank (H-1): what the request would really CHANGE. The edit form sends
    // the whole account back, so a value equal to the stored one is not a change.
    let current_role_ids: Vec<String> = sqlx::query_scalar("SELECT role_id FROM za_user_roles WHERE user_id = $1")
        .bind(&uid)
        .fetch_all(&s.db)
        .await?;
    let roles_change = role_ids.as_ref().is_some_and(|ids| {
        let (new, cur): (HashSet<&String>, HashSet<&String>) = (ids.iter().collect(), current_role_ids.iter().collect());
        new != cur
    });
    let role_id_change = role_id.is_some() && role_id != user.role_id;
    if pw_truthy
        || roles_change
        || role_id_change
        || is_active.is_some_and(|x| x != user.is_active)
        || allowed.as_ref().is_some_and(|l| *l != user.allowed_ips_list())
        || ipr.is_some_and(|x| x != user.ip_restriction_enabled)
        // The mail address receives the account's one-time codes; single-session and the
        // service-account flag change how it may sign in. The display name is what approvers,
        // mail and the audit trail show for the account: renaming one at or above your own rank
        // is impersonation material, refused like the rest.
        || email.as_ref().is_some_and(|e| *e != user.email)
        || display.as_ref().is_some_and(|d| *d != user.display_name)
        || single.is_some_and(|x| x != user.single_session_enabled)
        || is_sa.is_some_and(|x| x != user.is_service_account)
    {
        guard_target(&s, &uid, &real).await?;
    }
    let mut n_role_id = user.role_id.clone();
    if let Some(rid) = &role_id {
        n_role_id = Some(rid.clone());
    }
    if let Some(ids) = &role_ids {
        let sid = {
            let mut c = s.db.acquire().await?;
            superadmin_role_id(&mut c).await?
        };
        guard_superadmin_bind(ids, &sid, real.role())?;
        n_role_id = ids.first().cloned();
    }
    let mut granted: Vec<String> = role_ids
        .iter()
        .flatten()
        .filter(|x| !current_role_ids.contains(x))
        .cloned()
        .collect();
    if role_id_change {
        granted.extend(role_id.iter().cloned());
    }
    guard_grant(&s, &granted, &real).await?;
    let n_display = display.clone().unwrap_or_else(|| user.display_name.clone());
    let n_email = email.clone().unwrap_or_else(|| user.email.clone());
    let n_active = is_active.unwrap_or(user.is_active);
    let n_hash = if pw_truthy {
        Some(security::hash_password(password.as_ref().unwrap()).await)
    } else {
        None
    };
    let n_allowed: Option<Value> = match &allowed {
        Some(l) => Some(jstrs(l)),
        None => user.allowed_ips.clone(),
    };
    let n_ipr = ipr.unwrap_or(user.ip_restriction_enabled);
    let n_single = single.unwrap_or(user.single_session_enabled);
    let n_sa = is_sa.unwrap_or(user.is_service_account);
    let n_type = match is_sa {
        Some(true) => "service".to_string(),
        Some(false) => "human".to_string(),
        None => user.account_type.clone(),
    };
    let changed = n_role_id != user.role_id
        || n_display != user.display_name
        || n_email != user.email
        || n_active != user.is_active
        || n_hash.is_some()
        || n_allowed != user.allowed_ips
        || n_ipr != user.ip_restriction_enabled
        || n_single != user.single_session_enabled
        || n_sa != user.is_service_account
        || n_type != user.account_type;
    let mut tx = s.db.begin().await?;
    if changed {
        sqlx::query(
            "UPDATE za_users SET display_name=$2, email=$3, role_id=$4, is_active=$5, password_hash=$6, allowed_ips=$7::text::json, \
             ip_restriction_enabled=$8, single_session_enabled=$9, is_service_account=$10, account_type=$11, updated_at=now() WHERE id=$1",
        )
        .bind(&uid)
        .bind(&n_display)
        .bind(&n_email)
        .bind(&n_role_id)
        .bind(n_active)
        .bind(n_hash.as_ref().unwrap_or(&user.password_hash))
        .bind(n_allowed.as_ref().map(util::json_text))
        .bind(n_ipr)
        .bind(n_single)
        .bind(n_sa)
        .bind(&n_type)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(ids) = &role_ids {
        set_user_roles(&mut tx, &uid, ids).await?;
    }
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    // Deactivated, or a password somebody just reset: its open sessions, any elevation window
    // and its live SSH sessions stop too (a reset is how an intruder is put out).
    if is_active == Some(false) || pw_truthy {
        let entry = audit::Entry {
            user_id: a.id.as_deref(),
            username: &a.name,
            action: "user.update",
            resource_type: "user",
            resource_id: &uid,
            ..Default::default()
        };
        end_user_access(&s, &uid, &entry).await?;
    }
    log(&s, &a, "user.update", "user", &uid, None).await?;
    let u = store::user_by_id(&s, &uid).await?.ok_or(Fail::Unhandled)?;
    util::ok(200, &user_out(&s, &u).await?)
}

/// `_revoke_all`: both revocations, independently: the account's web sessions, single-session
/// pointer and elevation window (Redis, `sessions::revoke_user`) AND its live SSH sessions
/// (terminal-service). BOTH always run, whatever the other did; what failed is returned, in
/// order: Redis down, terminal-service unreachable or answering an error. Only `end_user_access`
/// calls this: it is what turns a failure into an error.
async fn revoke_all(s: &S, uid: &str) -> Vec<&'static str> {
    let mut failed = Vec::new();
    if crate::sessions::revoke_user(s, uid).await.is_err() {
        failed.push("web_sessions");
    }
    let killed = async {
        let tok = sr_servicetoken::mint(
            crate::SERVICE,
            "terminal-service",
            &s.cfg.service_jwt_secret,
            sr_servicetoken::DEFAULT_TTL_SECONDS,
            None,
        )
        .map_err(|_| ())?;
        let resp = s
            .http
            .post(crate::util::with_params(
                format!("{}/api/v1/internal/ssh/sessions/terminate-by-user", s.cfg.terminal_service_url),
                &[("target_user_id", uid)],
            ))
            .timeout(Duration::from_secs(5))
            .header("X-Service-Token", tok)
            .send()
            .await
            .map_err(|_| ())?;
        if resp.status().as_u16() >= 400 {
            return Err(());
        }
        Ok::<(), ()>(())
    }
    .await;
    if killed.is_err() {
        failed.push("ssh_sessions");
    }
    failed
}

/// `_end_user_access`: everything an account still holds stops now (`revoke_all`), and the
/// action's audit entry is written WHATEVER the outcome. The one place this is done, called on
/// every way an account stops: deactivation (`update_user`), `delete_user` and
/// `deprovision_user`, each AFTER it has committed is_active=false; and on a password reset
/// (`update_user`), after the new hash is committed.
///
/// A revocation that did not go through is never reported as done: the entry says
/// result="failure" and names what failed (details.revocation_failed), then the request fails
/// (500), after both revocations have run. The account is already disabled; repeating the call
/// runs both again. Returns Ok(()) only when everything is revoked; the caller then finishes
/// (delete_user removes the row) and writes its own "success" entry.
async fn end_user_access(s: &S, uid: &str, entry: &audit::Entry<'_>) -> Res<()> {
    let failed = revoke_all(s, uid).await;
    if failed.is_empty() {
        return Ok(());
    }
    let mut details = match &entry.details {
        Some(Value::Object(m)) => m.clone(),
        _ => serde_json::Map::new(),
    };
    details.insert("revocation_failed".into(), json!(failed));
    audit::log_action(
        s,
        &audit::Entry {
            user_id: entry.user_id,
            username: entry.username,
            action: entry.action,
            resource_type: entry.resource_type,
            resource_id: entry.resource_id,
            details: Some(Value::Object(details)),
            result: Some("failure"),
            ..Default::default()
        },
    )
    .await?;
    Err(Fail::Unhandled)
}

async fn delete_user(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_superadmin(&r)?;
    let uid = r.param(0).to_string();
    let a = actor(&r);
    guard_real_superadmin(&real_actor(&s, &a).await?)?;
    let Some(user) = store::user_by_id(&s, &uid).await? else {
        return fapi::http(404, "user not found");
    };
    if user.zabbix_userid.as_deref().is_some_and(|z| !z.is_empty()) {
        return fapi::http(409, "Zabbix-synced users cannot be deleted from SeyalRun \u{2014} remove the user in Zabbix and re-sync instead");
    }
    if a.id.as_deref() == Some(uid.as_str()) {
        return fapi::http(400, "cannot delete your own account");
    }
    // Deactivate first, and commit: from here no login can mint a session for this account
    // (create_session re-reads is_active), so what end_user_access revokes next is all there will
    // ever be. Only then is the row deleted. If the revocation fails the row is still there,
    // disabled, and the delete can simply be repeated; deleting first would leave a retry
    // answering 404 with the account's sessions alive.
    let mut tx = s.db.begin().await?;
    if user.is_active {
        sqlx::query("UPDATE za_users SET is_active = false, updated_at = now() WHERE id = $1").bind(&uid).execute(&mut *tx).await?;
    }
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    let entry = audit::Entry {
        user_id: a.id.as_deref(),
        username: &a.name,
        action: "user.delete",
        resource_type: "user",
        resource_id: &uid,
        details: Some(json!({"username": user.username})),
        ..Default::default()
    };
    end_user_access(&s, &uid, &entry).await?; // a deleted account keeps no web or SSH session either
    let mut tx = s.db.begin().await?;
    sqlx::query("DELETE FROM za_user_roles WHERE user_id = $1").bind(&uid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_user_group_members WHERE user_id = $1").bind(&uid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_users WHERE id = $1").bind(&uid).execute(&mut *tx).await?;
    tx.commit().await?;
    log(&s, &a, "user.delete", "user", &uid, Some(json!({"username": user.username}))).await?;
    Ok(util::no_content())
}

async fn deprovision_user(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = r.param(0).to_string();
    let scopes = r.header("x-user-scopes").unwrap_or_default();
    if !scopes.split(',').any(|x| pyval::py_strip(x) == "deprovision") {
        return fapi::http(403, "token missing required 'deprovision' scope");
    }
    let Some(user) = store::user_by_id(&s, &uid).await? else {
        return fapi::http(404, "user not found");
    };
    let a = actor(&r);
    // The token acts as the account it was issued for: it cannot disable an account at or above
    // that account's own real role (a superadmin's token can disable anyone).
    guard_target(&s, &uid, &real_actor(&s, &a).await?).await?;
    let mut tx = s.db.begin().await?;
    if user.is_active {
        sqlx::query("UPDATE za_users SET is_active = false, updated_at = now() WHERE id = $1").bind(&uid).execute(&mut *tx).await?;
    }
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    let uid_actor = a.id.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| "external".into());
    let uname = if a.name.is_empty() { "deprovisioning-webhook".to_string() } else { a.name.clone() };
    // Its web sessions, any elevation window and its live SSH sessions end with it.
    let entry = audit::Entry {
        user_id: Some(&uid_actor),
        username: &uname,
        action: "user.deprovision",
        resource_type: "user",
        resource_id: &uid,
        details: Some(json!({"username": user.username})),
        ..Default::default()
    };
    end_user_access(&s, &uid, &entry).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&uid_actor),
            username: &uname,
            action: "user.deprovision",
            resource_type: "user",
            resource_id: &uid,
            details: Some(json!({"username": user.username})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    Ok(util::no_content())
}

async fn reset_user_mfa(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_superadmin(&r)?;
    let uid = r.param(0).to_string();
    let a = actor(&r);
    guard_real_superadmin(&real_actor(&s, &a).await?)?;
    let Some(user) = store::user_by_id(&s, &uid).await? else {
        return fapi::http(404, "user not found");
    };
    let changed = !user.totp_secret.is_empty() || user.totp_secret_dek.is_some() || user.totp_enabled || user.mfa_method.is_some();
    if changed {
        sqlx::query("UPDATE za_users SET totp_secret='', totp_secret_dek=NULL, totp_enabled=false, mfa_method=NULL, updated_at=now() WHERE id=$1")
            .bind(&uid)
            .execute(&s.db)
            .await?;
    }
    log(&s, &a, "user.mfa_reset", "user", &uid, Some(json!({"username": user.username}))).await?;
    util::ok(200, &json!({"mfa_method": null}))
}

// ------------------------------------------------------------------ lockouts

async fn list_login_lockouts(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    util::ok(200, &Value::Array(lockout::list_locked(&s).await?))
}

async fn unlock_login_lockout(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let username = r.param(0).to_string();
    let a = actor(&r);
    // The TOTP guard's lock and failure counter too (not the spent steps: a used code stays
    // refused), for the account(s) with that username, matched as the lockout is keyed: lowercased.
    // Never the caller's own account (a TOTP-locked admin must not lift their own lock and keep
    // guessing; their login lockout rows are cleared as before), and a superadmin's only by a
    // superadmin - refused before anything is cleared, so the action is never half done.
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM za_users WHERE lower(username) = lower($1) ORDER BY id")
        .bind(&username)
        .fetch_all(&s.db)
        .await?;
    // Whether the caller is a superadmin comes from their real roles, not from X-User-Role.
    let real = real_actor(&s, &a).await?;
    let others: Vec<&String> = ids.iter().filter(|uid| a.id.as_deref() != Some(uid.as_str())).collect();
    for uid in &others {
        let is_super = rbac::effective_roles(&s, uid).await?.iter().any(|x| x == "superadmin");
        guard_superadmin_target(is_super, real.role())?;
    }
    // And for every rank: lifting the lock of an account at or above the caller's own is a
    // change to that account. All of them are judged before anything is cleared.
    for uid in &others {
        guard_target(&s, uid, &real).await?;
    }
    let removed = lockout::clear_username(&s, &username).await?;
    for uid in &others {
        crate::r_auth::totp_admin_clear(&s, uid).await?;
    }
    log(
        &s,
        &a,
        "user.login_unlock",
        "user",
        &username,
        Some(json!({"username": username, "rows_cleared": removed})),
    )
    .await?;
    util::ok(200, &json!({"username": username, "cleared": removed}))
}

// ------------------------------------------------------------------ groups

async fn list_groups(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {GROUP_COLS} FROM za_user_groups")).fetch_all(&s.db).await?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(group_out(row)?);
    }
    util::ok(200, &Value::Array(out))
}

async fn create_group(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let name = f.req_str("name", None, None);
    let desc = f.def_str("description", "", None);
    f.done()?;
    let (name, desc) = (name.unwrap(), desc.unwrap());
    let ex: Option<String> = sqlx::query_scalar("SELECT id FROM za_user_groups WHERE name = $1").bind(&name).fetch_optional(&s.db).await?;
    if ex.is_some() {
        return fapi::http(409, "group name already exists");
    }
    let id = util::new_id();
    sqlx::query("INSERT INTO za_user_groups (id, name, description, policies, created_at) VALUES ($1,$2,$3,'{}'::text::json,now())")
        .bind(&id)
        .bind(&name)
        .bind(&desc)
        .execute(&s.db)
        .await?;
    let row = sqlx::query(&format!("SELECT {GROUP_COLS} FROM za_user_groups WHERE id = $1")).bind(&id).fetch_one(&s.db).await?;
    util::ok(201, &group_out(&row)?)
}

async fn update_group(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let name = f.req_str("name", None, None);
    let desc = f.def_str("description", "", None);
    f.done()?;
    let (name, desc) = (name.unwrap(), desc.unwrap());
    let gid = r.param(0).to_string();
    let ex: Option<(String, String)> =
        sqlx::query_as("SELECT name, description FROM za_user_groups WHERE id = $1").bind(&gid).fetch_optional(&s.db).await?;
    let Some(stored) = ex else {
        return fapi::http(404, "group not found");
    };
    if stored != (name.clone(), desc.clone()) {
        guard_group_settings(&s, &gid, &real_actor(&s, &actor(&r)).await?).await?;
    }
    let dup: Option<String> = sqlx::query_scalar("SELECT id FROM za_user_groups WHERE name = $1 AND id != $2")
        .bind(&name)
        .bind(&gid)
        .fetch_optional(&s.db)
        .await?;
    if dup.is_some() {
        return fapi::http(409, "group name already exists");
    }
    sqlx::query("UPDATE za_user_groups SET name = $2, description = $3 WHERE id = $1").bind(&gid).bind(&name).bind(&desc).execute(&s.db).await?;
    let row = sqlx::query(&format!("SELECT {GROUP_COLS} FROM za_user_groups WHERE id = $1")).bind(&gid).fetch_one(&s.db).await?;
    util::ok(200, &group_out(&row)?)
}

async fn delete_group(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_superadmin(&r)?;
    let gid = r.param(0).to_string();
    let a = actor(&r);
    guard_real_superadmin(&real_actor(&s, &a).await?)?;
    let row = sqlx::query("SELECT name, zabbix_usrgrpid FROM za_user_groups WHERE id = $1").bind(&gid).fetch_optional(&s.db).await?;
    let Some(row) = row else {
        return fapi::http(404, "group not found");
    };
    let zid: Option<String> = row.try_get("zabbix_usrgrpid")?;
    if zid.is_some_and(|z| !z.is_empty()) {
        return fapi::http(409, "Zabbix-synced groups cannot be deleted from SeyalRun \u{2014} remove the group in Zabbix and re-sync instead");
    }
    let name: String = row.try_get("name")?;
    let mut tx = s.db.begin().await?;
    sqlx::query("DELETE FROM za_group_roles WHERE group_id = $1").bind(&gid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_user_group_members WHERE group_id = $1").bind(&gid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_user_groups WHERE id = $1").bind(&gid).execute(&mut *tx).await?;
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    log(&s, &a, "usergroup.delete", "user_group", &gid, Some(json!({"name": name}))).await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ Zabbix sync

/// `_pwpolicy.generate_initial_password`: `secrets.token_urlsafe(18)`, 144 random bits.
fn initial_password() -> String {
    security::token_urlsafe(18)
}

fn zstr<'a>(o: &'a Value, k: &str) -> Res<&'a str> {
    o.get(k).and_then(Value::as_str).ok_or(Fail::Unhandled)
}

fn iter_result(v: Option<&Value>) -> Res<Vec<Value>> {
    match v {
        None => Ok(vec![]),
        Some(Value::Array(a)) => Ok(a.clone()),
        Some(Value::Object(o)) if o.is_empty() => Ok(vec![]),
        Some(Value::String(s)) if s.is_empty() => Ok(vec![]),
        _ => Err(Fail::Unhandled),
    }
}

async fn zbx_call(s: &S, url: &str, token: &str, body: Value) -> Res<Value> {
    let resp = s
        .http
        .post(url)
        .timeout(Duration::from_secs(15))
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(body.to_string())
        .send()
        .await
        .map_err(|_| Fail::Unhandled)?;
    if !resp.status().is_success() {
        return Err(Fail::Unhandled); // raise_for_status: unhandled in Python too
    }
    let bytes = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
    let data = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
    let Value::Object(o) = &data else {
        return Err(Fail::Unhandled);
    };
    if let Some(err) = o.get("error") {
        let Value::Object(e) = err else {
            return Err(Fail::Unhandled);
        };
        let detail = pyval::py_str(e.get("data").unwrap_or(err));
        return fapi::http(502, format!("Zabbix API error: {detail}"));
    }
    Ok(data)
}

async fn one_id(c: &mut sqlx::PgConnection, sql: &str, bind: &str) -> Res<Option<String>> {
    let v: Vec<String> = sqlx::query_scalar(sql).bind(bind).fetch_all(c).await?;
    if v.len() > 1 {
        return Err(Fail::Unhandled); // MultipleResultsFound
    }
    Ok(v.into_iter().next())
}

async fn sync_users_from_zabbix(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    // The answer carries sign-in passwords, and a synced group may already grant any role, so
    // only a real superadmin runs this: the vouched role header is not enough.
    let a = actor(&r);
    guard_real_superadmin(&real_actor(&s, &a).await?)?;
    let integ = store::setting_value(&s, "integration").await?;
    let strip = |k: &str| integ.get(k).and_then(Value::as_str).map(|x| pyval::py_strip(x).to_string()).unwrap_or_default();
    let (zurl, ztok) = (strip("zabbix_api_url"), strip("zabbix_api_token"));
    if zurl.is_empty() || ztok.is_empty() {
        return util::ok(
            200,
            &json!({"synced_users": 0, "synced_groups": 0, "skipped": 0,
                    "note": "Zabbix API URL/token not configured (set them in Settings \u{2192} Integration)"}),
        );
    }
    let api_url = format!("{}/api_jsonrpc.php", zurl.trim_end_matches('/'));
    let gdata = zbx_call(&s, &api_url, &ztok, json!({"jsonrpc": "2.0", "method": "usergroup.get", "id": 1,
        "params": {"output": ["usrgrpid", "name"]}})).await?;
    let udata = zbx_call(&s, &api_url, &ztok, json!({"jsonrpc": "2.0", "method": "user.get", "id": 2,
        "params": {"output": ["userid", "username"], "selectUsrgrps": ["usrgrpid"]}})).await?;
    let zgroups = iter_result(gdata.get("result"))?;
    let zusers = iter_result(udata.get("result"))?;

    let mut tx = s.db.begin().await?;
    let mut group_by_zid: std::collections::HashMap<String, String> = Default::default();
    let mut synced_groups = 0;
    for zg in &zgroups {
        if !zg.is_object() {
            return Err(Fail::Unhandled);
        }
        let (zid, zname) = (zstr(zg, "usrgrpid")?, zstr(zg, "name")?);
        let gid = match one_id(&mut tx, "SELECT id FROM za_user_groups WHERE zabbix_usrgrpid = $1", zid).await? {
            Some(id) => {
                sqlx::query("UPDATE za_user_groups SET name = $2 WHERE id = $1 AND name IS DISTINCT FROM $2")
                    .bind(&id).bind(zname).execute(&mut *tx).await?;
                id
            }
            None => match one_id(&mut tx, "SELECT id FROM za_user_groups WHERE name = $1", zname).await? {
                Some(id) => {
                    sqlx::query("UPDATE za_user_groups SET zabbix_usrgrpid = $2 WHERE id = $1").bind(&id).bind(zid).execute(&mut *tx).await?;
                    id
                }
                None => {
                    let id = util::new_id();
                    sqlx::query("INSERT INTO za_user_groups (id, name, description, zabbix_usrgrpid, policies, created_at) VALUES ($1,$2,'',$3,'{}'::text::json,now())")
                        .bind(&id).bind(zname).bind(zid).execute(&mut *tx).await?;
                    id
                }
            },
        };
        group_by_zid.insert(zid.to_string(), gid);
        synced_groups += 1;
    }

    let (mut synced_users, mut skipped) = (0, 0);
    let mut new_accounts = Vec::new();
    for zu in &zusers {
        if !zu.is_object() {
            return Err(Fail::Unhandled);
        }
        if zu.get("username").and_then(Value::as_str) == Some("guest") {
            skipped += 1;
            continue;
        }
        let (zuid, zname) = (zstr(zu, "userid")?, zstr(zu, "username")?);
        let uid = match one_id(&mut tx, "SELECT id FROM za_users WHERE zabbix_userid = $1", zuid).await? {
            Some(id) => {
                // An account an earlier version created with the public shipped default, still
                // waiting for its first password change, gets a random one too. The seeded admin
                // keeps its documented first-run password.
                let (uname, must, hash): (String, bool, String) =
                    sqlx::query_as("SELECT username, must_change_password, password_hash FROM za_users WHERE id = $1")
                        .bind(&id).fetch_one(&mut *tx).await?;
                if must && uname != s.cfg.seed_admin_username && security::verify_password(crate::seed::DEFAULT_SEED_PASSWORD, &hash).await {
                    let initial = initial_password();
                    let hash = security::hash_password(&initial).await;
                    sqlx::query("UPDATE za_users SET password_hash = $2, updated_at = now() WHERE id = $1")
                        .bind(&id).bind(&hash).execute(&mut *tx).await?;
                    new_accounts.push(json!({"username": uname, "default_password": initial}));
                }
                id
            }
            None => match one_id(&mut tx, "SELECT id FROM za_users WHERE username = $1", zname).await? {
                Some(id) => {
                    sqlx::query("UPDATE za_users SET zabbix_userid = $2, updated_at = now() WHERE id = $1 AND zabbix_userid IS DISTINCT FROM $2")
                        .bind(&id).bind(zuid).execute(&mut *tx).await?;
                    id
                }
                None => {
                    let id = util::new_id();
                    // One random password per account (`generate_initial_password`),
                    // returned once in this response; never the shipped default.
                    let initial = initial_password();
                    let hash = security::hash_password(&initial).await;
                    sqlx::query(
                        "INSERT INTO za_users (id, username, display_name, email, zabbix_userid, role_id, password_hash, must_change_password, is_active, totp_secret, totp_enabled, setup_completed, allowed_ips, ip_restriction_enabled, single_session_enabled, is_service_account, account_type, created_at, updated_at) \
                         VALUES ($1,$2,$2,'',$3,NULL,$4,true,true,'',false,false,'[]'::text::json,false,false,false,'human',now(),now())",
                    )
                    .bind(&id).bind(zname).bind(zuid).bind(&hash)
                    .execute(&mut *tx).await?;
                    new_accounts.push(json!({"username": zname, "default_password": initial}));
                    id
                }
            },
        };
        let usrgrps = match zu.get("usrgrps") {
            Some(v) if pyval::truthy(v) => iter_result(Some(v))?,
            _ => vec![],
        };
        for zg in &usrgrps {
            if !zg.is_object() {
                return Err(Fail::Unhandled);
            }
            let key = zg.get("usrgrpid").ok_or(Fail::Unhandled)?;
            let Some(gid) = key.as_str().and_then(|k| group_by_zid.get(k)) else {
                continue;
            };
            sqlx::query("INSERT INTO za_user_group_members (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(&uid).bind(gid).execute(&mut *tx).await?;
        }
        synced_users += 1;
    }
    tx.commit().await?;
    let issued: Vec<&Value> = new_accounts.iter().map(|x: &Value| &x["username"]).collect();
    log(&s, &a, "user.zabbix_sync", "user", "", Some(json!({"synced_users": synced_users, "synced_groups": synced_groups,
        "passwords_issued_for": issued}))).await?;
    util::ok(
        200,
        &json!({"synced_users": synced_users, "synced_groups": synced_groups, "skipped": skipped, "new_accounts": new_accounts}),
    )
}

// ------------------------------------------------------------------ members

async fn get_group_members(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let gid = r.param(0);
    let mut c = s.db.acquire().await?;
    if !group_exists(&mut c, gid).await? {
        return fapi::http(404, "group not found");
    }
    let ids: Vec<String> = sqlx::query_scalar("SELECT user_id FROM za_user_group_members WHERE group_id = $1")
        .bind(gid)
        .fetch_all(&mut *c)
        .await?;
    util::ok(200, &Value::Array(ids.into_iter().map(|u| json!({"user_id": u})).collect()))
}

async fn set_group_members(s: S, r: Req) -> HResult {
    body_then_token!(s, r, body);
    authdeps::require_admin(&r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let ids = f.list_str("user_ids", true);
    f.done()?;
    let ids = ids.unwrap();
    let gid = r.param(0).to_string();
    let a = actor(&r);
    let mut tx = s.db.begin().await?;
    if !group_exists(&mut tx, &gid).await? {
        return fapi::http(404, "group not found");
    }
    let real = real_actor(&s, &a).await?;
    let sid = superadmin_role_id(&mut tx).await?;
    let grants_super = match &sid {
        Some(sid) => {
            let x: Option<String> = sqlx::query_scalar("SELECT group_id FROM za_group_roles WHERE group_id = $1 AND role_id = $2")
                .bind(&gid).bind(sid).fetch_optional(&mut *tx).await?;
            x.is_some()
        }
        None => false,
    };
    if grants_super && !real.is_super {
        return fapi::http(403, "only a superadmin may change members of a superadmin-granting group");
    }
    // The same for every rank (H-1): the group's roles, and each account whose membership would
    // change (joining or leaving changes that account's roles and the group policies it is under).
    guard_group(&s, &gid, &real, DENY_GROUP).await?;
    let current = group_member_ids(&s, &gid).await?;
    let moved: Vec<String> = ids
        .iter()
        .chain(current.iter())
        .filter(|u| ids.contains(u) != current.contains(u))
        .cloned()
        .collect();
    guard_users(&s, &moved, &real, DENY_MEMBER).await?;
    sqlx::query("DELETE FROM za_user_group_members WHERE group_id = $1").bind(&gid).execute(&mut *tx).await?;
    for uid in dedup(&ids) {
        sqlx::query("INSERT INTO za_user_group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(uid).bind(&gid).execute(&mut *tx).await?;
    }
    guard_last_superadmin(&mut tx).await?;
    tx.commit().await?;
    util::ok(200, &json!({"group_id": gid, "user_ids": ids}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_password_is_random_and_passes_the_policy() {
        let a = initial_password();
        let b = initial_password();
        assert_ne!(a, b);
        assert_eq!(a.len(), 24); // token_urlsafe(18)
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(a.to_lowercase(), "seyalrun");
    }

    /// One function body out of this file, up to the next top-level item.
    fn body(name: &str) -> &'static str {
        let src = include_str!("r_users.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        let start = src.find(&format!("async fn {name}(")).unwrap_or_else(|| panic!("{name}"));
        let rest = &src[start..];
        &rest[..rest.find("\n}\n").unwrap()]
    }

    fn in_order(b: &str, marks: &[&str]) {
        let mut at = 0;
        for m in marks {
            let p = b[at..].find(m).unwrap_or_else(|| panic!("{m:?} missing or out of order"));
            at += p + m.len();
        }
    }

    /// 4.2 security review H-1: every privileged write reads the caller's REAL roles from the
    /// database before its first write, and no handler decides from X-User-Role. Parity
    /// (identity_users.py "H-1" scenario) carries the behaviour.
    #[test]
    fn every_privileged_write_decides_from_the_callers_real_roles() {
        let guarded: [(&str, &[&str]); 14] = [
            ("set_group_roles", &["real_actor(&s, &a)", "guard_superadmin_bind(", "guard_group(", "guard_grant(", "DELETE FROM za_group_roles"]),
            ("set_group_policies", &["real_actor(&s, &a)", "guard_group_mfa_enforce(", "guard_users(", "DENY_GROUP_IP"]),
            ("put_group_ip_restriction", &["real_actor(&s, &a)", "guard_users(", "DENY_GROUP_IP"]),
            ("create_role", &["real_actor(&s, &a)", "guard_grants_allpower(&perms, real.role())", "guard_role_definition(&name, &perms, &real)", "INSERT INTO za_roles"]),
            ("update_role", &["real_actor(&s, &a)", "guard_role_change(&name,", "guard_grants_allpower(&p, real.role())", "guard_role_definition(&name, &p, &real)", "UPDATE za_roles"]),
            ("delete_role", &["guard_role_change(&name,", "real_actor(&s, &a)", "DELETE FROM za_roles"]),
            ("create_user", &["real_actor(&s, &a)", "guard_superadmin_bind(", "guard_grant("]),
            ("update_user", &["real_actor(&s, &a)", "guard_superadmin_target(", "guard_target(", "guard_grant(", "guard_last_superadmin("]),
            ("delete_user", &["guard_real_superadmin(&real_actor(&s, &a).await?)?", "guard_last_superadmin("]),
            ("deprovision_user", &["guard_target(&s, &uid, &real_actor(&s, &a).await?)", "begin()"]),
            ("reset_user_mfa", &["guard_real_superadmin(&real_actor(&s, &a).await?)?"]),
            ("unlock_login_lockout", &["real_actor(&s, &a)", "guard_superadmin_target(is_super, real.role())", "guard_target(&s, uid, &real)", "clear_username(", "totp_admin_clear("]),
            ("delete_group", &["guard_real_superadmin(&real_actor(&s, &a).await?)?", "guard_last_superadmin("]),
            ("set_group_members", &["real_actor(&s, &a)", "guard_group(", "guard_users(", "DENY_MEMBER", "guard_last_superadmin("]),
        ];
        for (name, marks) in guarded {
            in_order(body(name), marks);
        }
        let src = include_str!("r_users.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        assert!(!src.contains("x-user-role"), "no decision from the vouched role header");
        assert!(!src.contains("x-user-real-role"), "the database, not another header");
        let x = include_str!("x_users.rs");
        assert!(!x.contains("x-user-role") && !x.contains("x-user-real-role"));
        // the rank comes from sr-rbaccore, one rule for both languages
        assert!(x.contains("sr_rbaccore::role_rank(") || x.contains("role_rank("));
        assert_eq!(DENY_GRANT, "you may not assign a role at or above your own");
        assert_eq!(DENY_TARGET, "you may not change the roles, password, name, email, active flag, MFA, session or IP settings of an account whose role is at or above your own");
        assert_eq!(DENY_ROLE_RANK, "you may not change or delete a role at or above your own");
        assert_eq!(DENY_ROLE_OWN, "you may not change a role you hold yourself");
        assert_eq!(DENY_ROLE_PERMS, "you may not define a role that grants permissions you do not hold yourself");
        // every field that controls an account is behind guard_target (the second review, finding 1)
        let u = body("update_user");
        let at = u.find("guard_target(&s, &uid, &real)").unwrap();
        for field in ["pw_truthy", "roles_change", "role_id_change", "is_active.is_some_and", "allowed.as_ref()", "ipr.is_some_and",
                      "email.as_ref().is_some_and", "display.as_ref().is_some_and", "single.is_some_and", "is_sa.is_some_and"] {
            assert!(u[..at].contains(field), "{field} is not rank-guarded");
        }
        assert_eq!(DENY_GROUP, "you may not change the roles or members of a group that carries a role at or above your own");
        assert_eq!(DENY_MEMBER, "you may not change the group membership of an account whose role is at or above your own");
        assert_eq!(DENY_GROUP_SETTINGS, "you may not change a group that carries a role, or has a member whose role is, at or above your own");
        for f in ["set_group_policies", "put_group_notify_config", "update_group"] {
            in_order(body(f), &["guard_group_settings(&s, &gid", "UPDATE za_"]);
        }
        in_order(body("sync_users_from_zabbix"), &["guard_real_superadmin(", "zbx_call("]);
        assert_eq!(DENY_GROUP_IP, "you may not change the IP restriction of a group with a member whose role is at or above your own");
    }

    /// C-1: the route that trusted the caller's address is gone.
    #[test]
    fn sso_init_is_not_a_route() {
        let a = include_str!("r_auth.rs");
        let a = &a[..a.find("#[cfg(test)]").unwrap()];
        assert!(!a.contains("\"/api/v1/auth/sso-init\"") && !a.contains("is_loopback"));
        assert!(a.contains("\"/api/v1/auth/zbx-sso-init\""));
    }

    #[test]
    fn both_revocations_always_run_and_a_failure_is_never_reported_as_done() {
        let r = body("revoke_all");
        // the Redis half cannot return early past the SSH kill: its error is recorded, not `?`-ed
        in_order(r, &["revoke_user(s, uid).await.is_err()", "failed.push(\"web_sessions\")", "terminate-by-user",
                      "resp.status().as_u16() >= 400", "failed.push(\"ssh_sessions\")"]);
        assert!(!r.contains("revoke_user(s, uid).await?"));
        let e = body("end_user_access");
        in_order(e, &["revoke_all(s, uid).await", "if failed.is_empty()", "return Ok(())", "revocation_failed",
                      "result: Some(\"failure\")", "Err(Fail::Unhandled)"]);
    }

    #[test]
    fn every_way_an_account_stops_commits_the_deactivation_then_ends_its_access() {
        let src = include_str!("r_users.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(src.matches("end_user_access(&s, &uid, &entry).await?").count(), 3);
        assert_eq!(src.matches("revoke_all(s, uid)").count(), 1);
        assert_eq!(src.matches("sessions::revoke_user(").count(), 1);
        in_order(body("update_user"), &["tx.commit().await?", "if is_active == Some(false) || pw_truthy", "end_user_access(", "\"user.update\""]);
        in_order(body("deprovision_user"), &["SET is_active = false", "tx.commit().await?", "end_user_access(", "result: Some(\"success\")"]);
        // delete: disabled and committed first, access ended, and only then the row removed
        in_order(body("delete_user"), &["SET is_active = false", "guard_last_superadmin(&mut tx)", "tx.commit().await?",
                                        "end_user_access(", "DELETE FROM za_users WHERE id = $1", "tx.commit().await?", "\"user.delete\""]);
        assert_eq!(body("delete_user").matches("DELETE FROM za_users").count(), 1);
    }
}
