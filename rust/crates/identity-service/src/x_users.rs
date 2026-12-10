//! Helpers private to the users/roles/groups route group (api/users.py).

use crate::{
    fapi::{http, Fail, Res},
    pyval, rbac, store, util, Req, S,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use store::UserRow;

pub const RESERVED_ROLE_NAMES: [&str; 7] =
    ["superadmin", "admin", "automation", "support", "audit", "guest", "user"];

/// The caller as Python's Header(...) params see it: ids stay Option (absent vs empty).
pub struct Actor {
    pub id: Option<String>,
    pub name: String,
    pub role: String,
}

pub fn actor(r: &Req) -> Actor {
    Actor {
        id: r.header("x-user-id"),
        name: r.header("x-user-name").unwrap_or_default(),
        role: r.header("x-user-role").unwrap_or_else(|| "user".into()),
    }
}

pub async fn superadmin_role_id(c: &mut PgConnection) -> Res<Option<String>> {
    Ok(sqlx::query_scalar("SELECT id FROM za_roles WHERE name = 'superadmin'")
        .fetch_optional(c)
        .await?)
}

/// Attaching the superadmin role (to a user OR a group) needs a superadmin actor.
pub fn guard_superadmin_bind(role_ids: &[String], sid: &Option<String>, actor_role: &str) -> Res<()> {
    if let Some(sid) = sid {
        if role_ids.iter().any(|r| r == sid) && actor_role != "superadmin" {
            return http(403, "only a superadmin may assign the superadmin role");
        }
    }
    Ok(())
}

/// Distinct ACTIVE users holding superadmin via direct role or group grant.
pub async fn effective_superadmin_count(c: &mut PgConnection) -> Res<i64> {
    let Some(sid) = superadmin_role_id(c).await? else {
        return Ok(0);
    };
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM za_users WHERE is_active IS TRUE AND id IN (\
           SELECT user_id FROM za_user_roles WHERE role_id = $1 \
           UNION SELECT m.user_id FROM za_user_group_members m JOIN za_group_roles gr ON gr.group_id = m.group_id WHERE gr.role_id = $1)",
    )
    .bind(&sid)
    .fetch_one(c)
    .await?;
    Ok(n)
}

pub async fn guard_last_superadmin(c: &mut PgConnection) -> Res<()> {
    if effective_superadmin_count(c).await? == 0 {
        return http(409, "operation would remove the last superadmin");
    }
    Ok(())
}

pub fn guard_superadmin_target(is_super: bool, actor_role: &str) -> Res<()> {
    if is_super && actor_role != "superadmin" {
        return http(403, "only a superadmin may modify a superadmin account");
    }
    Ok(())
}

/// Python `x in value` for the `"reveal" in (p.get("flags") or [])` test.
fn py_contains_str(container: &Value, needle: &str) -> Res<bool> {
    if !pyval::truthy(container) {
        return Ok(false);
    }
    match container {
        Value::Array(a) => Ok(a.iter().any(|x| x.as_str() == Some(needle))),
        Value::String(s) => Ok(s.contains(needle)),
        Value::Object(o) => Ok(o.contains_key(needle)),
        _ => Err(Fail::Unhandled), // TypeError: argument of type 'int' is not iterable
    }
}

pub fn guard_grants_allpower(perms: &Value, actor_role: &str) -> Res<()> {
    let all = perms.get("all").is_some_and(pyval::truthy);
    let reveal = match perms.get("flags") {
        Some(f) => py_contains_str(f, "reveal")?,
        None => false,
    };
    if (all || reveal) && actor_role != "superadmin" {
        return http(403, "only a superadmin may create/grant an all-access or reveal-capable role");
    }
    Ok(())
}

pub fn guard_group_mfa_enforce(current: bool, new: bool, actor_role: &str) -> Res<()> {
    if current != new && actor_role != "superadmin" {
        return http(403, "only a superadmin may change MFA enforcement for a group");
    }
    Ok(())
}

pub async fn group_exists(c: &mut PgConnection, id: &str) -> Res<bool> {
    let n: Option<String> = sqlx::query_scalar("SELECT id FROM za_user_groups WHERE id = $1")
        .bind(id)
        .fetch_optional(c)
        .await?;
    Ok(n.is_some())
}

/// `UserOut` as users.py builds it (role_ids are DIRECT assignments; roles are EFFECTIVE).
pub async fn user_out(s: &S, u: &UserRow) -> Res<Value> {
    let rows = sqlx::query(
        "SELECT r.id, r.name FROM za_roles r JOIN za_user_roles ur ON r.id = ur.role_id WHERE ur.user_id = $1",
    )
    .bind(&u.id)
    .fetch_all(&s.db)
    .await?;
    let mut role_ids = Vec::new();
    for r in rows {
        role_ids.push(r.try_get::<String, _>("id")?);
    }
    let names = rbac::effective_roles(s, &u.id).await?;
    Ok(json!({
        "id": u.id, "username": u.username, "display_name": u.display_name, "email": u.email,
        "zabbix_userid": u.zabbix_userid, "role_id": u.role_id,
        "role_name": names.first().cloned(), "roles": names, "role_ids": role_ids,
        "is_active": u.is_active, "totp_enabled": u.totp_enabled, "mfa_method": u.mfa_method,
        "allowed_ips": u.allowed_ips_list(), "is_service_account": u.is_service_account,
        "account_type": u.account_type, "ip_restriction_enabled": u.ip_restriction_enabled,
        "single_session_enabled": u.single_session_enabled,
        "must_change_password": u.must_change_password,
        "created_at": util::iso_z_opt(u.created_at), "kiosk": false, "kiosk_host_id": null,
    }))
}

/// `UserGroupOut`.
pub fn group_out(r: &sqlx::postgres::PgRow) -> Res<Value> {
    let policies: Option<Value> = r.try_get("policies")?;
    let created: Option<DateTime<Utc>> = r.try_get("created_at")?;
    Ok(json!({
        "id": r.try_get::<String, _>("id")?, "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<String, _>("description")?,
        "zabbix_usrgrpid": r.try_get::<Option<String>, _>("zabbix_usrgrpid")?,
        "policies": policies.unwrap_or_else(|| json!({})),
        "created_at": util::iso_z_opt(created),
    }))
}

pub const GROUP_COLS: &str = "id, name, description, zabbix_usrgrpid, policies, created_at";

/// `RoleOut`.
pub fn role_out(r: &sqlx::postgres::PgRow) -> Res<Value> {
    let perms: Option<Value> = r.try_get("permissions")?;
    Ok(json!({
        "id": r.try_get::<String, _>("id")?, "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<String, _>("description")?,
        "permissions": perms.unwrap_or(Value::Null),
        "is_builtin": r.try_get::<bool, _>("is_builtin")?,
    }))
}

pub const ROLE_COLS: &str = "id, name, description, permissions, is_builtin";

/// Replace a user's direct role links (`_set_user_roles`): delete all, insert the de-duplicated ids.
pub async fn set_user_roles(c: &mut PgConnection, user_id: &str, role_ids: &[String]) -> Res<()> {
    sqlx::query("DELETE FROM za_user_roles WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *c)
        .await?;
    for rid in dedup(role_ids) {
        sqlx::query("INSERT INTO za_user_roles (user_id, role_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(rid)
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

/// `dict.fromkeys`: de-duplicate, keep first-seen order.
pub fn dedup(v: &[String]) -> Vec<&String> {
    let mut seen = std::collections::HashSet::new();
    v.iter().filter(|x| seen.insert(x.as_str())).collect()
}

pub async fn fetch_user(c: &mut PgConnection, id: &str) -> Res<Option<UserRow>> {
    let r = sqlx::query(&format!("SELECT {} FROM za_users WHERE id = $1", store::USER_COLS))
        .bind(id)
        .fetch_optional(c)
        .await?;
    Ok(r.map(|r| UserRow::from_row(&r)).transpose()?)
}
