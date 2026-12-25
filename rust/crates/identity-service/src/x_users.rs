//! Helpers private to the users/roles/groups route group (api/users.py).

use crate::{
    fapi::{http, Fail, Res},
    pyval, rbac, store, util, Req, S,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use std::collections::HashMap;
use store::UserRow;

pub const RESERVED_ROLE_NAMES: [&str; 7] =
    ["superadmin", "admin", "automation", "support", "audit", "guest", "user"];

/// The caller as Python's Header(...) params see it: ids stay Option (absent vs empty).
/// X-User-Role is deliberately not here: privilege comes from `real_actor`, never that header.
pub struct Actor {
    pub id: Option<String>,
    pub name: String,
}

pub fn actor(r: &Req) -> Actor {
    Actor {
        id: r.header("x-user-id"),
        name: r.header("x-user-name").unwrap_or_default(),
    }
}

// ---- Real-role hierarchy for user management (4.2 security review H-1) ---------------------
// api-gateway forwards X-User-Role: admin for EVERY write it allows, so that header says "the
// gateway let this through", never "this caller is an admin". Who may do what to whom is
// decided from the caller's REAL effective roles, read from the database by X-User-Id:
//   - nobody grants or binds a role at or above their own highest role;
//   - nobody changes the roles, password, active flag, MFA or IP settings of an account whose
//     highest role is at or above their own;
//   - nobody changes the roles or members of a group that carries such a role;
//   - a real superadmin (the built-in role) keeps full rights.
//   - nobody defines a role that grants what they do not hold themselves, edits or deletes a
//     role at or above their own, or edits a role they hold.
// Ranks: sr_rbaccore::role_rank (superadmin > admin > support > user; a custom role ranks by
// what its stored document grants, never by its name).
pub const DENY_GRANT: &str = "you may not assign a role at or above your own";
pub const DENY_TARGET: &str = "you may not change the roles, password, name, email, active flag, MFA, session or IP settings of an account whose role is at or above your own";
pub const DENY_ROLE_RANK: &str = "you may not change or delete a role at or above your own";
pub const DENY_ROLE_OWN: &str = "you may not change a role you hold yourself";
pub const DENY_ROLE_PERMS: &str = "you may not define a role that grants permissions you do not hold yourself";
pub const DENY_GROUP: &str = "you may not change the roles or members of a group that carries a role at or above your own";
pub const DENY_MEMBER: &str = "you may not change the group membership of an account whose role is at or above your own";
pub const DENY_GROUP_SETTINGS: &str = "you may not change a group that carries a role, or has a member whose role is, at or above your own";
pub const DENY_GROUP_IP: &str = "you may not change the IP restriction of a group with a member whose role is at or above your own";

/// The caller, as the database knows them.
pub struct Real {
    pub rank: i64,
    pub is_super: bool,
    /// (name, permission document) of every role held, directly or through a group.
    pub roles: Vec<(String, Value)>,
}

impl Real {
    /// For the superadmin-only guards: "superadmin" only for a real one.
    pub fn role(&self) -> &'static str {
        if self.is_super {
            "superadmin"
        } else {
            "user"
        }
    }

    pub fn outranks(&self, other_rank: i64) -> bool {
        sr_rbaccore::outranks(self.rank, self.is_super, other_rank)
    }
}

/// (role name, permission document) of every role each user holds, directly or through a
/// group. Two queries, whatever the number of users.
pub async fn user_role_docs(s: &S, ids: &[String]) -> Res<HashMap<String, Vec<(String, Value)>>> {
    let mut roles: HashMap<String, Vec<(String, Value)>> = ids.iter().map(|u| (u.clone(), Vec::new())).collect();
    if ids.is_empty() {
        return Ok(roles);
    }
    for sql in [
        "SELECT ur.user_id, r.name, r.permissions FROM za_user_roles ur JOIN za_roles r ON r.id = ur.role_id WHERE ur.user_id = ANY($1)",
        "SELECT m.user_id, r.name, r.permissions FROM za_user_group_members m JOIN za_group_roles gr ON gr.group_id = m.group_id \
         JOIN za_roles r ON r.id = gr.role_id WHERE m.user_id = ANY($1)",
    ] {
        for row in sqlx::query(sql).bind(ids).fetch_all(&s.db).await? {
            let uid: String = row.try_get("user_id")?;
            let doc: Option<Value> = row.try_get("permissions")?;
            roles.entry(uid).or_default().push((row.try_get("name")?, doc.unwrap_or(Value::Null)));
        }
    }
    Ok(roles)
}

fn rank_of(roles: &[(String, Value)]) -> (i64, bool) {
    let ranks: Vec<i64> = roles.iter().map(|(n, d)| sr_rbaccore::role_rank(n, d)).collect();
    (sr_rbaccore::highest_rank(&ranks), roles.iter().any(|(n, _)| n == "superadmin"))
}

/// (rank, holds the built-in superadmin role) of each user.
pub async fn user_ranks(s: &S, ids: &[String]) -> Res<HashMap<String, (i64, bool)>> {
    Ok(user_role_docs(s, ids).await?.into_iter().map(|(u, rs)| (u, rank_of(&rs))).collect())
}

/// The caller's rank from their REAL roles. No id, an unknown id or no role at all ranks as
/// 'user' and is never a superadmin.
pub async fn real_actor(s: &S, a: &Actor) -> Res<Real> {
    let Some(id) = a.id.clone().filter(|x| !x.is_empty()) else {
        return Ok(Real { rank: sr_rbaccore::LOWEST_RANK, is_super: false, roles: vec![] });
    };
    let roles = user_role_docs(s, std::slice::from_ref(&id)).await?.remove(&id).unwrap_or_default();
    let (rank, is_super) = rank_of(&roles);
    Ok(Real { rank, is_super, roles })
}

/// The role as it would be saved: nothing in it the caller does not hold, and its rank below
/// the caller's (so no account that holds it is lifted to the caller's level).
pub fn guard_role_definition(name: &str, permissions: &Value, actor: &Real) -> Res<()> {
    if actor.is_super {
        return Ok(());
    }
    let held: Vec<Value> = actor.roles.iter().map(|(_, d)| d.clone()).collect();
    if !sr_rbaccore::doc_within(permissions, &held) || !actor.outranks(sr_rbaccore::role_rank(name, permissions)) {
        return http(403, DENY_ROLE_PERMS);
    }
    Ok(())
}

/// An existing role may be edited or deleted only from above it, and nobody edits a role they
/// hold (it would change what they may do themselves).
pub fn guard_role_change(name: &str, permissions: &Value, actor: &Real, editing: bool) -> Res<()> {
    if actor.is_super {
        return Ok(());
    }
    if editing && actor.roles.iter().any(|(n, _)| n == name) {
        return http(403, DENY_ROLE_OWN);
    }
    if !actor.outranks(sr_rbaccore::role_rank(name, permissions)) {
        return http(403, DENY_ROLE_RANK);
    }
    Ok(())
}

pub fn guard_real_superadmin(actor: &Real) -> Res<()> {
    if actor.is_super {
        Ok(())
    } else {
        http(403, "superadmin role required")
    }
}

async fn role_rows_outranked(rows: Vec<sqlx::postgres::PgRow>, actor: &Real) -> Res<bool> {
    for row in rows {
        let name: String = row.try_get("name")?;
        let doc: Option<Value> = row.try_get("permissions")?;
        if !actor.outranks(sr_rbaccore::role_rank(&name, &doc.unwrap_or(Value::Null))) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// None of these roles may sit at or above the caller's own highest role.
pub async fn guard_grant(s: &S, role_ids: &[String], actor: &Real) -> Res<()> {
    let ids: Vec<String> = dedup(role_ids).into_iter().filter(|r| !r.is_empty()).cloned().collect();
    if actor.is_super || ids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query("SELECT name, permissions FROM za_roles WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(&s.db)
        .await?;
    if !role_rows_outranked(rows, actor).await? {
        return http(403, DENY_GRANT);
    }
    Ok(())
}

/// None of these accounts may sit at or above the caller.
pub async fn guard_users(s: &S, user_ids: &[String], actor: &Real, detail: &str) -> Res<()> {
    if actor.is_super || user_ids.is_empty() {
        return Ok(());
    }
    let ranks = user_ranks(s, user_ids).await?;
    if ranks.values().any(|(rank, _)| !actor.outranks(*rank)) {
        return http(403, detail);
    }
    Ok(())
}

/// The account's highest role must be below the caller's.
pub async fn guard_target(s: &S, user_id: &str, actor: &Real) -> Res<()> {
    guard_users(s, &[user_id.to_string()], actor, DENY_TARGET).await
}

/// The group must not carry a role at or above the caller's.
pub async fn guard_group(s: &S, group_id: &str, actor: &Real, detail: &str) -> Res<()> {
    if actor.is_super {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT r.name, r.permissions FROM za_roles r JOIN za_group_roles gr ON gr.role_id = r.id WHERE gr.group_id = $1",
    )
    .bind(group_id)
    .fetch_all(&s.db)
    .await?;
    if !role_rows_outranked(rows, actor).await? {
        return http(403, detail);
    }
    Ok(())
}

pub async fn group_member_ids(s: &S, group_id: &str) -> Res<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT user_id FROM za_user_group_members WHERE group_id = $1")
        .bind(group_id)
        .fetch_all(&s.db)
        .await?)
}

/// A group's name, policies and alert recipients act on what it grants and on every member.
/// The name matters too: the Zabbix sync adopts a group by name, so a renamed group collects
/// another Zabbix group's members, with the roles it carries.
pub async fn guard_group_settings(s: &S, group_id: &str, actor: &Real) -> Res<()> {
    guard_group(s, group_id, actor, DENY_GROUP_SETTINGS).await?;
    guard_users(s, &group_member_ids(s, group_id).await?, actor, DENY_GROUP_SETTINGS).await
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
    // The "*" wildcard segment is all-access by another spelling: a superadmin's to grant too.
    let wildcard = perms.get("perms").and_then(Value::as_object).and_then(|p| p.get("*")).is_some_and(pyval::truthy);
    let all = wildcard || perms.get("all").is_some_and(pyval::truthy);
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
