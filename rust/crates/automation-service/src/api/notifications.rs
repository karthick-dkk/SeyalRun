//! app/api/notifications.py (HTTP part; the live stream is in `crate::ws`).
//!
//! Every authenticated caller manages only their own notifications/preferences (scoped by
//! X-User-Id), plus the broadcast ones (user_id NULL). The router carries the service-token
//! dependency; `get_user_id` makes X-User-Id a required header.

use super::projects::no_content;
use crate::deps::Deps;
use crate::fapi::{
    check_bool, check_int_query, http, json_response, model_input_error, read_body, Body_, Fail,
    Fields, Res,
};
use crate::models::{db_err, now, Notification, NOTIF_COLS};
use crate::pyval::dumps_db;
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};
use sqlx::Row;

/// A failure notification must always reach the user: never mutable via preferences.
pub const MUTABLE_SEVERITIES: [&str; 2] = ["info", "medium"];

const MINE: &str = "(user_id = $1 OR user_id IS NULL)";

pub async fn list(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    let mut unread_only = false;
    let mut limit: i128 = 50;
    if let Some(q) = c.query_last("unread_only") {
        match check_bool(&Value::String(q), vec![json!("query"), json!("unread_only")]) {
            Ok(b) => unread_only = b,
            Err(e) => d.errs.push(e),
        }
    }
    if let Some(q) = c.query_last("limit") {
        match check_int_query(&q, "limit") {
            Ok(n) => limit = n,
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    // Unread first (regardless of age), newest first within each group. A negative limit
    // reaches Postgres as Python sends it and fails there (an unhandled 500).
    let limit = limit.clamp(i64::MIN as i128, 200) as i64;
    let mut q = format!("SELECT {NOTIF_COLS} FROM za_notifications WHERE {MINE}");
    if unread_only {
        q.push_str(" AND read_at IS NULL");
    }
    q.push_str(" ORDER BY (read_at IS NULL) DESC, created_at DESC LIMIT $2");
    let rows = sqlx::query(&q)
        .bind(&user_id)
        .bind(limit)
        .fetch_all(&c.s.db)
        .await
        .map_err(db_err)?;
    let mut items = vec![];
    for r in rows {
        items.push(Notification::from_row(&r).map_err(db_err)?.out());
    }
    let n: i64 = sqlx::query(&format!(
        "SELECT count(*) AS n FROM za_notifications WHERE {MINE} AND read_at IS NULL"
    ))
    .bind(&user_id)
    .fetch_one(&c.s.db)
    .await
    .map_err(db_err)?
    .try_get("n")
    .map_err(db_err)?;
    Ok(json_response(
        200,
        &json!({"items": items, "unread_count": n}),
    ))
}

/// `_own_notification`: 404 for a missing row or another user's.
async fn own(c: &Ctx, id: &str, user_id: &str) -> Res<Notification> {
    let q = format!("SELECT {NOTIF_COLS} FROM za_notifications WHERE id = $1");
    let row = sqlx::query(&q)
        .bind(id)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return http(404, "Not Found");
    };
    let n = Notification::from_row(&row).map_err(db_err)?;
    if n.user_id.as_deref().is_some_and(|u| u != user_id) {
        return http(404, "Not Found");
    }
    Ok(n)
}

pub async fn mark_read(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    let mut n = own(c, id, &user_id).await?;
    let t = now();
    sqlx::query("UPDATE za_notifications SET read_at = $2 WHERE id = $1")
        .bind(&n.id)
        .bind(t)
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    n.read_at = Some(t);
    Ok(json_response(200, &n.out()))
}

pub async fn read_all(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    sqlx::query(&format!(
        "UPDATE za_notifications SET read_at = $2 WHERE {MINE} AND read_at IS NULL"
    ))
    .bind(&user_id)
    .bind(now())
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    Ok(json_response(200, &json!({"ok": true})))
}

pub async fn delete(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    let n = own(c, id, &user_id).await?;
    sqlx::query("DELETE FROM za_notifications WHERE id = $1")
        .bind(&n.id)
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    Ok(no_content())
}

/// `list(pref.muted_severities)` of the stored JSON (a list, as the API writes it).
fn as_list(v: Value) -> Res<Value> {
    match v {
        Value::Array(a) => Ok(Value::Array(a)),
        Value::Object(m) => Ok(Value::Array(m.keys().map(|k| json!(k)).collect())),
        Value::String(s) => Ok(Value::Array(
            s.chars().map(|c| json!(c.to_string())).collect(),
        )),
        // list(None) / list(3): TypeError.
        _ => Err(Fail::Unhandled),
    }
}

/// The stored `muted_severities` of a user, None when the user has no preference row.
pub async fn muted_of(db: &sqlx::PgPool, user_id: &str) -> Res<Option<Value>> {
    let row = sqlx::query(
        "SELECT muted_severities::text AS m FROM za_notification_preferences WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    let Some(row) = row else { return Ok(None) };
    let t: Option<String> = row.try_get("m").map_err(db_err)?;
    Ok(Some(
        t.map(|t| crate::pyval::loads(t.as_bytes()).unwrap_or(Value::Null))
            .unwrap_or(Value::Null),
    ))
}

pub async fn get_prefs(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    let muted = match muted_of(&c.s.db, &user_id).await? {
        Some(v) => as_list(v)?,
        None => json!([]),
    };
    Ok(json_response(200, &json!({"muted_severities": muted})))
}

pub async fn put_prefs(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let muted = f.str_list("muted_severities", false, None, None);
        if f.errs.is_empty() {
            parsed = muted;
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    let muted: Vec<Value> = parsed
        .ok_or(Fail::Unhandled)?
        .into_iter()
        .filter(|s| MUTABLE_SEVERITIES.contains(&s.as_str()))
        .map(Value::String)
        .collect();
    let muted = Value::Array(muted);
    sqlx::query(
        "INSERT INTO za_notification_preferences (user_id, muted_severities) VALUES ($1, $2::text::json) \
         ON CONFLICT (user_id) DO UPDATE SET muted_severities = EXCLUDED.muted_severities",
    )
    .bind(&user_id)
    .bind(dumps_db(&muted))
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    Ok(json_response(200, &json!({"muted_severities": muted})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_list_like_python_list() {
        assert_eq!(as_list(json!(["info"])).unwrap(), json!(["info"]));
        assert_eq!(as_list(json!({"a": 1})).unwrap(), json!(["a"]));
        assert_eq!(as_list(json!("ab")).unwrap(), json!(["a", "b"]));
        assert!(as_list(Value::Null).is_err());
        assert!(as_list(json!(3)).is_err());
    }
}
