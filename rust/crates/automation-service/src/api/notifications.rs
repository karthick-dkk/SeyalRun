//! app/api/notifications.py (HTTP part; the live stream is in `crate::ws`).
//!
//! Every authenticated caller manages only their own notifications/preferences (scoped by
//! X-User-Id), plus the broadcast ones (user_id NULL). The router carries the service-token
//! dependency; `get_user_id` makes X-User-Id a required header.
//!
//! A broadcast is one row shown to everybody, so nobody's click may change it for the others:
//! "read" and "dismissed" are kept per user, as marker rows in the same table (user_id = the
//! user, source_type = one of the two markers, source_id = the broadcast's id). Only an admin's
//! dismiss deletes the broadcast itself. Marker rows are never listed or returned.

use super::projects::no_content;
use crate::deps::Deps;
use crate::fapi::{
    check_bool, check_int_query, http, json_response, model_input_error, read_body, Body_, Fail,
    Fields, Res,
};
use crate::models::{self, db_err, now, Notification};
use crate::pyval::dumps_db;
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};
use sqlx::Row;

/// A failure notification must always reach the user: never mutable via preferences.
pub const MUTABLE_SEVERITIES: [&str; 2] = ["info", "medium"];

pub const READ_MARK: &str = "_bcast_read";
pub const DISMISSED_MARK: &str = "_bcast_dismissed";

const COLS: &str =
    "n.id, n.user_id, n.severity, n.title, n.message, n.source_type, n.source_id, n.read_at, n.created_at";

/// `$1` is the caller's user id in every statement built from these.
fn marked(kind: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM za_notifications m WHERE m.user_id = $1 \
         AND m.source_type = '{kind}' AND m.source_id = n.id)"
    )
}

/// The caller's own rows, plus every broadcast they have not dismissed.
fn mine() -> String {
    format!(
        "((n.user_id = $1 AND n.source_type NOT IN ('{READ_MARK}', '{DISMISSED_MARK}')) \
         OR (n.user_id IS NULL AND NOT {}))",
        marked(DISMISSED_MARK)
    )
}

fn is_read() -> String {
    format!("(n.read_at IS NOT NULL OR (n.user_id IS NULL AND {}))", marked(READ_MARK))
}

const ADD_MARK: &str = "INSERT INTO za_notifications (id, user_id, severity, title, message, source_type, source_id, read_at, created_at) \
     VALUES ($2, $1, 'info', '', '', $3, $4, $5, $5)";

/// `_out(n, read)`.
fn out(n: &Notification, read: bool) -> Value {
    let mut v = n.out();
    v["read"] = json!(read);
    v
}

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
    let (mine, is_read) = (mine(), is_read());
    let mut q = format!("SELECT {COLS}, {is_read} AS is_read FROM za_notifications n WHERE {mine}");
    if unread_only {
        q.push_str(&format!(" AND NOT {is_read}"));
    }
    q.push_str(&format!(" ORDER BY (NOT {is_read}) DESC, n.created_at DESC LIMIT $2"));
    let rows = sqlx::query(&q)
        .bind(&user_id)
        .bind(limit)
        .fetch_all(&c.s.db)
        .await
        .map_err(db_err)?;
    let mut items = vec![];
    for r in rows {
        let read: bool = r.try_get("is_read").map_err(db_err)?;
        items.push(out(&Notification::from_row(&r).map_err(db_err)?, read));
    }
    let n: i64 = sqlx::query(&format!(
        "SELECT count(*) AS n FROM za_notifications n WHERE {mine} AND NOT {is_read}"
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

/// `_own_notification`: the caller's own row or a broadcast they still see (with its read
/// state); 404 for anything else (another user's row, a marker row, a dismissed broadcast).
async fn own(c: &Ctx, id: &str, user_id: &str) -> Res<(Notification, bool)> {
    let q = format!(
        "SELECT {COLS}, {} AS is_read FROM za_notifications n WHERE n.id = $2 AND {}",
        is_read(),
        mine()
    );
    let row = sqlx::query(&q)
        .bind(user_id)
        .bind(id)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return http(404, "Not Found");
    };
    let read: bool = row.try_get("is_read").map_err(db_err)?;
    Ok((Notification::from_row(&row).map_err(db_err)?, read))
}

/// `_mark`: one marker row for (user, broadcast).
async fn mark(c: &Ctx, kind: &str, id: &str, user_id: &str, t: chrono::DateTime<chrono::Utc>) -> Res<()> {
    sqlx::query(ADD_MARK)
        .bind(user_id)
        .bind(models::new_id())
        .bind(kind)
        .bind(id)
        .bind(t)
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    Ok(())
}

pub async fn mark_read(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    let (n, read) = own(c, id, &user_id).await?;
    if n.user_id.is_none() {
        if !read {
            // Read by this user only: the shared row stays as it is.
            mark(c, READ_MARK, &n.id, &user_id, now()).await?;
        }
    } else {
        sqlx::query("UPDATE za_notifications SET read_at = $2 WHERE id = $1")
            .bind(&n.id)
            .bind(now())
            .execute(&c.s.db)
            .await
            .map_err(db_err)?;
    }
    Ok(json_response(200, &out(&n, true)))
}

pub async fn read_all(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    d.finish()?;
    let t = now();
    let mut tx = c.s.db.begin().await.map_err(db_err)?;
    sqlx::query(&format!(
        "UPDATE za_notifications SET read_at = $2 WHERE user_id = $1 AND read_at IS NULL \
         AND source_type NOT IN ('{READ_MARK}', '{DISMISSED_MARK}')"
    ))
    .bind(&user_id)
    .bind(t)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let unread = sqlx::query(&format!(
        "SELECT n.id FROM za_notifications n WHERE n.user_id IS NULL AND NOT {} AND NOT {} ORDER BY n.created_at, n.id",
        marked(DISMISSED_MARK),
        is_read()
    ))
    .bind(&user_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    for r in unread {
        let nid: String = r.try_get("id").map_err(db_err)?;
        sqlx::query(ADD_MARK)
            .bind(&user_id)
            .bind(models::new_id())
            .bind(READ_MARK)
            .bind(nid)
            .bind(t)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(json_response(200, &json!({"ok": true})))
}

pub async fn delete(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let user_id = d.user_id();
    let role = d.real_role();
    d.finish()?;
    let (n, _read) = own(c, id, &user_id).await?;
    if n.user_id.is_some() {
        sqlx::query("DELETE FROM za_notifications WHERE id = $1")
            .bind(&n.id)
            .execute(&c.s.db)
            .await
            .map_err(db_err)?;
    } else if role == "admin" || role == "superadmin" {
        // Only an admin removes a broadcast for everybody (its markers go with it).
        sqlx::query(&format!(
            "DELETE FROM za_notifications WHERE id = $1 OR (source_id = $1 \
             AND source_type IN ('{READ_MARK}', '{DISMISSED_MARK}'))"
        ))
        .bind(&n.id)
        .execute(&c.s.db)
        .await
        .map_err(db_err)?;
    } else {
        mark(c, DISMISSED_MARK, &n.id, &user_id, now()).await?;
    }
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
