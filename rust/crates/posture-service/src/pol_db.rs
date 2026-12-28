//! Row writes on one connection (a transaction), the ORM way: INSERT with every column,
//! UPDATE of only the changed columns (and `updated_at` when the model has `onupdate`).
//! Plus a strictly increasing clock: Python's per-row `_now()` defaults never tie, and the
//! API orders by `created_at`.

use crate::db::{bind_val, row_map, Dbx, Val};
use crate::fapi::Res;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};
use sqlx::PgConnection;
use std::sync::Mutex;

/// `datetime.now(UTC)`, never equal to (or before) the previous call, microsecond precision.
pub fn now() -> DateTime<Utc> {
    static LAST: Mutex<Option<DateTime<Utc>>> = Mutex::new(None);
    let n = Utc::now();
    let n = DateTime::<Utc>::from_timestamp_micros(n.timestamp_micros()).unwrap_or(n);
    let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let out = match *g {
        Some(l) if n <= l => l + Duration::microseconds(1),
        _ => n,
    };
    *g = Some(out);
    out
}

fn ph(i: usize, v: &Val) -> String {
    if matches!(v, Val::J(_)) {
        format!("${i}::text::json")
    } else {
        format!("${i}")
    }
}

pub async fn insert(conn: &mut PgConnection, table: &str, cols: &[(&str, Val)]) -> Result<(), sqlx::Error> {
    let names: Vec<String> = cols.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    let phs: Vec<String> = cols.iter().enumerate().map(|(i, (_, v))| ph(i + 1, v)).collect();
    let sql = format!("INSERT INTO {table} ({}) VALUES ({})", names.join(","), phs.join(","));
    let mut q = sqlx::query(&sql);
    for (_, v) in cols {
        q = bind_val(q, v);
    }
    q.execute(conn).await.map(|_| ())
}

/// UPDATE of the columns whose value differs from `old` (JSON compared as Python objects
/// would be). Returns whether a row was written.
pub async fn update(
    conn: &mut PgConnection,
    table: &str,
    id: &str,
    cols: &[(&str, Val)],
    old: &Map<String, Value>,
    touch: bool,
) -> Result<bool, sqlx::Error> {
    let changed: Vec<&(&str, Val)> = cols.iter().filter(|(n, v)| old.get(*n) != Some(&v.to_json())).collect();
    if changed.is_empty() {
        return Ok(false);
    }
    let mut sets: Vec<String> = changed.iter().enumerate().map(|(i, (n, v))| format!("\"{n}\"={}", ph(i + 1, v))).collect();
    let mut next = changed.len() + 1;
    if touch {
        sets.push(format!("updated_at=${next}"));
        next += 1;
    }
    let sql = format!("UPDATE {table} SET {} WHERE id=${next}", sets.join(","));
    let mut q = sqlx::query(&sql);
    for (_, v) in &changed {
        q = bind_val(q, v);
    }
    if touch {
        q = q.bind(now());
    }
    q.bind(id).execute(conn).await?;
    Ok(true)
}

pub async fn one(conn: &mut PgConnection, sql: &str, binds: &[&str]) -> Res<Option<Map<String, Value>>> {
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    Ok(q.fetch_optional(conn).await.db()?.map(|r| row_map(&r)))
}

pub async fn all(conn: &mut PgConnection, sql: &str, binds: &[&str]) -> Res<Vec<Map<String, Value>>> {
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    Ok(q.fetch_all(conn).await.db()?.iter().map(row_map).collect())
}

/// An ISO timestamp column back to a datetime.
pub fn ts(m: &Map<String, Value>, k: &str) -> Option<DateTime<Utc>> {
    m.get(k).and_then(|v| v.as_str()).and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Utc))
}

pub fn strs(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(crate::pyval::py_str).collect(),
        _ => vec![],
    }
}
