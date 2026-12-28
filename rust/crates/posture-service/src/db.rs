//! Rows as JSON objects, with Python's serialization of each column type.

use crate::fapi::{Fail, Res};
use crate::state::iso;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sqlx::{postgres::PgRow, Column, Row, TypeInfo};

/// A float as Python prints it (`repr`), kept verbatim by serde_json's arbitrary precision.
pub fn num_f(f: f64) -> Value {
    if !f.is_finite() {
        return Value::Null;
    }
    serde_json::from_str(&sr_pyjson::py_float(f)).unwrap_or(Value::Null)
}

pub fn row_map(r: &PgRow) -> Map<String, Value> {
    let mut m = Map::new();
    for (i, col) in r.columns().iter().enumerate() {
        let name = col.name().to_string();
        let t = col.type_info().name().to_string();
        let v = match t.as_str() {
            "VARCHAR" | "TEXT" | "BPCHAR" | "NAME" => r.try_get::<Option<String>, _>(i).ok().flatten().map(Value::String),
            "INT2" => r.try_get::<Option<i16>, _>(i).ok().flatten().map(|n| Value::from(n as i64)),
            "INT4" => r.try_get::<Option<i32>, _>(i).ok().flatten().map(|n| Value::from(n as i64)),
            "INT8" => r.try_get::<Option<i64>, _>(i).ok().flatten().map(Value::from),
            "BOOL" => r.try_get::<Option<bool>, _>(i).ok().flatten().map(Value::Bool),
            "FLOAT8" => r.try_get::<Option<f64>, _>(i).ok().flatten().map(num_f),
            "FLOAT4" => r.try_get::<Option<f32>, _>(i).ok().flatten().map(|f| num_f(f as f64)),
            "TIMESTAMPTZ" => r.try_get::<Option<DateTime<Utc>>, _>(i).ok().flatten().map(|d| Value::String(iso(&d))),
            "JSON" | "JSONB" => r.try_get::<Option<Value>, _>(i).ok().flatten(),
            _ => None,
        };
        m.insert(name, v.unwrap_or(Value::Null));
    }
    m
}

pub fn rows(rs: &[PgRow]) -> Vec<Map<String, Value>> {
    rs.iter().map(row_map).collect()
}

/// A database failure is an unhandled exception in Python (plain-text 500).
pub fn dberr(e: sqlx::Error) -> Fail {
    tracing::error!(target: "app.db", "database error: {}", e);
    Fail::Unhandled
}

pub trait Dbx<T> {
    fn db(self) -> Res<T>;
}
impl<T> Dbx<T> for Result<T, sqlx::Error> {
    fn db(self) -> Res<T> {
        self.map_err(dberr)
    }
}

pub fn s(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}
pub fn so(m: &Map<String, Value>, k: &str) -> Option<String> {
    match m.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}
pub fn b(m: &Map<String, Value>, k: &str) -> bool {
    matches!(m.get(k), Some(Value::Bool(true)))
}
pub fn i(m: &Map<String, Value>, k: &str) -> i64 {
    m.get(k).and_then(|v| v.as_i64()).unwrap_or(0)
}
pub fn arr(m: &Map<String, Value>, k: &str) -> Vec<Value> {
    match m.get(k) {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    }
}

// ── generic row writes (the ORM's INSERT / UPDATE-of-changed-columns) ────────

use chrono::DateTime as Dt;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::Postgres;

#[derive(Clone, Debug)]
pub enum Val {
    S(String),
    OS(Option<String>),
    B(bool),
    I(i64),
    OI(Option<i64>),
    J(Value),
    T(Dt<Utc>),
    OT(Option<Dt<Utc>>),
    F(Option<f64>),
}

impl Val {
    pub fn to_json(&self) -> Value {
        match self {
            Val::S(s) => Value::String(s.clone()),
            Val::OS(s) => s.clone().map(Value::String).unwrap_or(Value::Null),
            Val::B(b) => Value::Bool(*b),
            Val::I(i) => Value::from(*i),
            Val::OI(i) => i.map(Value::from).unwrap_or(Value::Null),
            Val::J(v) => v.clone(),
            Val::T(t) => Value::String(iso(t)),
            Val::OT(t) => t.as_ref().map(|t| Value::String(iso(t))).unwrap_or(Value::Null),
            Val::F(f) => f.map(num_f).unwrap_or(Value::Null),
        }
    }
}

pub fn bind_val<'q>(q: Query<'q, Postgres, PgArguments>, v: &Val) -> Query<'q, Postgres, PgArguments> {
    match v {
        Val::S(s) => q.bind(s.clone()),
        Val::OS(s) => q.bind(s.clone()),
        Val::B(b) => q.bind(*b),
        Val::I(i) => q.bind(*i as i32),
        Val::OI(i) => q.bind(i.map(|x| x as i32)),
        Val::J(j) => q.bind(crate::pyval::dumps_db(j)),
        Val::T(t) => q.bind(*t),
        Val::OT(t) => q.bind(*t),
        Val::F(f) => q.bind(*f),
    }
}

/// `INSERT INTO table (cols) VALUES (...)`; JSON columns need the explicit casts below.
pub async fn insert(pool: &sqlx::PgPool, table: &str, cols: &[(&str, Val)]) -> Result<(), sqlx::Error> {
    let names: Vec<&str> = cols.iter().map(|(n, _)| *n).collect();
    let ph: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, (_, v))| if matches!(v, Val::J(_)) { format!("${}::text::json", i + 1) } else { format!("${}", i + 1) })
        .collect();
    let sql = format!("INSERT INTO {table} ({}) VALUES ({})", names.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(","), ph.join(","));
    let mut q = sqlx::query(&sql);
    for (_, v) in cols {
        q = bind_val(q, v);
    }
    q.execute(pool).await.map(|_| ())
}

/// ORM-style UPDATE: only when some column really changed, and then `updated_at` moves too
/// (`onupdate=_now`). Returns whether a row was written.
pub async fn update(
    pool: &sqlx::PgPool,
    table: &str,
    key: &str,
    id: &str,
    cols: &[(&str, Val)],
    old: &Map<String, Value>,
    touch: bool,
) -> Result<bool, sqlx::Error> {
    let changed: Vec<&(&str, Val)> = cols.iter().filter(|(n, v)| old.get(*n) != Some(&v.to_json())).collect();
    if changed.is_empty() {
        return Ok(false);
    }
    let mut sets: Vec<String> = changed
        .iter()
        .enumerate()
        .map(|(i, (n, v))| if matches!(v, Val::J(_)) { format!("\"{n}\"=${}::text::json", i + 1) } else { format!("\"{n}\"=${}", i + 1) })
        .collect();
    let mut next = changed.len() + 1;
    let now = chrono::Utc::now();
    if touch {
        sets.push(format!("updated_at=${next}"));
        next += 1;
    }
    let sql = format!("UPDATE {table} SET {} WHERE {key}=${next}", sets.join(","));
    let mut q = sqlx::query(&sql);
    for (_, v) in &changed {
        q = bind_val(q, v);
    }
    if touch {
        q = q.bind(now);
    }
    q.bind(id).execute(pool).await?;
    Ok(true)
}

pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.code().as_deref() == Some("23505"))
}

pub async fn get_row(pool: &sqlx::PgPool, table: &str, key: &str, id: &str) -> Res<Option<Map<String, Value>>> {
    let r = sqlx::query(&format!("SELECT * FROM {table} WHERE {key}=$1")).bind(id).fetch_optional(pool).await.db()?;
    Ok(r.map(|r| row_map(&r)))
}
