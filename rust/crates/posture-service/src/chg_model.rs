//! Change-request rows held like ORM objects (expire_on_commit=False): a working copy that the
//! request changes in memory and writes back (only changed columns, `updated_at` moving with
//! them), plus Python datetime semantics for the values (an aware value keeps the offset it was
//! given until it is read back from the database; a naive one counts as UTC).

use crate::db::{row_map, Dbx};
use crate::fapi::{Fail, Res, VErr};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;

// ── datetimes ────────────────────────────────────────────────────────────────

/// A Python datetime: the instant and, when aware, its own offset.
#[derive(Clone, Copy, Debug)]
pub struct PyDt {
    pub utc: DateTime<Utc>,
    pub off: Option<FixedOffset>,
}

fn off_str(o: &FixedOffset) -> String {
    let s = o.local_minus_utc();
    let sign = if s < 0 { '-' } else { '+' };
    let a = s.abs();
    let (h, m, sec) = (a / 3600, (a % 3600) / 60, a % 60);
    if sec != 0 {
        format!("{sign}{h:02}:{m:02}:{sec:02}")
    } else {
        format!("{sign}{h:02}:{m:02}")
    }
}

impl PyDt {
    pub fn utc(d: DateTime<Utc>) -> Self {
        PyDt { utc: d, off: Some(FixedOffset::east_opt(0).unwrap()) }
    }
    pub fn now() -> Self {
        let n = crate::state::now_utc();
        PyDt::utc(DateTime::<Utc>::from_timestamp_micros(n.timestamp_micros()).unwrap_or(n))
    }
    /// `dt.isoformat()` (naive: no offset).
    pub fn isoformat(&self) -> String {
        let o = self.off.unwrap_or(FixedOffset::east_opt(0).unwrap());
        let l = self.utc.with_timezone(&o);
        let base = if l.timestamp_subsec_micros() == 0 {
            l.format("%Y-%m-%dT%H:%M:%S").to_string()
        } else {
            l.format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
        };
        match &self.off {
            Some(o) => format!("{base}{}", off_str(o)),
            None => base,
        }
    }
    /// `aware(dt).isoformat()`.
    pub fn iso_aware(&self) -> String {
        let mut d = *self;
        if d.off.is_none() {
            d.off = Some(FixedOffset::east_opt(0).unwrap());
        }
        d.isoformat()
    }
    /// The value as kept in a working row (see module docs).
    pub fn to_value(&self) -> Value {
        Value::String(self.isoformat())
    }
    pub fn naive(&self) -> bool {
        self.off.is_none()
    }
}

/// Parse what `isoformat()` / the db layer wrote back.
pub fn dt_of(v: Option<&Value>) -> Option<PyDt> {
    let s = v?.as_str()?;
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(PyDt { utc: d.with_timezone(&Utc), off: Some(*d.offset()) });
    }
    let n = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    Some(PyDt { utc: Utc.from_utc_datetime(&n), off: None })
}

pub fn dt_val(d: Option<PyDt>) -> Value {
    d.map(|d| d.to_value()).unwrap_or(Value::Null)
}

/// `_iso(dt)`: `aware(dt).isoformat()` or None.
pub fn iso_out(v: Option<&Value>) -> Value {
    match dt_of(v) {
        Some(d) => Value::String(d.iso_aware()),
        None => Value::Null,
    }
}

/// Python's `<`/`<=` between datetimes: naive vs aware is a TypeError (an unhandled 500).
pub fn cmp_dt(a: &PyDt, b: &PyDt) -> Res<std::cmp::Ordering> {
    if a.naive() != b.naive() {
        tracing::error!(target: "app.api.changes", "TypeError: can't compare offset-naive and offset-aware datetimes");
        return Err(Fail::Unhandled);
    }
    Ok(a.utc.cmp(&b.utc))
}

// pydantic v2 (speedate) datetime from JSON

fn dt_err(typ: &'static str, loc: Vec<Value>, msg: &str, input: &Value, ctx: Option<&str>) -> VErr {
    let full = match ctx {
        Some(c) => format!("{msg}, {c}"),
        None => msg.to_string(),
    };
    let e = VErr::new(typ, loc, full, input.clone());
    match ctx {
        Some(c) => e.with_ctx(json!({"error": c})),
        None => e,
    }
}

fn from_ts(f: f64) -> Option<PyDt> {
    // > 2e10 counts as milliseconds
    let secs = if f.abs() > 2e10 { f / 1000.0 } else { f };
    let micros = (secs * 1_000_000.0).round() as i64;
    DateTime::<Utc>::from_timestamp_micros(micros).map(PyDt::utc)
}

fn digits(b: &[u8], i: usize, n: usize) -> Option<u32> {
    if i + n > b.len() {
        return None;
    }
    let mut v = 0u32;
    for &c in &b[i..i + n] {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    Some(v)
}

/// speedate `Date::parse_bytes_partial` errors, in its order.
fn parse_date(b: &[u8]) -> Result<NaiveDate, &'static str> {
    if b.len() < 10 {
        return Err("input is too short");
    }
    let Some(y) = digits(b, 0, 4) else { return Err("invalid character in year") };
    if b[4] != b'-' {
        return Err("invalid date separator");
    }
    let Some(m) = digits(b, 5, 2) else { return Err("invalid character in month") };
    if b[7] != b'-' {
        return Err("invalid date separator");
    }
    let Some(d) = digits(b, 8, 2) else { return Err("invalid character in day") };
    if !(1..=12).contains(&m) {
        return Err("month value is outside expected range of 1-12");
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d < 1 || d > max {
        return Err("day value is outside expected range");
    }
    NaiveDate::from_ymd_opt(y as i32, m, d).ok_or("day value is outside expected range")
}

/// time + optional offset after the date; None when it does not parse.
fn parse_time_tz(b: &[u8]) -> Option<(NaiveTime, Option<FixedOffset>)> {
    let h = digits(b, 0, 2)?;
    if b.get(2) != Some(&b':') {
        return None;
    }
    let mi = digits(b, 3, 2)?;
    let mut i = 5;
    let mut s = 0;
    let mut us = 0u32;
    if b.get(i) == Some(&b':') {
        s = digits(b, i + 1, 2)?;
        i += 3;
        if matches!(b.get(i), Some(b'.') | Some(b',')) {
            i += 1;
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i == st {
                return None;
            }
            let frac = &b[st..i];
            let mut v = 0u32;
            for k in 0..6 {
                v = v * 10 + frac.get(k).map(|c| (c - b'0') as u32).unwrap_or(0);
            }
            us = v;
        }
    }
    if h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let t = NaiveTime::from_hms_micro_opt(h, mi, s, us)?;
    let rest = &b[i..];
    if rest.is_empty() {
        return Some((t, None));
    }
    if rest == b"Z" || rest == b"z" {
        return Some((t, Some(FixedOffset::east_opt(0)?)));
    }
    let sign = match rest[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let oh = digits(rest, 1, 2)?;
    let (om, end) = if rest.get(3) == Some(&b':') { (digits(rest, 4, 2)?, 6) } else if rest.len() >= 5 { (digits(rest, 3, 2)?, 5) } else { (0, 3) };
    if rest.len() != end || oh > 23 || om > 59 {
        return None;
    }
    Some((t, Some(FixedOffset::east_opt(sign * (oh as i32 * 3600 + om as i32 * 60))?)))
}

/// `datetime` field of a pydantic model (lax, JSON input).
pub fn pydantic_dt(v: &Value, loc: Vec<Value>) -> Result<PyDt, VErr> {
    match v {
        Value::Number(n) => n.as_f64().and_then(from_ts).ok_or_else(|| dt_err("datetime_parsing", loc, "Input should be a valid datetime", v, Some("invalid timestamp"))),
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() && t.parse::<f64>().is_ok() && t.bytes().all(|c| c.is_ascii_digit() || c == b'.' || c == b'-') {
                if let Some(d) = t.parse::<f64>().ok().and_then(from_ts) {
                    return Ok(d);
                }
            }
            let b = s.as_bytes();
            if let Ok(date) = parse_date(b) {
                if b.len() > 10 && matches!(b[10], b'T' | b't' | b' ' | b'_') {
                    if let Some((tm, off)) = parse_time_tz(&b[11..]) {
                        let n = date.and_time(tm);
                        return Ok(match off {
                            Some(o) => PyDt { utc: o.from_local_datetime(&n).single().unwrap().with_timezone(&Utc), off: Some(o) },
                            None => PyDt { utc: Utc.from_utc_datetime(&n), off: None },
                        });
                    }
                }
            }
            match parse_date(b) {
                Ok(date) if b.len() == 10 => Ok(PyDt { utc: Utc.from_utc_datetime(&date.and_hms_opt(0, 0, 0).unwrap()), off: None }),
                Ok(_) => Err(dt_err("datetime_from_date_parsing", loc, "Input should be a valid datetime or date", v, Some("unexpected extra characters at the end of the input"))),
                Err(e) => Err(dt_err("datetime_from_date_parsing", loc, "Input should be a valid datetime or date", v, Some(e))),
            }
        }
        _ => Err(dt_err("datetime_type", loc, "Input should be a valid datetime", v, None)),
    }
}

/// `datetime.fromisoformat(s)` (Python 3.12) for the forms a browser posts; None = ValueError.
pub fn fromisoformat(s: &str) -> Option<(NaiveDateTime, Option<FixedOffset>)> {
    let b = s.as_bytes();
    if b.len() < 10 || !s.is_ascii() {
        return None;
    }
    let date = parse_date(b).ok()?;
    if b.len() == 10 {
        return Some((date.and_hms_opt(0, 0, 0)?, None));
    }
    if !matches!(b[10], b'T' | b' ') {
        return None;
    }
    let rest = &b[11..];
    // HH, HH:MM, HH:MM:SS[.f]
    if rest.len() == 2 {
        let h = digits(rest, 0, 2)?;
        return Some((date.and_hms_opt(h, 0, 0)?, None));
    }
    let (t, off) = parse_time_tz(rest)?;
    Some((date.and_time(t), off))
}

// ── rows ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
pub enum K {
    S,
    OS,
    I,
    B,
    J,
    T,
}

pub const CR_COLS: &[(&str, K)] = &[
    ("id", K::I), ("title", K::S), ("activity", K::S), ("change_type", K::S), ("status", K::S), ("status_reason", K::S),
    ("risk", K::S), ("users_notice", K::S), ("purpose", K::S), ("services", K::S), ("downtime_required", K::B),
    ("downtime", K::S), ("plan", K::S), ("pre_check", K::S), ("post_check", K::S), ("health_check", K::S),
    ("rollback", K::S), ("window_id", K::OS), ("planned_start", K::T), ("planned_end", K::T), ("host_ids", K::J),
    ("group_ids", K::J), ("policy_id", K::OS), ("owner_id", K::OS), ("owner_name", K::S), ("raised_by", K::S),
    ("raised_by_name", K::S), ("people", K::J), ("current_step", K::I), ("revision", K::I), ("linked_rollout_id", K::OS),
    ("result", K::J), ("submitted_at", K::T), ("review_until", K::T), ("approved_at", K::T), ("reminded_at", K::T),
    ("started_at", K::T), ("finished_at", K::T), ("created_at", K::T), ("updated_at", K::T),
];

pub const POLICY_COLS: &[(&str, K)] = &[
    ("id", K::S), ("name", K::S), ("activity", K::S), ("group_ids", K::J), ("required", K::B), ("allowed_types", K::J),
    ("notice_hours", K::I), ("expiry_hours", K::I), ("consult_hours", K::I), ("raisers", K::J), ("owners", K::J),
    ("consulted", K::J), ("approver_steps", K::J), ("notify", K::J), ("mail_events", K::J), ("priority", K::I),
    ("enabled", K::B), ("created_at", K::T), ("updated_at", K::T),
];

pub const ROLLOUT_COLS: &[(&str, K)] = &[
    ("status", K::S), ("approved_at", K::T), ("approved_by", K::OS), ("approved_by_name", K::S),
];

/// A working copy of one row (`orig` = what the database holds).
#[derive(Clone)]
pub struct Row {
    pub table: &'static str,
    pub cols: &'static [(&'static str, K)],
    pub orig: Map<String, Value>,
    pub cur: Map<String, Value>,
    pub touch: bool,
}

fn same(k: K, a: Option<&Value>, b: Option<&Value>) -> bool {
    let a = a.unwrap_or(&Value::Null);
    let b = b.unwrap_or(&Value::Null);
    if k == K::T {
        return match (dt_of(Some(a)), dt_of(Some(b))) {
            (Some(x), Some(y)) => x.naive() == y.naive() && x.utc == y.utc,
            (None, None) => true,
            _ => false,
        };
    }
    a == b
}

fn bind<'q>(q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>, k: K, v: &Value) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    match k {
        K::S => q.bind(v.as_str().unwrap_or("").to_string()),
        K::OS => q.bind(v.as_str().map(String::from)),
        K::I => q.bind(v.as_i64()),
        K::B => q.bind(v.as_bool().unwrap_or(false)),
        K::J => q.bind(crate::pyval::dumps_db(v)),
        K::T => q.bind(dt_of(Some(v)).map(|d| d.utc)),
    }
}

fn ph(k: K, n: usize) -> String {
    match k {
        K::J => format!("${n}::text::json"),
        K::I => format!("${n}::bigint"),
        _ => format!("${n}"),
    }
}

impl Row {
    pub fn from_db(table: &'static str, cols: &'static [(&'static str, K)], m: Map<String, Value>, touch: bool) -> Row {
        Row { table, cols, orig: m.clone(), cur: m, touch }
    }
    pub fn get(&self, k: &str) -> &Value {
        self.cur.get(k).unwrap_or(&Value::Null)
    }
    pub fn s(&self, k: &str) -> String {
        self.get(k).as_str().unwrap_or("").to_string()
    }
    pub fn so(&self, k: &str) -> Option<String> {
        self.get(k).as_str().map(String::from)
    }
    pub fn i(&self, k: &str) -> i64 {
        self.get(k).as_i64().unwrap_or(0)
    }
    pub fn b(&self, k: &str) -> bool {
        self.get(k).as_bool().unwrap_or(false)
    }
    pub fn dt(&self, k: &str) -> Option<PyDt> {
        dt_of(self.cur.get(k))
    }
    pub fn set(&mut self, k: &str, v: Value) {
        self.cur.insert(k.to_string(), v);
    }
    pub fn set_dt(&mut self, k: &str, d: Option<PyDt>) {
        self.cur.insert(k.to_string(), dt_val(d));
    }
    pub fn changed(&self) -> Vec<(&'static str, K)> {
        self.cols.iter().filter(|(n, k)| *n != "id" && !same(*k, self.orig.get(*n), self.cur.get(*n))).copied().collect()
    }
    /// INSERT every column (a new row); `id` too unless `serial_id`, then the id is read back.
    pub async fn insert(&mut self, conn: &mut PgConnection, serial_id: bool) -> Res<()> {
        let cols: Vec<(&str, K)> = self.cols.iter().filter(|(n, _)| !(serial_id && *n == "id")).copied().collect();
        let names: Vec<String> = cols.iter().map(|(n, _)| format!("\"{n}\"")).collect();
        let phs: Vec<String> = cols.iter().enumerate().map(|(i, (_, k))| ph(*k, i + 1)).collect();
        let sql = format!("INSERT INTO {} ({}) VALUES ({}) RETURNING id", self.table, names.join(","), phs.join(","));
        let mut q = sqlx::query(&sql);
        for (n, k) in &cols {
            q = bind(q, *k, self.cur.get(*n).unwrap_or(&Value::Null));
        }
        let r = q.fetch_one(&mut *conn).await.db()?;
        let m = row_map(&r);
        if serial_id {
            self.cur.insert("id".into(), m.get("id").cloned().unwrap_or(Value::Null));
        }
        self.orig = self.cur.clone();
        Ok(())
    }
    /// The ORM's flush of a dirty row: changed columns only, `updated_at` with them.
    pub async fn flush(&mut self, conn: &mut PgConnection) -> Res<()> {
        let ch = self.changed();
        if ch.is_empty() {
            return Ok(());
        }
        if self.touch && !ch.iter().any(|(n, _)| *n == "updated_at") {
            self.set_dt("updated_at", Some(PyDt::now()));
        }
        let ch = self.changed();
        let sets: Vec<String> = ch.iter().enumerate().map(|(i, (n, k))| format!("\"{n}\"={}", ph(*k, i + 1))).collect();
        let id_kind = self.cols.iter().find(|(n, _)| *n == "id").map(|(_, k)| *k).unwrap_or(K::S);
        let sql = format!("UPDATE {} SET {} WHERE id={}", self.table, sets.join(","), ph(id_kind, ch.len() + 1));
        let mut q = sqlx::query(&sql);
        for (n, k) in &ch {
            q = bind(q, *k, self.cur.get(*n).unwrap_or(&Value::Null));
        }
        q = bind(q, id_kind, self.cur.get("id").unwrap_or(&Value::Null));
        q.execute(&mut *conn).await.db()?;
        self.orig = self.cur.clone();
        Ok(())
    }
}

pub async fn load(conn: &mut PgConnection, table: &'static str, cols: &'static [(&'static str, K)], id: &Value, lock: bool, touch: bool) -> Res<Option<Row>> {
    let id_kind = cols.iter().find(|(n, _)| *n == "id").map(|(_, k)| *k).unwrap_or(K::S);
    let sql = format!("SELECT * FROM {table} WHERE id={}{}", ph(id_kind, 1), if lock { " FOR UPDATE" } else { "" });
    let r = bind(sqlx::query(&sql), id_kind, id).fetch_optional(&mut *conn).await.db()?;
    Ok(r.map(|r| Row::from_db(table, cols, row_map(&r), touch)))
}

/// `datetime.year` etc. are not needed elsewhere; keep chrono's Datelike in scope for callers.
pub fn _year(d: &PyDt) -> i32 {
    d.utc.year()
}
