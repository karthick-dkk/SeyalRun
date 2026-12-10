//! app/_lockout.py: DB-backed brute-force lockout keyed by "username|ip" (za_login_attempts).

use crate::{fapi::Res, S};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use sqlx::Row;

pub fn attempt_key(username: &str, ip: &str) -> String {
    format!("{}|{}", username.to_lowercase(), ip)
        .chars()
        .take(320)
        .collect()
}

pub fn should_reset(
    locked_until: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    window_seconds: i64,
) -> bool {
    let lock_expired = locked_until.is_some_and(|l| l <= now);
    let window_stale = updated_at.is_some_and(|u| now - u > Duration::seconds(window_seconds));
    lock_expired || window_stale
}

/// Remaining lockout seconds if currently locked.
pub async fn check_locked(s: &S, key: &str) -> Res<Option<i64>> {
    let row = sqlx::query("SELECT locked_until FROM za_login_attempts WHERE key = $1")
        .bind(key)
        .fetch_optional(&s.db)
        .await?;
    if let Some(r) = row {
        let lu: Option<DateTime<Utc>> = r.try_get("locked_until")?;
        if let Some(lu) = lu {
            let now = Utc::now();
            if lu > now {
                return Ok(Some((lu - now).num_seconds()));
            }
        }
    }
    Ok(None)
}

pub async fn record_failure(s: &S, key: &str) -> Res<()> {
    let mut tx = s.db.begin().await?;
    sqlx::query("INSERT INTO za_login_attempts (key, fail_count, updated_at) VALUES ($1, 0, now()) ON CONFLICT (key) DO NOTHING")
        .bind(key)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        "SELECT fail_count, locked_until, updated_at FROM za_login_attempts WHERE key = $1 FOR UPDATE",
    )
    .bind(key)
    .fetch_one(&mut *tx)
    .await?;
    let mut fail: i32 = row.try_get("fail_count")?;
    let mut locked: Option<DateTime<Utc>> = row.try_get("locked_until")?;
    let updated: Option<DateTime<Utc>> = row.try_get("updated_at")?;
    let now = Utc::now();
    if should_reset(locked, updated, now, s.cfg.login_attempt_window_seconds) {
        fail = 0;
        locked = None;
    }
    fail += 1;
    if fail as i64 >= s.cfg.login_max_failures {
        locked = Some(now + Duration::seconds(s.cfg.login_lockout_seconds));
    }
    sqlx::query("UPDATE za_login_attempts SET fail_count=$2, locked_until=$3, updated_at=$4 WHERE key=$1")
        .bind(key)
        .bind(fail)
        .bind(locked)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Distinct username|ip rows with a recent failure from this IP (login-spike signal).
/// `LIKE '%|<ip>'` is unescaped, exactly as in Python.
pub async fn distinct_username_failures(s: &S, ip: &str, window_seconds: i64) -> Res<i64> {
    let cutoff = Utc::now() - Duration::seconds(window_seconds);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM za_login_attempts WHERE key LIKE $1 AND updated_at >= $2",
    )
    .bind(format!("%|{ip}"))
    .bind(cutoff)
    .fetch_one(&s.db)
    .await?;
    Ok(n)
}

/// One entry per username that is currently locked (aggregate_lockouts).
pub fn aggregate_lockouts(rows: &[(String, i32, DateTime<Utc>)], now: DateTime<Utc>) -> Vec<Value> {
    struct E {
        username: String,
        locked_until: DateTime<Utc>,
        remaining: i64,
        ips: Vec<String>,
        fail_count: i32,
    }
    let mut out: Vec<E> = Vec::new();
    for (key, fc, lu) in rows {
        if *lu <= now {
            continue;
        }
        let (username, ip) = match key.rfind('|') {
            Some(i) => (key[..i].to_string(), key[i + 1..].to_string()),
            None => (String::new(), key.clone()),
        };
        let idx = match out.iter().position(|e| e.username == username) {
            Some(i) => i,
            None => {
                out.push(E {
                    username,
                    locked_until: *lu,
                    remaining: 0,
                    ips: vec![],
                    fail_count: 0,
                });
                out.len() - 1
            }
        };
        let e = &mut out[idx];
        e.remaining = e.remaining.max((*lu - now).num_seconds());
        e.locked_until = e.locked_until.max(*lu);
        e.fail_count = e.fail_count.max(*fc);
        if !ip.is_empty() && !e.ips.contains(&ip) {
            e.ips.push(ip);
        }
    }
    out.sort_by(|a, b| a.username.cmp(&b.username));
    out.into_iter()
        .map(|e| {
            json!({"username": e.username, "locked_until": crate::util::isoformat(e.locked_until),
                   "remaining_seconds": e.remaining, "ips": e.ips, "fail_count": e.fail_count})
        })
        .collect()
}

pub async fn list_locked(s: &S) -> Res<Vec<Value>> {
    let now = Utc::now();
    let rows = sqlx::query(
        "SELECT key, fail_count, locked_until FROM za_login_attempts WHERE locked_until IS NOT NULL AND locked_until > $1",
    )
    .bind(now)
    .fetch_all(&s.db)
    .await?;
    let mut v = Vec::new();
    for r in rows {
        v.push((
            r.try_get::<String, _>("key")?,
            r.try_get::<i32, _>("fail_count")?,
            r.try_get::<DateTime<Utc>, _>("locked_until")?,
        ));
    }
    Ok(aggregate_lockouts(&v, now))
}

pub fn username_prefix(username: &str) -> String {
    format!("{}|", username.to_lowercase())
}

/// Delete every IP row of `username`; `startswith(autoescape=True)` => ESCAPE '/'.
pub async fn clear_username(s: &S, username: &str) -> Res<u64> {
    let p = username_prefix(username)
        .replace('/', "//")
        .replace('%', "/%")
        .replace('_', "/_");
    let r = sqlx::query("DELETE FROM za_login_attempts WHERE key LIKE $1 || '%' ESCAPE '/'")
        .bind(p)
        .execute(&s.db)
        .await?;
    Ok(r.rows_affected())
}

pub async fn clear(s: &S, key: &str) -> Res<()> {
    sqlx::query("DELETE FROM za_login_attempts WHERE key = $1")
        .bind(key)
        .execute(&s.db)
        .await?;
    Ok(())
}
