//! The two tables terminal-service owns (Alembic creates them; this crate never alters them).

use chrono::{DateTime, Timelike, Utc};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Row};

#[derive(Clone, Debug)]
pub struct Sess {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub host_id: String,
    pub host_name: String,
    pub credential_id: String,
    pub gateway_id: Option<String>,
    pub status: String,
    pub client_ip: String,
    pub started_at: Option<DateTime<Utc>>,
    pub ended_at: Option<DateTime<Utc>>,
    pub error_message: String,
    pub elevation_used: bool,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub reviewed_by: Option<String>,
}

const COLS: &str = "id, user_id, username, host_id, host_name, credential_id, gateway_id, status, client_ip, started_at, ended_at, error_message, elevation_used, reviewed_at, reviewed_by";

fn row(r: &PgRow) -> Sess {
    Sess {
        id: r.get("id"),
        user_id: r.get("user_id"),
        username: r.get("username"),
        host_id: r.get("host_id"),
        host_name: r.get("host_name"),
        credential_id: r.get("credential_id"),
        gateway_id: r.get("gateway_id"),
        status: r.get("status"),
        client_ip: r.get("client_ip"),
        started_at: r.get("started_at"),
        ended_at: r.get("ended_at"),
        error_message: r.get("error_message"),
        elevation_used: r.get("elevation_used"),
        reviewed_at: r.get("reviewed_at"),
        reviewed_by: r.get("reviewed_by"),
    }
}

/// `datetime.isoformat()` for a UTC datetime.
pub fn iso(dt: &DateTime<Utc>) -> String {
    let base = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
    let us = dt.nanosecond() / 1000;
    if us == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{us:06}+00:00")
    }
}

/// pydantic v2's JSON for an aware UTC datetime: the same, with `Z`.
pub fn pyd(dt: &DateTime<Utc>) -> String {
    let s = iso(dt);
    format!("{}Z", s.trim_end_matches("+00:00"))
}

impl Sess {
    /// `SessionOut` (pydantic) with `ws_path`.
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "user_id": self.user_id, "username": self.username,
            "host_id": self.host_id, "host_name": self.host_name,
            "credential_id": self.credential_id, "gateway_id": self.gateway_id,
            "status": self.status, "client_ip": self.client_ip,
            "started_at": self.started_at.as_ref().map(pyd),
            "ended_at": self.ended_at.as_ref().map(pyd),
            "ws_path": format!("/ws/ssh/{}", self.id),
            "elevation_used": self.elevation_used,
            "reviewed_at": self.reviewed_at.as_ref().map(pyd),
            "reviewed_by": self.reviewed_by,
        })
    }

    /// `api.internal.session_info`: what recording-service stores and serves.
    pub fn info(&self) -> Value {
        json!({
            "id": self.id, "user_id": self.user_id, "username": self.username,
            "host_id": self.host_id, "host_name": self.host_name, "status": self.status,
            "started_at": self.started_at.as_ref().map(iso),
            "ended_at": self.ended_at.as_ref().map(iso),
        })
    }
}

pub async fn get(db: &PgPool, id: &str) -> Result<Option<Sess>, sqlx::Error> {
    let r = sqlx::query(&format!("SELECT {COLS} FROM za_ssh_sessions WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(r.as_ref().map(row))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert(
    db: &PgPool,
    user_id: &str,
    username: &str,
    host_id: &str,
    host_name: &str,
    credential_id: &str,
    gateway_id: Option<&str>,
    client_ip: &str,
    elevation_used: bool,
) -> Result<Sess, sqlx::Error> {
    let r = sqlx::query(&format!(
        "INSERT INTO za_ssh_sessions (id, user_id, username, host_id, host_name, credential_id, gateway_id, status, client_ip, error_message, elevation_used)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, '', $9) RETURNING {COLS}"
    ))
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(username)
    .bind(host_id)
    .bind(host_name)
    .bind(credential_id)
    .bind(gateway_id)
    .bind(client_ip)
    .bind(elevation_used)
    .fetch_one(db)
    .await?;
    Ok(row(&r))
}

/// The newest session of this user on this host (kiosk reuse).
pub async fn latest_for(
    db: &PgPool,
    user_id: &str,
    host_id: &str,
) -> Result<Option<Sess>, sqlx::Error> {
    let r = sqlx::query(&format!(
        "SELECT {COLS} FROM za_ssh_sessions WHERE user_id = $1 AND host_id = $2 ORDER BY started_at DESC LIMIT 1"
    ))
    .bind(user_id)
    .bind(host_id)
    .fetch_optional(db)
    .await?;
    Ok(r.as_ref().map(row))
}

pub async fn reopen(
    db: &PgPool,
    id: &str,
    credential_id: &str,
    gateway_id: Option<&str>,
    client_ip: &str,
) -> Result<Sess, sqlx::Error> {
    let r = sqlx::query(&format!(
        "UPDATE za_ssh_sessions SET credential_id = $2, gateway_id = $3, client_ip = $4, status = 'pending', ended_at = NULL WHERE id = $1 RETURNING {COLS}"
    ))
    .bind(id)
    .bind(credential_id)
    .bind(gateway_id)
    .bind(client_ip)
    .fetch_one(db)
    .await?;
    Ok(row(&r))
}

pub async fn list(
    db: &PgPool,
    user_id: Option<&str>,
    host_id: Option<&str>,
    status: Option<&str>,
) -> Result<Vec<Sess>, sqlx::Error> {
    let mut sql = format!("SELECT {COLS} FROM za_ssh_sessions WHERE TRUE");
    let mut n = 0;
    for (present, col) in [(user_id, "user_id"), (host_id, "host_id"), (status, "status")] {
        if present.is_some() {
            n += 1;
            sql.push_str(&format!(" AND {col} = ${n}"));
        }
    }
    sql.push_str(" ORDER BY started_at DESC");
    let mut q = sqlx::query(&sql);
    for v in [user_id, host_id, status].into_iter().flatten() {
        q = q.bind(v);
    }
    Ok(q.fetch_all(db).await?.iter().map(row).collect())
}

pub async fn commands(db: &PgPool, session_id: &str) -> Result<Vec<Value>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, command_text, action, executed_at FROM za_session_commands WHERE session_id = $1 ORDER BY executed_at ASC",
    )
    .bind(session_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let at: Option<DateTime<Utc>> = r.get("executed_at");
            json!({
                "id": r.get::<String, _>("id"),
                "command_text": r.get::<String, _>("command_text"),
                "action": r.get::<String, _>("action"),
                "executed_at": at.as_ref().map(iso),
            })
        })
        .collect())
}

pub async fn terminate(db: &PgPool, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE za_ssh_sessions SET status = 'terminated', ended_at = $2 WHERE id = $1")
        .bind(id)
        .bind(Utc::now())
        .execute(db)
        .await?;
    Ok(())
}

pub async fn live_of_user(db: &PgPool, user_id: &str) -> Result<Vec<Sess>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLS} FROM za_ssh_sessions WHERE user_id = $1 AND status IN ('active', 'pending')"
    ))
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows.iter().map(row).collect())
}

/// Rows by id, ordered by id (the live sessions terminate-by-user ended whose row was not
/// active/pending).
pub async fn by_ids(db: &PgPool, ids: &[String]) -> Result<Vec<Sess>, sqlx::Error> {
    let rows = sqlx::query(&format!("SELECT {COLS} FROM za_ssh_sessions WHERE id = ANY($1) ORDER BY id"))
        .bind(ids)
        .fetch_all(db)
        .await?;
    Ok(rows.iter().map(row).collect())
}

pub async fn terminate_many(db: &PgPool, ids: &[String]) -> Result<(), sqlx::Error> {
    let now = Utc::now();
    let mut tx = db.begin().await?;
    for id in ids {
        sqlx::query("UPDATE za_ssh_sessions SET status = 'terminated', ended_at = $2 WHERE id = $1")
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// Handler start: pending -> active, but only from a state a session may start in. A terminate
/// that landed during the connect has made the row "terminated", and that must stand: `false`
/// when no row matched.
pub async fn activate(db: &PgPool, id: &str) -> Result<bool, sqlx::Error> {
    let r = sqlx::query("UPDATE za_ssh_sessions SET status = 'active' WHERE id = $1 AND status IN ('pending', 'active')")
        .bind(id)
        .execute(db)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Write back what the handler holds (the ORM flushes every attribute the handler changed).
pub async fn save_end(
    db: &PgPool,
    id: &str,
    status: &str,
    ended_at: Option<DateTime<Utc>>,
    error_message: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE za_ssh_sessions SET status = $2, ended_at = $3, error_message = COALESCE($4, error_message) WHERE id = $1")
        .bind(id)
        .bind(status)
        .bind(ended_at)
        .bind(error_message)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn reap_pending(db: &PgPool, older_than_secs: i64) -> Result<u64, sqlx::Error> {
    let now = Utc::now();
    let cutoff = now - chrono::Duration::seconds(older_than_secs);
    let r = sqlx::query(
        "UPDATE za_ssh_sessions SET status = 'closed', ended_at = $1, error_message = 'abandoned — never connected' WHERE status = 'pending' AND started_at < $2",
    )
    .bind(now)
    .bind(cutoff)
    .execute(db)
    .await?;
    Ok(r.rows_affected())
}

pub async fn add_command(
    db: &PgPool,
    session_id: &str,
    command: &str,
    filter_id: Option<&str>,
    action: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO za_session_commands (id, session_id, command_text, matched_filter_id, action) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(session_id)
    .bind(command)
    .bind(filter_id)
    .bind(action)
    .execute(db)
    .await?;
    Ok(())
}
