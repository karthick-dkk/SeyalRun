//! app/audit.py: the single writer of the tamper-evident audit chain (za_audit_logs).
//! entry_hash = H(seq, prev_hash, payload); appends are serialised with the same Postgres
//! advisory lock key as Python (0x5359414C) so Python and Rust writers never fork the chain.

use crate::{fapi::Res, util, S};
use chrono::{DateTime, SecondsFormat, Timelike, Utc};
use serde_json::{json, Map, Value};
use sqlx::{Postgres, Row, Transaction};

const PG_LOCK_KEY: i64 = 0x5359414C;

#[derive(Default, Clone)]
pub struct Entry<'a> {
    /// None stores NULL (Python `user_id=None`); Some("") stores the empty string.
    pub user_id: Option<&'a str>,
    pub username: &'a str,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub details: Option<Value>,
    pub ip_address: &'a str,
    pub session_id: Option<&'a str>,
    pub result: Option<&'a str>,
}

/// The exact field set bound into the hash (`audit_payload`).
pub fn audit_payload(e: &Entry, created_at: DateTime<Utc>) -> Value {
    let created = created_at.with_nanosecond(0).unwrap_or(created_at);
    let mut m = Map::new();
    m.insert("user_id".into(), json!(e.user_id.unwrap_or("")));
    m.insert("username".into(), json!(e.username));
    m.insert("action".into(), json!(e.action));
    m.insert("resource_type".into(), json!(e.resource_type));
    m.insert("resource_id".into(), json!(e.resource_id));
    m.insert(
        "details".into(),
        match &e.details {
            Some(Value::Object(o)) if !o.is_empty() => Value::Object(o.clone()),
            Some(v) if crate::pyval::truthy(v) => v.clone(),
            _ => json!({}),
        },
    );
    m.insert("ip_address".into(), json!(e.ip_address));
    m.insert("created_at".into(), json!(util::isoformat(created)));
    if let Some(sid) = e.session_id {
        m.insert("session_id".into(), json!(sid));
    }
    if let Some(r) = e.result {
        m.insert("result".into(), json!(r));
    }
    Value::Object(m)
}

/// Append inside an open transaction (Python commits the caller's pending changes with it).
pub async fn log_action_tx(tx: &mut Transaction<'_, Postgres>, e: &Entry<'_>) -> Res<()> {
    let created = Utc::now();
    let payload = audit_payload(e, created);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(PG_LOCK_KEY)
        .execute(&mut **tx)
        .await?;
    let last = sqlx::query(
        "SELECT seq, entry_hash FROM za_audit_logs WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?;
    let (prev_seq, prev_hash) = match last {
        Some(r) => {
            let seq: Option<i64> = r.try_get("seq")?;
            let h: Option<String> = r.try_get("entry_hash")?;
            (
                seq.unwrap_or(0),
                h.filter(|h| !h.is_empty())
                    .unwrap_or_else(|| sr_audithash::GENESIS.to_string()),
            )
        }
        None => (0, sr_audithash::GENESIS.to_string()),
    };
    let seq = prev_seq + 1;
    let entry_hash = sr_audithash::compute_entry_hash(seq, &prev_hash, &payload);
    let details = payload["details"].clone();
    sqlx::query(
        "INSERT INTO za_audit_logs (id, user_id, username, action, resource_type, resource_id, details, ip_address, created_at, seq, prev_hash, entry_hash, session_id, result) \
         VALUES ($1,$2,$3,$4,$5,$6,$7::text::json,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(util::new_id())
    .bind(e.user_id)
    .bind(e.username)
    .bind(e.action)
    .bind(e.resource_type)
    .bind(e.resource_id)
    .bind(util::json_text(&details))
    .bind(e.ip_address)
    .bind(created)
    .bind(seq)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .bind(e.session_id)
    .bind(e.result)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn log_action(s: &S, e: &Entry<'_>) -> Res<()> {
    let mut tx = s.db.begin().await?;
    log_action_tx(&mut tx, e).await?;
    tx.commit().await?;
    tracing::info!(target: "seyalrun.audit", "{} {}", e.action, e.resource_type);
    Ok(())
}

#[allow(dead_code)]
fn _fmt(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}
