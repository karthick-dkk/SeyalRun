//! Patch rollout engine (app/rollout_engine.py): the shared helpers the API and the change
//! requests use, and the background loop that advances rollouts and package operations.
//!
//! Contract used by other modules (keep these signatures): LIVE_ROLLOUT, now, lock, add_event,
//! approved_without_second_admin, approval_note, approval_of, config_of, op_action, go_sql,
//! finish_host, close_rollout, spawn.

#![allow(dead_code)]

use crate::db::{row_map, Dbx};
use crate::fapi::Res;
use crate::state::S;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub const LIVE_ROLLOUT: [&str; 4] = ["approved", "running", "paused", "halted"];
/// libs.adminapproval.NOT_REQUIRED (same text as crate sr-adminapproval).
pub const NOT_REQUIRED: &str = "not required (requested by an admin)";

/// `datetime.now(UTC)`: microsecond precision, like Python's datetime.
pub fn now() -> DateTime<Utc> {
    let t = crate::state::now_utc();
    DateTime::<Utc>::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t)
}

/// One writer per rollout / rollout-host key (Python: a dict of asyncio.Lock). Single process.
pub async fn lock(key: &str) -> tokio::sync::OwnedMutexGuard<()> {
    static L: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let m = {
        let mut g = L.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        g.entry(key.to_string()).or_default().clone()
    };
    m.lock_owned().await
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `add_event(session, rollout_id, event, host_id=, by=, detail=)`: by[:200], detail[:4000].
pub async fn add_event(conn: &mut PgConnection, rollout_id: &str, event: &str, host_id: Option<&str>, by: &str, detail: &str) -> Res<()> {
    sqlx::query("INSERT INTO posture_rollout_events (rollout_id, host_id, at, event, \"by\", detail) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(rollout_id)
        .bind(host_id)
        .bind(now())
        .bind(event)
        .bind(clip(by, 200))
        .bind(clip(detail, 4000))
        .execute(conn)
        .await
        .db()?;
    Ok(())
}

fn st(r: &Map<String, Value>, k: &str) -> String {
    crate::db::s(r, k)
}

pub fn approved_without_second_admin(r: &Map<String, Value>) -> bool {
    let a = st(r, "approved_by");
    !a.is_empty() && a == st(r, "created_by")
}

/// How the rollout was approved, for the API and the evidence export.
pub fn approval_note(r: &Map<String, Value>) -> String {
    if approved_without_second_admin(r) {
        return NOT_REQUIRED.to_string();
    }
    let cid = r.get("plan").and_then(|p| p.get("change_id")).cloned().unwrap_or(Value::Null);
    if crate::pyval::truthy(&cid) && st(r, "status") != "pending_approval" {
        return format!("approved through change request #{}", crate::pyval::py_str(&cid));
    }
    if st(r, "approved_by").is_empty() { String::new() } else { "approved by a second admin".into() }
}

pub fn approval_of(r: &Map<String, Value>) -> Option<Value> {
    if st(r, "approved_by").is_empty() || approved_without_second_admin(r) {
        return None;
    }
    Some(json!({"reference": format!("rollout:{}", st(r, "id")), "approved_by": st(r, "approved_by"),
                "accountable_user_ids": r.get("accountable_ids").cloned().filter(|v| v.is_array()).unwrap_or(json!([]))}))
}

/// The frozen config with the defaults of keys added after the plan was made.
pub fn config_of(r: &Map<String, Value>) -> Map<String, Value> {
    let cfg = r.get("plan").and_then(|p| p.get("config")).and_then(|c| c.as_object()).cloned().unwrap_or_default();
    crate::rollout_core::effective_config(&cfg)
}

/// automation-service action for a host operation: reboots have their own executor.
pub fn op_action(op: &str) -> &'static str {
    if op == "reboot" { "host_reboot" } else { "package_ops" }
}

/// `go(rh, step)` as SQL: step and step_started_at.
pub async fn go_sql(conn: &mut PgConnection, rh_id: &str, step: &str) -> Res<()> {
    sqlx::query("UPDATE posture_rollout_hosts SET step=$1, step_started_at=$2 WHERE id=$3")
        .bind(step).bind(now()).bind(rh_id).execute(conn).await.db()?;
    Ok(())
}

/// `finish_host(session, r, rh, status, error)`: written straight away; `r_status` is the rollout's status.
pub async fn finish_host(conn: &mut PgConnection, rollout_id: &str, r_status: &str, rh: &Map<String, Value>, status: &str, error: &str) -> Res<()> {
    let held = crate::db::b(rh, "drained") || rh.get("maintenance_id").map(crate::pyval::truthy).unwrap_or(false);
    let release = !(held || (status == "failed" && LIVE_ROLLOUT.contains(&r_status)));
    let rh_id = st(rh, "id");
    let mut sql = String::from("UPDATE posture_rollout_hosts SET status=$1, finished_at=$2");
    if !error.is_empty() {
        sql.push_str(", error=$4");
    }
    if release {
        sql.push_str(", active_host_id=NULL");
    }
    sql.push_str(" WHERE id=$3");
    let mut q = sqlx::query(&sql).bind(status).bind(now()).bind(&rh_id);
    if !error.is_empty() {
        q = q.bind(clip(error, 4000));
    }
    q.execute(&mut *conn).await.db()?;
    add_event(conn, rollout_id, &format!("host_{status}"), rh.get("host_id").and_then(|v| v.as_str()), "", error).await
}

/// Terminal. Hosts that are still drained or in maintenance keep their claim. The caller commits
/// (pass a transaction's connection to keep it atomic with other writes).
pub async fn close_rollout(conn: &mut PgConnection, rollout_id: &str, status: &str, reason: &str) -> Res<()> {
    sqlx::query("UPDATE posture_rollouts SET status=$1, status_reason=$2, finished_at=$3, waiting='' WHERE id=$4")
        .bind(status).bind(clip(reason, 2000)).bind(now()).bind(rollout_id).execute(&mut *conn).await.db()?;
    let hosts = sqlx::query("SELECT * FROM posture_rollout_hosts WHERE rollout_id=$1").bind(rollout_id).fetch_all(&mut *conn).await.db()?;
    for h in hosts.iter().map(row_map) {
        let hs = st(&h, "status");
        if hs == "pending" {
            finish_host(conn, rollout_id, status, &h, "cancelled", "").await?;
        } else if hs == "failed" && !crate::db::b(&h, "drained") && !h.get("maintenance_id").map(crate::pyval::truthy).unwrap_or(false) {
            sqlx::query("UPDATE posture_rollout_hosts SET active_host_id=NULL WHERE id=$1").bind(st(&h, "id")).execute(&mut *conn).await.db()?;
        }
    }
    add_event(conn, rollout_id, status, None, "", reason).await
}

#[path = "roll_engine.rs"]
mod roll_engine;
#[path = "roll_apptime.rs"]
pub mod roll_apptime;

/// Start the background loop (rollouts and package operations): `rollout_engine.loop()`.
pub fn spawn(s: &S) {
    roll_engine::spawn(s.clone());
}
