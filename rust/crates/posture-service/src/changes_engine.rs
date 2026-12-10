//! Timed change-request work, once a minute (app/changes_engine.py): the 30-minute reminder to
//! the raiser, an L3 review nobody answered (counts as no objection), and following a linked
//! patch rollout (rollout running -> CR started; finished -> CR completed or failed).

#![allow(dead_code)]

use crate::changes_core as core;
use crate::changes_core::model::{self, PyDt, Row};
use crate::db::{row_map, Dbx};
use crate::fapi::Res;
use crate::pystr::clip;
use crate::pyval::truthy;
use crate::state::{AppState, S};
use serde_json::{json, Value};
use sqlx::PgConnection;

const TICK_SECONDS: u64 = 60;

async fn refresh_zone(s: &AppState) {
    if core::apptime::stale(300.0) {
        let v = core::platform_settings(s).await;
        let z = v.get("default_timezone").and_then(|x| x.as_str()).map(String::from);
        core::apptime::set_zone(z.as_deref());
    }
}

async fn remind(s: &AppState, conn: &mut PgConnection, cr: &mut Row) -> Res<()> {
    cr.set_dt("reminded_at", Some(PyDt::now()));
    let start = core::apptime::fmt(cr.dt("planned_start").map(|d| d.utc).as_ref(), "%H:%M");
    let base = core::app_url(s).await;
    let id = cr.i("id");
    let links = if base.is_empty() {
        vec![]
    } else {
        vec![
            ("Open CR".to_string(), format!("{base}/#/changes/{id}"), "primary".to_string()),
            ("Postpone".to_string(), format!("{base}/#/changes/{id}?postpone=1"), "plain".to_string()),
        ]
    };
    core::add_event(conn, id, "reminder_sent", "SeyalRun", &format!("30 min before start ({start})"), None).await?;
    core::send(s, conn, cr, "reminder", core::Mail {
        base: Some(base),
        links,
        status_line: format!("Reminder: your change starts in 30 min ({start})."),
        footer: "Need to move it? Use Postpone on the CR; the approvers are asked again for the new time.".into(),
        ..Default::default()
    })
    .await
}

async fn rollout_rows(conn: &mut PgConnection, rollout_id: &str) -> Res<Vec<Value>> {
    let rs = sqlx::query("SELECT * FROM posture_rollout_hosts WHERE rollout_id=$1 ORDER BY wave, hostname")
        .bind(rollout_id)
        .fetch_all(conn)
        .await
        .db()?;
    Ok(rs
        .iter()
        .map(|r| {
            let h = row_map(r);
            let host = h.get("hostname").filter(|v| truthy(v)).or_else(|| h.get("host_id")).cloned().unwrap_or(Value::Null);
            json!({"host": host, "status": h.get("status").cloned().unwrap_or(Value::Null), "detail": clip(&crate::db::s(&h, "error"), 300)})
        })
        .collect())
}

async fn follow_rollout(s: &AppState, conn: &mut PgConnection, cr: &mut Row) -> Res<()> {
    let rid = cr.s("linked_rollout_id");
    let Some(r) = sqlx::query("SELECT * FROM posture_rollouts WHERE id=$1").bind(&rid).fetch_optional(&mut *conn).await.db()? else {
        return Ok(());
    };
    let r = row_map(&r);
    let rst = crate::db::s(&r, "status");
    let reason = crate::db::s(&r, "status_reason");
    if cr.s("status") == "scheduled" && ["running", "paused", "halted", "completed"].contains(&rst.as_str()) {
        core::start(s, conn, cr, "SeyalRun").await?;
    }
    if cr.s("status") != "in_progress" {
        return Ok(());
    }
    if rst == "completed" {
        let rows = rollout_rows(conn, &rid).await?;
        core::complete(s, conn, cr, "SeyalRun", "success", &reason, rows).await?;
    } else if rst == "cancelled" || rst == "rejected" {
        let rows = rollout_rows(conn, &rid).await?;
        core::complete(s, conn, cr, "SeyalRun", "failed", &format!("rollout {rst}: {reason}"), rows).await?;
    } else if rst == "halted" && !cr.get("result").get("halt_noted").is_some_and(truthy) {
        let mut res = match cr.get("result") {
            Value::Object(o) => o.clone(),
            _ => Default::default(),
        };
        res.insert("halt_noted".into(), json!(true));
        cr.set("result", Value::Object(res));
        core::post_update(s, conn, cr, "SeyalRun", "bad", &format!("Rollout halted: {reason}"), &[]).await?;
    }
    Ok(())
}

async fn one(s: &AppState, cid: i64, at: &PyDt) -> Res<()> {
    let mut tx = s.db.begin().await.db()?;
    let Some(mut cr) = model::load(&mut tx, "posture_change_requests", model::CR_COLS, &json!(cid), true, true).await? else {
        return Ok(());
    };
    if !core::LIVE.contains(&cr.s("status").as_str()) {
        return Ok(());
    }
    let start = cr.dt("planned_start");
    if let Some(st) = start {
        let remind_from = st.utc - chrono::Duration::minutes(30);
        if cr.s("status") == "scheduled" && cr.get("reminded_at").is_null() && remind_from <= at.utc && at.utc < st.utc {
            remind(s, &mut tx, &mut cr).await?;
        }
    }
    if cr.s("status") == "review" && cr.dt("review_until").is_some_and(|d| d.utc <= at.utc) {
        core::burn_links(&mut tx, cid, Some(core::CONSULT_STEP), None).await?;
        core::add_event(&mut tx, cid, "no_objection", "SeyalRun", "no L3 answer in time: counts as no objection", None).await?;
        core::ask_step(s, &mut tx, &mut cr, 0).await?;
    }
    if truthy(cr.get("linked_rollout_id")) {
        follow_rollout(s, &mut tx, &mut cr).await?;
    }
    cr.flush(&mut tx).await?;
    tx.commit().await.db()?;
    Ok(())
}

pub async fn tick(s: &AppState) -> Res<()> {
    if !crate::clients::module_enabled(s, "changes").await {
        return Ok(());
    }
    refresh_zone(s).await;
    let at = PyDt::now();
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM posture_change_requests WHERE status = ANY($1)")
        .bind(core::LIVE.to_vec())
        .fetch_all(&s.db)
        .await
        .db()?;
    for cid in ids {
        if one(s, cid, &at).await.is_err() {
            tracing::error!(target: "app.changes_engine", "change request {cid} tick failed");
        }
    }
    Ok(())
}

pub fn spawn(s: &S) {
    let s = s.clone();
    tokio::spawn(async move {
        loop {
            if tick(&s).await.is_err() {
                tracing::error!(target: "app.changes_engine", "change request tick failed");
            }
            tokio::time::sleep(std::time::Duration::from_secs(TICK_SECONDS)).await;
        }
    });
}
