//! Host facts collection (app/collector.py): request facts runs from automation-service, then
//! poll them and ingest the parsed output.

use crate::clients;
use crate::db::{self, Dbx};
use crate::facts;
use crate::fapi::Res;
use crate::pystr::clip;
use crate::state::{now_utc, S};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

const DONE: [&str; 6] = ["success", "failed", "error", "cancelled", "rejected", "timeout"];
pub fn state_for(status: Option<&str>) -> &'static str {
    match status {
        Some("pending") => "queued",
        Some("running") => "running",
        Some("pending_approval") => "awaiting_approval",
        _ => "queued",
    }
}

fn vstr(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(String::from)
}

/// `request_collection`: hosts are inventory host dicts (already visibility/OS filtered).
pub async fn request_collection(s: &S, hosts: &[Value], user_id: &str, approval: Option<&Value>) -> Res<Vec<Value>> {
    if hosts.is_empty() {
        return Ok(vec![]);
    }
    let ids: Vec<String> = hosts.iter().map(|h| vstr(h, "id").unwrap_or_default()).collect();
    let runs = clients::request_facts_runs(s, &ids, user_id, approval).await?;
    let now = now_utc();
    for run in &runs {
        let hid = vstr(run, "host_id").ok_or(crate::fapi::Fail::Unhandled)?;
        let run_id = vstr(run, "run_id").ok_or(crate::fapi::Fail::Unhandled)?;
        let state = state_for(run.get("status").and_then(|x| x.as_str()));
        let exists = sqlx::query("SELECT 1 FROM posture_hosts WHERE host_id=$1").bind(&hid).fetch_optional(&s.db).await.db()?;
        if exists.is_none() {
            let inv = hosts.iter().find(|h| vstr(h, "id").as_deref() == Some(&hid));
            let name = inv.and_then(|h| h.get("name")).and_then(|n| n.as_str()).unwrap_or("");
            let os = clients::os_family(inv.and_then(|h| h.get("os_type")).and_then(|n| n.as_str()));
            sqlx::query(
                "INSERT INTO posture_hosts (host_id, hostname, os_family, distro, distro_id, distro_family, distro_version, kernel, arch, \
                 pkg_manager, packages_installed, pending_updates, security_updates, reboot_method, warnings, last_result, collect_state, \
                 last_job_run_id, last_requested_at, last_requested_by, updated_at) \
                 VALUES ($1,$2,$3,'','','','','','','',0,0,0,'','[]'::json,'',$4,$5,$6,$7,$6)",
            )
            .bind(&hid)
            .bind(clip(name, 255))
            .bind(os)
            .bind(state)
            .bind(&run_id)
            .bind(now)
            .bind(user_id)
            .execute(&s.db)
            .await
            .db()?;
        } else {
            sqlx::query(
                "UPDATE posture_hosts SET last_job_run_id=$2, collect_state=$3, last_requested_at=$4, last_requested_by=$5, updated_at=$4 WHERE host_id=$1",
            )
            .bind(&hid)
            .bind(&run_id)
            .bind(state)
            .bind(now)
            .bind(user_id)
            .execute(&s.db)
            .await
            .db()?;
        }
    }
    Ok(runs)
}

/// `ingest`: fold one finished facts run into posture_hosts (+ package tables).
pub async fn ingest(s: &S, host_id: &str, run_id: &str, run: &Value) -> Res<()> {
    let lines: Vec<String> = match run.get("output_lines") {
        Some(Value::Array(a)) => a.iter().map(crate::pyval::py_str).collect(),
        _ => vec![],
    };
    let status = run.get("status").and_then(|x| x.as_str()).map(String::from);
    let mut parsed: Option<Value> = None;
    let mut error: Option<String> = None;
    match facts::extract_payload(&lines) {
        Ok(t) => parsed = Some(facts::parse_facts(&t)),
        Err(e) => {
            error = Some(match status.as_deref() {
                Some("success") => e,
                Some(st @ ("rejected" | "cancelled")) => format!("facts run {st}"),
                _ => facts::last_error_line(&lines),
            })
        }
    }
    let row = sqlx::query("SELECT last_job_run_id, hostname FROM posture_hosts WHERE host_id=$1").bind(host_id).fetch_optional(&s.db).await.db()?;
    let Some(row) = row else { return Ok(()) };
    if row.get::<Option<String>, _>("last_job_run_id").as_deref() != Some(run_id) {
        return Ok(()); // superseded by a newer request
    }
    let old_hostname: String = row.get("hostname");
    let now = now_utc();
    match &parsed {
        None => {
            sqlx::query("UPDATE posture_hosts SET collect_state='idle', last_result='failed', last_error=$2, updated_at=$3 WHERE host_id=$1")
                .bind(host_id)
                .bind(clip(error.as_deref().filter(|e| !e.is_empty()).unwrap_or("facts collection failed"), 2000))
                .bind(now)
                .execute(&s.db)
                .await
                .db()?;
        }
        Some(p) => {
            let g = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let installed = p["installed"].as_array().cloned().unwrap_or_default();
            let pending = p["pending"].as_array().cloned().unwrap_or_default();
            let ws: Vec<Value> = p["warnings"].as_array().cloned().unwrap_or_default();
            let (unk, rest): (Vec<Value>, Vec<Value>) = ws.into_iter().partition(|w| crate::pyval::py_str(w).contains(facts::UPDATES_UNKNOWN));
            let warnings: Vec<Value> = unk.into_iter().chain(rest).take(20).collect();
            let hostname = clip(&g("hostname"), 255);
            let hostname = if hostname.is_empty() { old_hostname } else { hostname };
            let mut tx = s.db.begin().await.db()?;
            sqlx::query(
                "UPDATE posture_hosts SET collect_state='idle', hostname=$2, os_family='linux', distro=$3, distro_id=$4, distro_family=$5, \
                 distro_version=$6, kernel=$7, arch=$8, pkg_manager=$9, packages_installed=$10, pending_updates=$11, security_updates=$12, \
                 reboot_required=$13, reboot_method=$14, warnings=$15::text::json, collected_at=$16, last_result='ok', last_error=NULL, updated_at=$16 WHERE host_id=$1",
            )
            .bind(host_id)
            .bind(hostname)
            .bind(clip(&g("distro"), 128))
            .bind(clip(&g("distro_id"), 64))
            .bind(clip(&g("distro_family"), 32))
            .bind(clip(&g("distro_version"), 64))
            .bind(clip(&g("kernel"), 128))
            .bind(clip(&g("arch"), 32))
            .bind(clip(&g("pkg_manager"), 16))
            .bind(installed.len() as i32)
            .bind(pending.len() as i32)
            .bind(p["security_updates"].as_i64().unwrap_or(0) as i32)
            .bind(p["reboot_required"].as_bool())
            .bind(clip(&g("reboot_method"), 64))
            .bind(crate::pyval::dumps_db(&Value::Array(warnings)))
            .bind(now)
            .execute(&mut *tx)
            .await
            .db()?;
            sqlx::query("DELETE FROM posture_installed_packages WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
            sqlx::query("DELETE FROM posture_pending_updates WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
            for chunk in installed.chunks(2000) {
                let f = |k: &str, n: usize| -> Vec<String> { chunk.iter().map(|x| clip(x.get(k).and_then(|v| v.as_str()).unwrap_or(""), n)).collect() };
                sqlx::query(
                    "INSERT INTO posture_installed_packages (host_id, name, version, arch, source, source_version) \
                     SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])",
                )
                .bind(host_id)
                .bind(f("name", 255))
                .bind(f("version", 255))
                .bind(f("arch", 32))
                .bind(f("source", 255))
                .bind(f("source_version", 255))
                .execute(&mut *tx)
                .await
                .db()?;
            }
            if !pending.is_empty() {
                let f = |k: &str, n: usize| -> Vec<String> { pending.iter().map(|x| clip(x.get(k).and_then(|v| v.as_str()).unwrap_or(""), n)).collect() };
                let sec: Vec<bool> = pending.iter().map(|x| x.get("security").and_then(|v| v.as_bool()).unwrap_or(false)).collect();
                sqlx::query(
                    "INSERT INTO posture_pending_updates (host_id, name, arch, current, available, security, source) \
                     SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::bool[], $7::text[])",
                )
                .bind(host_id)
                .bind(f("name", 255))
                .bind(f("arch", 32))
                .bind(f("current", 255))
                .bind(f("available", 255))
                .bind(sec)
                .bind(f("source", 128))
                .execute(&mut *tx)
                .await
                .db()?;
            }
            tx.commit().await.db()?;
        }
    }
    let details = match &parsed {
        Some(p) => json!({"job_run_id": run_id, "job_status": status,
            "packages": p["installed"].as_array().map(|a| a.len()).unwrap_or(0),
            "pending": p["pending"].as_array().map(|a| a.len()).unwrap_or(0),
            "security": p["security_updates"]}),
        None => json!({"job_run_id": run_id, "job_status": status, "error": clip(error.as_deref().unwrap_or(""), 300)}),
    };
    let _ = crate::audit::log_action(s, None, "posture-service", "posture.facts.ingest", "host", host_id, details, "", Some(if parsed.is_some() { "success" } else { "failure" }), false).await;
    if parsed.is_some() {
        crate::scanning::enqueue_native(s, vec![host_id.to_string()], None, "facts collection");
    }
    Ok(())
}

async fn fail(s: &S, host_id: &str, run_id: &str, reason: &str) -> Res<()> {
    sqlx::query(
        "UPDATE posture_hosts SET collect_state='idle', last_result='failed', last_error=$3, updated_at=$4 WHERE host_id=$1 AND last_job_run_id=$2",
    )
    .bind(host_id)
    .bind(run_id)
    .bind(reason)
    .bind(now_utc())
    .execute(&s.db)
    .await
    .db()?;
    Ok(())
}

/// One poll of every in-flight host. Returns how many are still in flight.
pub async fn poll_once(s: &S) -> Res<usize> {
    let rows = sqlx::query(
        "SELECT host_id, last_job_run_id, collect_state, last_requested_at FROM posture_hosts WHERE collect_state IN ('queued','running','awaiting_approval')",
    )
    .fetch_all(&s.db)
    .await
    .db()?;
    let mut remaining = 0;
    let deadline = Duration::minutes(s.cfg.posture_collect_timeout_minutes);
    for r in rows {
        let host_id: String = r.get("host_id");
        let Some(run_id): Option<String> = r.get("last_job_run_id") else { continue };
        let state: String = r.get("collect_state");
        let requested_at: Option<DateTime<Utc>> = r.get("last_requested_at");
        let run = match clients::job_run(s, &run_id).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(target: "app.collector", "poll of facts run {} failed: {}", run_id, e);
                remaining += 1;
                continue;
            }
        };
        let Some(run) = run else {
            fail(s, &host_id, &run_id, "facts job run no longer exists in automation-service").await?;
            continue;
        };
        let status = run.get("status").and_then(|x| x.as_str()).map(String::from);
        if status.as_deref().is_some_and(|st| DONE.contains(&st)) {
            ingest(s, &host_id, &run_id, &run).await?;
            continue;
        }
        let new_state = match status.as_deref() {
            Some("pending") => "queued",
            Some("running") => "running",
            Some("pending_approval") => "awaiting_approval",
            _ => state.as_str(),
        };
        let overdue = new_state != "awaiting_approval" && requested_at.is_some_and(|t| now_utc() - t > deadline);
        if overdue {
            fail(
                s,
                &host_id,
                &run_id,
                &format!("facts run still '{}' after {} min — gave up waiting", status.as_deref().map(String::from).unwrap_or_else(|| "None".into()), s.cfg.posture_collect_timeout_minutes),
            )
            .await?;
            continue;
        }
        if new_state != state {
            sqlx::query("UPDATE posture_hosts SET collect_state=$3, updated_at=$4 WHERE host_id=$1 AND last_job_run_id=$2")
                .bind(&host_id)
                .bind(&run_id)
                .bind(new_state)
                .bind(now_utc())
                .execute(&s.db)
                .await
                .db()?;
        }
        remaining += 1;
    }
    Ok(remaining)
}

/// `forget_deleted_hosts`: drop the facts and findings of hosts that were deleted from the
/// inventory (they were scanned and counted for ever). Rollouts, policy runs and change requests
/// keep naming the host: those are history.
///
/// Our ids are read BEFORE the inventory, so a host added in between is never taken for a deleted
/// one, and each candidate must also be a 404 on its own. An empty inventory removes nothing, and
/// an inventory error ends the pass.
pub async fn forget_deleted_hosts(s: &S) -> Res<Vec<String>> {
    let ours: Vec<String> =
        sqlx::query_scalar("SELECT host_id FROM posture_hosts UNION SELECT host_id FROM posture_findings UNION SELECT host_id FROM posture_benchmark_runs UNION SELECT host_id FROM posture_compliance_scans ORDER BY 1")
            .fetch_all(&s.db)
            .await
            .db()?;
    if ours.is_empty() {
        return Ok(vec![]);
    }
    let known: BTreeSet<String> = clients::inventory_hosts(s).await?.iter().filter_map(|h| vstr(h, "id")).collect();
    let mut gone = vec![];
    for host_id in missing_from(&ours, &known) {
        if clients::inventory_host(s, &host_id).await?.is_none() {
            gone.push(host_id);
        }
    }
    for host_id in &gone {
        let mut tx = s.db.begin().await.db()?;
        let name: Option<Option<String>> = sqlx::query_scalar("SELECT hostname FROM posture_hosts WHERE host_id=$1")
            .bind(host_id)
            .fetch_optional(&mut *tx)
            .await
            .db()?;
        sqlx::query("DELETE FROM posture_finding_events WHERE finding_id IN (SELECT id FROM posture_findings WHERE host_id=$1)")
            .bind(host_id)
            .execute(&mut *tx)
            .await
            .db()?;
        let removed = sqlx::query("DELETE FROM posture_findings WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?.rows_affected();
        sqlx::query("DELETE FROM posture_installed_packages WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
        sqlx::query("DELETE FROM posture_pending_updates WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
        sqlx::query("DELETE FROM posture_hosts WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
        let scans = crate::compliance::forget_host(&mut tx, host_id).await.db()?;
        sqlx::query("DELETE FROM posture_compliance_scans WHERE host_id=$1").bind(host_id).execute(&mut *tx).await.db()?;
        tx.commit().await.db()?;
        let _ = crate::audit::log_action(
            s,
            None,
            "posture-service",
            "posture.host.forget",
            "host",
            host_id,
            json!({"hostname": name.flatten().unwrap_or_default(), "findings": removed, "benchmark_runs": scans, "reason": "deleted from the inventory"}),
            "",
            Some("success"),
            false,
        )
        .await;
    }
    Ok(gone)
}

/// Our host ids the inventory does not list; none at all when it lists nothing (a wrong or
/// restored database, not a fleet deleted by hand).
fn missing_from(ours: &[String], known: &BTreeSet<String>) -> Vec<String> {
    if known.is_empty() {
        return vec![];
    }
    ours.iter().filter(|h| !known.contains(*h)).cloned().collect()
}

pub async fn poll_loop(s: S) {
    let interval = s.cfg.posture_poll_interval_seconds.max(1) as u64;
    let forget_every = StdDuration::from_secs(s.cfg.posture_forget_hosts_seconds.max(1) as u64);
    // not at once: after an upgrade the inventory may still be starting
    let mut forget_at = std::time::Instant::now() + forget_every;
    loop {
        if poll_once(&s).await.is_err() {
            tracing::error!(target: "app.collector", "facts poll iteration failed");
        } else if std::time::Instant::now() >= forget_at {
            forget_at = std::time::Instant::now() + forget_every;
            if forget_deleted_hosts(&s).await.is_err() {
                tracing::error!(target: "app.collector", "dropping the data of deleted hosts failed");
            }
        }
        tokio::time::sleep(StdDuration::from_secs(interval)).await;
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hosts_the_inventory_no_longer_lists_are_candidates() {
        let ours: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        let known = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(missing_from(&ours, &known(&["a", "c", "new"])), ["b"]);
        assert!(missing_from(&ours, &known(&["a", "b", "c"])).is_empty());
        assert!(missing_from(&ours, &known(&[])).is_empty(), "an empty inventory removes nothing");
    }
}
