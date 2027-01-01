//! CIS scans that SeyalRun runs itself (app/scan_engine.py, app/scan_result.py): on demand, and on a schedule.
//!
//! A scan is a posture_compliance_scans row first, so a restart resumes where it was: "scheduled" with a
//! not_before time, started in automation-service (the benchmark_scan executor) when it is due, polled until
//! it ends. Its result is then stored like an imported file (`compliance::store`).

use crate::benchmarks::{self, ReadErr};
use crate::db::{self, Dbx, Val};
use crate::fapi::{Fail, Res};
use crate::policy_engine::pol_db::{self, all, now, one, strs, ts};
use crate::policy_engine::Row;
use crate::policy_pure::{self as pure, PollAction};
use crate::pystr::clip;
use crate::pyval::{py_str, truthy};
use crate::state::S;
use crate::{clients, compliance, scanning};
use chrono::{DateTime, Duration, LocalResult, NaiveDate, Offset, TimeZone, Utc};
use chrono_tz::Tz;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::LazyLock;

const LIVE: &str = "('scheduled','queued','awaiting_approval','running')";
const WAITING: [&str; 3] = ["queued", "awaiting_approval", "running"];
/// A scan reads much of the host's disk, and its result is about 2 MB.
const MAX_AT_ONCE: i64 = 5;
/// Finished rows; the results themselves are in posture_benchmark_runs.
const KEEP_PER_HOST: i64 = 20;
/// The script gives up after 90 minutes, or 10 more behind another scan.
const TIMEOUT_MINUTES: i64 = 180;
pub const SCHEDULE_ID: &str = "default";
const MAX_RAW: usize = 64 * 1024 * 1024;
const MAX_PACKED: usize = 8 * 1024 * 1024;

// ── what the script printed (scan_result.py) ─────────────────────────────────

static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A\[host:[^\]]*\] ").expect("regex"));
static BEGIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\ASEYALRUN-SCAN-BEGIN v1 gz ([0-9a-f]{64}) [0-9]{1,9}\z").expect("regex"));
static ERROR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\ASEYALRUN-SCAN-ERROR [a-z_]{1,30} (.+)\z").expect("regex"));

fn clean(lines: &[Value]) -> Vec<String> {
    lines
        .iter()
        .map(|x| {
            let t = py_str(x);
            let from = PREFIX.find(&t).map_or(0, |m| m.end());
            t[from..].trim_end_matches(['\r', '\n']).to_string()
        })
        .collect()
}

/// The reason the script gave, if it gave one.
fn error_of(lines: &[Value]) -> Option<String> {
    clean(lines).iter().rev().find_map(|x| {
        let text: String = ERROR.captures(x)?[1].chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        Some(clip(&text, 600))
    })
}

/// The result file. The last complete one counts. automation-service notes a dropped connection
/// between the lines, and goes on where it stopped.
fn read(lines: &[Value]) -> Result<Vec<u8>, &'static str> {
    const NONE: &str = "the scan returned no result";
    const LARGE: &str = "the scan result is too large";
    const DAMAGED: &str = "the scan result arrived damaged";
    let clean = clean(lines);
    let end = clean.iter().rposition(|x| x == "SEYALRUN-SCAN-END").ok_or(NONE)?;
    let begin = clean[..end].iter().rposition(|x| BEGIN.is_match(x)).ok_or(NONE)?;
    let text: String = clean[begin + 1..end].iter().filter(|x| !x.starts_with("connection lost; ")).map(String::as_str).collect();
    if text.len() > MAX_PACKED * 4 / 3 + 4 {
        return Err(LARGE);
    }
    let packed = crate::serverpolicy::b64decode_strict(&text).ok_or(DAMAGED)?;
    let mut raw = vec![];
    flate2::bufread::GzDecoder::new(packed.as_slice()).take(MAX_RAW as u64 + 1).read_to_end(&mut raw).map_err(|_| DAMAGED)?;
    if raw.len() > MAX_RAW {
        return Err(LARGE);
    }
    if hex::encode(Sha256::digest(&raw)) != BEGIN.captures(&clean[begin]).expect("matched")[1] {
        return Err(DAMAGED);
    }
    Ok(raw)
}

// ── requesting ───────────────────────────────────────────────────────────────

/// Scans are requested by one caller at a time, so a host never gets two.
pub async fn lock(tx: &mut PgConnection) -> Res<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(7_430_003_i64).execute(tx).await.db()?;
    Ok(())
}

async fn linux_hosts(s: &S) -> Res<BTreeMap<String, String>> {
    let hosts = clients::inventory_hosts(s).await?;
    Ok(hosts
        .iter()
        .filter(|h| pure::eligible(h))
        .map(|h| {
            let id = py_str(&h["id"]);
            let name = h.get("name").filter(|n| truthy(n)).map(py_str).unwrap_or_else(|| id.clone());
            (id, name)
        })
        .collect())
}

/// (host id -> name) of the enabled Linux hosts that were asked for, and the ids that are none.
/// Neither hosts nor groups: every enabled Linux host.
pub async fn targets(s: &S, host_ids: &BTreeSet<String>, group_ids: &BTreeSet<String>) -> Res<(BTreeMap<String, String>, Vec<String>)> {
    let mut linux = linux_hosts(s).await?;
    if host_ids.is_empty() && group_ids.is_empty() {
        return Ok((linux, vec![]));
    }
    let mut wanted = host_ids.clone();
    if !group_ids.is_empty() {
        wanted.extend(clients::hosts_in_groups(s, group_ids).await?.into_iter().filter(|h| linux.contains_key(h)));
    }
    let unfit = wanted.iter().filter(|h| !linux.contains_key(*h)).cloned().collect();
    linux.retain(|h, _| wanted.contains(h));
    Ok((linux, unfit))
}

/// One scan per host (the new rows' ids), and the ids of hosts that already wait for one.
/// The caller holds the lock and commits.
pub async fn enqueue(
    tx: &mut PgConnection,
    hosts: &BTreeMap<String, String>,
    level: i64,
    trigger: &str,
    by: (&str, &str),
    step_seconds: i64,
) -> Res<(Vec<String>, Vec<String>)> {
    let sql = format!("SELECT DISTINCT host_id FROM posture_compliance_scans WHERE status IN {LIVE}");
    let busy: BTreeSet<String> = sqlx::query_scalar::<_, String>(&sql).fetch_all(&mut *tx).await.db()?.into_iter().collect();
    let (start, mut ids) = (now(), vec![]);
    for (host_id, name) in hosts.iter().filter(|(h, _)| !busy.contains(*h)) {
        let id = uuid::Uuid::new_v4().to_string();
        let cols = [
            ("id", Val::S(id.clone())),
            ("host_id", Val::S(host_id.clone())),
            ("hostname", Val::S(clip(name, 255))),
            ("level", Val::I(level)),
            ("trigger", Val::S(trigger.into())),
            ("status", Val::S("scheduled".into())),
            ("not_before", Val::T(start + Duration::seconds(ids.len() as i64 * step_seconds))),
            ("tries", Val::I(0)),
            ("error", Val::S(String::new())),
            ("requested_by", Val::S(by.0.into())),
            ("requested_by_name", Val::S(clip(by.1, 200))),
            ("created_at", Val::T(now())),
        ];
        pol_db::insert(tx, "posture_compliance_scans", &cols).await.db()?;
        ids.push(id);
    }
    Ok((ids, hosts.keys().filter(|h| busy.contains(*h)).cloned().collect()))
}

// ── schedule ─────────────────────────────────────────────────────────────────

pub fn zone(name: &str) -> Tz {
    if name.is_empty() {
        return Tz::UTC;
    }
    name.parse().unwrap_or_else(|_| {
        tracing::error!(target: "app.scan_engine", "POSTURE_POLICY_CHECK_TIMEZONE is invalid; the scan schedule uses UTC");
        Tz::UTC
    })
}

/// As Python's datetime(..., tzinfo=ZoneInfo): the first of two, and in a gap the offset before it.
fn at_hour(day: NaiveDate, hour: u32, tz: Tz) -> DateTime<Utc> {
    let wall = day.and_hms_opt(hour, 0, 0).expect("0..=23");
    let offset = match tz.offset_from_local_datetime(&wall) {
        LocalResult::Single(o) | LocalResult::Ambiguous(o, _) => o.fix(),
        LocalResult::None => tz.offset_from_utc_datetime(&(wall - Duration::days(1))).fix(),
    };
    DateTime::from_naive_utc_and_offset(wall - Duration::seconds(offset.local_minus_utc() as i64), Utc)
}

/// The next time the clock in `tz` shows that hour.
pub fn next_run(after: DateTime<Utc>, hour: u32, tz: Tz) -> DateTime<Utc> {
    let day = after.with_timezone(&tz).date_naive();
    let first = at_hour(day, hour, tz);
    if first > after {
        first
    } else {
        at_hour(day + Duration::days(1), hour, tz)
    }
}

/// After the run that was due: every_days later. Missed ones are not made up for.
fn following(due: DateTime<Utc>, at: DateTime<Utc>, every_days: i64, hour: u32, tz: Tz) -> DateTime<Utc> {
    let later = at_hour(due.with_timezone(&tz).date_naive() + Duration::days(every_days), hour, tz);
    if later > at {
        later
    } else {
        next_run(at, hour, tz)
    }
}

pub async fn schedule_row(conn: &mut PgConnection) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_compliance_schedule WHERE id=$1", &[SCHEDULE_ID]).await
}

async fn run_schedule(s: &S) -> Res<()> {
    let at = now();
    let mut tx = s.db.begin().await.db()?;
    let Some(plan) = schedule_row(&mut tx).await? else { return Ok(()) };
    let Some(due) = ts(&plan, "next_run_at").filter(|d| db::b(&plan, "enabled") && *d <= at) else { return Ok(()) };
    let groups: BTreeSet<String> = strs(plan.get("group_ids")).into_iter().collect();
    let (hosts, _) = targets(s, &BTreeSet::new(), &groups).await?;
    lock(&mut tx).await?;
    let step = s.cfg.posture_policy_check_stagger_seconds.max(0);
    let by = (db::s(&plan, "updated_by"), db::s(&plan, "updated_by_name"));
    let (ids, _) = enqueue(&mut tx, &hosts, db::i(&plan, "level"), "schedule", (&by.0, &by.1), step).await?;
    let next = following(due, at, db::i(&plan, "every_days"), db::i(&plan, "hour") as u32, zone(&s.cfg.posture_policy_check_timezone));
    sqlx::query("UPDATE posture_compliance_schedule SET next_run_at=$1 WHERE id=$2").bind(next).bind(SCHEDULE_ID).execute(&mut *tx).await.db()?;
    tx.commit().await.db()?;
    tracing::info!(target: "app.scan_engine", "compliance schedule: {} scan(s) requested", ids.len());
    Ok(())
}

// ── one scan ─────────────────────────────────────────────────────────────────

pub async fn get(conn: &mut PgConnection, id: &str) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_compliance_scans WHERE id=$1", &[id]).await
}

async fn end(s: &S, scan: &Row, status: &str, error: &str, run_id: Option<&str>) -> Res<()> {
    let mut tx = s.db.begin().await.db()?;
    sqlx::query("UPDATE posture_compliance_scans SET status=$1, error=$2, run_id=$3, finished_at=$4 WHERE id=$5")
        .bind(status)
        .bind(clip(error, 4000))
        .bind(run_id)
        .bind(now())
        .bind(db::s(scan, "id"))
        .execute(&mut *tx)
        .await
        .db()?;
    let sql = format!(
        "DELETE FROM posture_compliance_scans WHERE id IN (SELECT id FROM posture_compliance_scans \
         WHERE host_id=$1 AND status NOT IN {LIVE} ORDER BY created_at DESC, id DESC OFFSET {KEEP_PER_HOST})"
    );
    sqlx::query(&sql).bind(db::s(scan, "host_id")).execute(&mut *tx).await.db()?;
    tx.commit().await.db()
}

/// Start one due scan in automation-service.
/// The row stays locked during the call: a cancel waits, so it never leaves a run behind that goes on.
async fn dispatch(s: &S, id: &str, linux: &BTreeMap<String, String>) -> Res<()> {
    let mut tx = s.db.begin().await.db()?;
    let scan = one(&mut tx, "SELECT * FROM posture_compliance_scans WHERE id=$1 FOR UPDATE", &[id]).await?;
    let Some(scan) = scan.filter(|r| db::s(r, "status") == "scheduled") else { return Ok(()) };
    let (host_id, requested_by) = (db::s(&scan, "host_id"), db::s(&scan, "requested_by"));
    if !linux.contains_key(&host_id) {
        drop(tx);
        return end(s, &scan, "cancelled", "the host is no longer an enabled Linux host", None).await;
    }
    let body = json!({
        "action": "benchmark_scan", "op": "cis_scan", "args": {"level": scan["level"]}, "host_id": host_id, "token": format!("scan-{id}"),
        "requested_by": requested_by, "approval": Value::Null, "accountable_user_ids": [requested_by]});
    let url = &s.cfg.automation_service_url;
    let out = clients::call(s, "POST", url, "automation-service", "/api/v1/internal/posture/host-runs", Some(&requested_by), Some(&body), &[], 30.0).await;
    let q = match &out {
        Err(e) if !pure::is_busy(e.status as i64) || db::i(&scan, "tries") >= pure::MAX_TRIES => {
            drop(tx);
            return end(s, &scan, "failed", &e.detail, None).await;
        }
        Err(e) => sqlx::query("UPDATE posture_compliance_scans SET tries=tries+1, not_before=$1, error=$2 WHERE id=$3")
            .bind(now() + Duration::seconds(pure::BUSY_RETRY_SECS))
            .bind(clip(&e.detail, 300)),
        Ok(o) => {
            let status = if o.get("status").and_then(Value::as_str) == Some("pending_approval") { "awaiting_approval" } else { "queued" };
            let Some(job) = o.get("run_id") else { return Err(Fail::Unhandled) };
            sqlx::query("UPDATE posture_compliance_scans SET tries=tries+1, error='', started_at=$1, job_run_id=$2, status=$4 WHERE id=$3")
                .bind(now())
                .bind(py_str(job))
                .bind(id)
                .bind(status)
                .execute(&mut *tx)
                .await
                .db()?;
            return tx.commit().await.db();
        }
    };
    q.bind(id).execute(&mut *tx).await.db()?;
    tx.commit().await.db()
}

async fn poll(s: &S, id: &str) -> Res<()> {
    let scan = get(&mut *s.db.acquire().await.db()?, id).await?;
    let Some(scan) = scan.filter(|r| WAITING.contains(&db::s(r, "status").as_str()) && r.get("job_run_id").is_some_and(truthy)) else {
        return Ok(());
    };
    let Ok(job) = clients::job_run(s, &db::s(&scan, "job_run_id")).await else { return Ok(()) };
    let n = Utc::now();
    let started = ts(&scan, "started_at").or_else(|| ts(&scan, "created_at")).unwrap_or(n);
    let status = match pure::poll_decision(job.as_ref(), db::i(&scan, "tries"), started, n, TIMEOUT_MINUTES) {
        PollAction::Finish => return finish(s, &scan, job.as_ref()).await,
        PollAction::Fail(msg) => return end(s, &scan, "failed", &msg, None).await,
        // The follower ended, not the scan: with the same token the next run picks it up on the host.
        PollAction::Relaunch => "scheduled",
        PollAction::Status(x) => x,
    };
    let again = status == "scheduled";
    sqlx::query(
        "UPDATE posture_compliance_scans SET status=$1, not_before=CASE WHEN $2 THEN $3 ELSE not_before END, \
         job_run_id=CASE WHEN $2 THEN NULL ELSE job_run_id END WHERE id=$4 AND status IN ('queued','awaiting_approval','running')",
    )
    .bind(status)
    .bind(again)
    .bind(now())
    .bind(id)
    .execute(&s.db)
    .await
    .db()?;
    Ok(())
}

async fn finish(s: &S, scan: &Row, job: Option<&Value>) -> Res<()> {
    let status = job.and_then(|j| j.get("status")).and_then(Value::as_str);
    let lines = job.and_then(|j| j.get("output_lines")).and_then(Value::as_array).cloned().unwrap_or_default();
    if status != Some("success") {
        let reason = match status {
            Some(x @ ("rejected" | "cancelled")) => format!("the run was {x} in automation"),
            _ => error_of(&lines).unwrap_or_else(|| pure::tail(job)),
        };
        return end(s, scan, "failed", &reason, None).await;
    }
    let level = db::i(scan, "level");
    let parsed = tokio::task::spawn_blocking(move || {
        let raw = read(&lines)?;
        let rep = match benchmarks::parse(raw.as_slice(), scanning::now()) {
            Ok(r) => r,
            Err(ReadErr::Bad(m)) => return Err(m),
            Err(ReadErr::Unhandled) => return Err("the scan result could not be read".into()),
        };
        if rep.level != Some(level) {
            return Err(format!("the result is not one of a CIS Level {level} profile"));
        }
        if rep.rules.iter().all(|r| r.result == "notapplicable") {
            // What content for a related distribution answers, with exit code 0.
            return Err("every rule was reported as not applicable: the scan content is not made for this host".into());
        }
        Ok((hex::encode(Sha256::digest(&raw)), rep))
    })
    .await
    .unwrap_or_else(|_| Err("the scan result could not be read".into()));
    let (sha, rep) = match parsed {
        Ok(x) => x,
        Err(m) => return end(s, scan, "failed", &m, None).await,
    };
    let (host_id, hostname) = (db::s(scan, "host_id"), db::s(scan, "hostname"));
    let by = (db::s(scan, "requested_by"), db::s(scan, "requested_by_name"));
    let mut tx = s.db.begin().await.db()?;
    let run_id = compliance::store(&mut tx, &rep, &host_id, &hostname, &sha, (&by.0, &by.1)).await.db()?;
    let kept = compliance::find_run(&mut tx, &host_id, &sha).await.db()?.is_some();
    tx.commit().await.db()?;
    if kept {
        end(s, scan, "done", "", Some(&run_id)).await?;
    } else {
        end(s, scan, "failed", "five newer scans of this profile are stored: is the clock of the host right?", None).await?;
    }
    let details = json!({"scan_id": scan["id"], "trigger": scan["trigger"], "hostname": hostname, "sha256": sha,
                         "profile": clip(&rep.profile_id, 200), "counts": rep.counts()});
    let result = Some(if kept { "success" } else { "failure" });
    let _ = crate::audit::log_action(s, Some(&by.0), &by.1, "posture.compliance.scan_stored", "host", &host_id, details, "", result, false).await;
    let job_id = db::s(scan, "job_run_id");
    let path = format!("/api/v1/internal/posture/host-runs/{job_id}/collected");
    if let Err(e) = clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", &path, None, None, &[], 30.0).await {
        tracing::warn!(target: "app.scan_engine", "the output of job run {} was not cleared: {}", job_id, e.detail);
    }
    Ok(())
}

// ── loop ─────────────────────────────────────────────────────────────────────

async fn round(s: &S) -> Res<()> {
    let mut conn = s.db.acquire().await.db()?;
    let waiting = all(&mut conn, "SELECT id FROM posture_compliance_scans WHERE status IN ('queued','awaiting_approval','running') ORDER BY created_at, id", &[]).await?;
    drop(conn);
    for r in &waiting {
        let id = db::s(r, "id");
        if poll(s, &id).await.is_err() {
            tracing::error!(target: "app.scan_engine", "scan {} could not be polled", id);
        }
    }
    let busy: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_compliance_scans WHERE status IN ('queued','running')").fetch_one(&s.db).await.db()?;
    if busy >= MAX_AT_ONCE {
        return Ok(());
    }
    let due: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_compliance_scans WHERE status='scheduled' AND not_before <= $1 ORDER BY not_before, id LIMIT $2")
        .bind(Utc::now())
        .bind(MAX_AT_ONCE - busy)
        .fetch_all(&s.db)
        .await
        .db()?;
    if due.is_empty() {
        return Ok(());
    }
    let Ok(linux) = linux_hosts(s).await else {
        tracing::warn!(target: "app.scan_engine", "inventory unavailable; compliance scans wait");
        return Ok(());
    };
    for id in &due {
        if dispatch(s, id, &linux).await.is_err() {
            tracing::error!(target: "app.scan_engine", "scan {} could not be started", id);
        }
    }
    Ok(())
}

pub fn spawn(s: &S) {
    let s = s.clone();
    tokio::spawn(async move {
        let interval = std::time::Duration::from_secs(s.cfg.posture_rollout_tick_seconds.max(1) as u64);
        loop {
            // switched off: nothing is started; results stay
            if clients::module_enabled(&s, "compliance").await {
                if run_schedule(&s).await.is_err() {
                    tracing::error!(target: "app.scan_engine", "the compliance schedule failed");
                }
                if round(&s).await.is_err() {
                    tracing::error!(target: "app.scan_engine", "compliance scan tick failed");
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cases() -> Value {
        serde_json::from_str(include_str!("../../../../core/tests/fixtures/compliance/scan_engine_cases.json")).expect("cases")
    }

    /// The same cases as core/tests/test_compliance_scans.py.
    #[test]
    fn output_matches_python() {
        for c in cases()["output"].as_array().expect("output") {
            let lines = c["lines"].as_array().expect("lines");
            let got = match read(lines) {
                Ok(b) => json!({"raw": String::from_utf8(b).expect("utf-8")}),
                Err(m) => json!({"error": m}),
            };
            assert_eq!(got, c["read"], "{}", c["name"]);
            assert_eq!(json!(error_of(lines)), c["error_of"], "{}", c["name"]);
        }
    }

    #[test]
    fn schedule_matches_python() {
        let t = |v: &Value| v.as_str().expect("time").parse::<DateTime<Utc>>().expect("time");
        for c in cases()["schedule"].as_array().expect("schedule") {
            let (tz, hour) = (zone(c["tz"].as_str().expect("tz")), c["hour"].as_u64().expect("hour") as u32);
            assert_eq!(next_run(t(&c["at"]), hour, tz), t(&c["next"]), "{c}");
            assert_eq!(following(t(&c["due"]), t(&c["at"]), c["every_days"].as_i64().expect("days"), hour, tz), t(&c["following"]), "{c}");
        }
    }
}
