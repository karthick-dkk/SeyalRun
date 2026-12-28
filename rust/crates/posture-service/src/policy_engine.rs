//! Server policy runs (app/policy_engine.py): checks, applies, the nightly sweep, auto-fix.
//!
//! Everything is a run row first, so a restart resumes where it was. A run is "scheduled"
//! with a not_before time, dispatched to automation-service (the server_policy executor)
//! once due, then polled until it finishes; its report becomes the host's compliance row.
//! The pure decisions live in `policy_pure` / `serverpolicy`; this is the orchestration.

#![allow(dead_code)]

#[path = "pol_db.rs"]
pub mod pol_db;

use crate::clients;
use crate::db::{self, Dbx, Val};
use crate::fapi::{Fail, Res};
use crate::policy_pure::{self as pure, LocalStart, NightlyStart, PollAction};
use crate::pystr::clip;
use crate::pyval::{py_str, truthy};
use crate::serverpolicy as sp;
use crate::state::S;
use chrono::{DateTime, Duration, Utc};
use pol_db::{all, now, one, strs, ts};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

pub type Row = Map<String, Value>;
/// policy id -> covered host ids.
pub type Cover = BTreeMap<String, BTreeSet<String>>;

/// `_lock`: API writes (edit, assign, request, approve) one at a time.
pub static API_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static TICK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static NIGHTLY_DONE: Mutex<Option<LocalStart>> = Mutex::new(None);

pub const NOT_REQUIRED: &str = "not required (requested by an admin)";

fn st(m: &Row, k: &str) -> String {
    db::s(m, k)
}

pub async fn add_event(conn: &mut PgConnection, policy_id: &str, event: &str, host_id: Option<&str>, by: &str, detail: &str) -> Res<()> {
    let (by, detail) = pure::event_fields(by, detail);
    sqlx::query("INSERT INTO posture_policy_events (policy_id, host_id, at, event, \"by\", detail) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(policy_id)
        .bind(host_id)
        .bind(now())
        .bind(event)
        .bind(by)
        .bind(detail)
        .execute(conn)
        .await
        .db()?;
    Ok(())
}

pub async fn get_policy(conn: &mut PgConnection, id: &str) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_policies WHERE id=$1", &[id]).await
}

pub async fn version_row(conn: &mut PgConnection, policy_id: &str, version: i64) -> Res<Option<Row>> {
    let r = sqlx::query("SELECT * FROM posture_policy_versions WHERE policy_id=$1 AND version=$2")
        .bind(policy_id)
        .bind(version as i32)
        .fetch_optional(conn)
        .await
        .db()?;
    Ok(r.map(|r| db::row_map(&r)))
}

// ── who is covered ───────────────────────────────────────────────────────────

/// policy id -> ids of the enabled Linux hosts its groups (and their child groups) hold.
pub async fn coverage(s: &S, conn: &mut PgConnection, policy_ids: Option<&[String]>) -> Res<Cover> {
    let rows = match policy_ids {
        Some(ids) => {
            let ids: Vec<String> = if ids.is_empty() { vec![String::new()] } else { ids.to_vec() };
            sqlx::query("SELECT * FROM posture_policy_assignments WHERE policy_id = ANY($1)").bind(ids).fetch_all(&mut *conn).await.db()?
        }
        None => sqlx::query("SELECT * FROM posture_policy_assignments").fetch_all(&mut *conn).await.db()?,
    };
    let mut groups: Vec<(String, BTreeSet<String>)> = vec![];
    for r in rows.iter().map(db::row_map) {
        let pid = st(&r, "policy_id");
        let gid = st(&r, "group_id");
        match groups.iter_mut().find(|(p, _)| *p == pid) {
            Some((_, g)) => {
                g.insert(gid);
            }
            None => groups.push((pid, BTreeSet::from([gid]))),
        }
    }
    let mut out: Cover = policy_ids.unwrap_or(&[]).iter().map(|p| (p.clone(), BTreeSet::new())).collect();
    if groups.is_empty() {
        return Ok(out);
    }
    let inventory: BTreeMap<String, Value> = clients::inventory_hosts(s).await?.into_iter().map(|h| (py_str(h.get("id").unwrap_or(&Value::Null)), h)).collect();
    for (pid, gids) in groups {
        let members = clients::hosts_in_groups(s, &gids).await?;
        out.insert(pid, members.into_iter().filter(|h| inventory.get(h).is_some_and(pure::eligible)).collect());
    }
    Ok(out)
}

/// What this policy would share with another policy on this host.
pub async fn conflicts_on(s: &S, conn: &mut PgConnection, policy: &Row, host_id: &str, cover: Option<&Cover>) -> Res<Vec<String>> {
    let pid = st(policy, "id");
    let others = all(conn, "SELECT * FROM posture_policies WHERE id <> $1", &[&pid]).await?;
    if others.is_empty() {
        return Ok(vec![]);
    }
    let owned;
    let cover = match cover {
        Some(c) => c,
        None => {
            owned = coverage(s, conn, None).await?;
            &owned
        }
    };
    let mine = version_row(conn, &pid, db::i(policy, "current_version")).await?;
    let mut out = vec![];
    for o in others {
        if !cover.get(&st(&o, "id")).is_some_and(|c| c.contains(host_id)) {
            continue;
        }
        let theirs = version_row(conn, &st(&o, "id"), db::i(&o, "current_version")).await?;
        let both = match (&mine, &theirs) {
            (Some(m), Some(t)) => sp::conflicts(m.get("content").unwrap_or(&Value::Null), t.get("content").unwrap_or(&Value::Null)),
            _ => vec![],
        };
        if !both.is_empty() {
            let shown: Vec<String> = both.into_iter().take(6).collect();
            out.push(format!("policy {} also manages {}", crate::pystr_repr(&st(&o, "name")), shown.join(", ")));
        }
    }
    Ok(out)
}

// ── runs ─────────────────────────────────────────────────────────────────────

fn live_list() -> Vec<String> {
    pure::LIVE.iter().map(|x| x.to_string()).collect()
}

pub async fn live_run(conn: &mut PgConnection, policy_id: &str, host_id: &str, kind: &str) -> Res<Option<Row>> {
    let r = sqlx::query("SELECT * FROM posture_policy_runs WHERE policy_id=$1 AND host_id=$2 AND kind=$3 AND status = ANY($4) LIMIT 1")
        .bind(policy_id)
        .bind(host_id)
        .bind(kind)
        .bind(live_list())
        .fetch_optional(conn)
        .await
        .db()?;
    Ok(r.map(|r| db::row_map(&r)))
}

#[allow(clippy::too_many_arguments)]
async fn insert_run(
    conn: &mut PgConnection,
    policy_id: &str,
    host_id: &str,
    request_id: Option<&str>,
    kind: &str,
    trigger: &str,
    version: i64,
    content_hash: &str,
    not_before: DateTime<Utc>,
    by_id: &str,
    by_name: &str,
) -> Res<String> {
    let id = uuid::Uuid::new_v4().to_string();
    pol_db::insert(
        conn,
        "posture_policy_runs",
        &[
            ("id", Val::S(id.clone())),
            ("policy_id", Val::S(policy_id.into())),
            ("host_id", Val::S(host_id.into())),
            ("request_id", Val::OS(request_id.map(String::from))),
            ("kind", Val::S(kind.into())),
            ("trigger", Val::S(trigger.into())),
            ("version", Val::I(version)),
            ("content_hash", Val::S(content_hash.into())),
            ("status", Val::S("scheduled".into())),
            ("not_before", Val::T(not_before)),
            ("tries", Val::I(0)),
            ("requested_by", Val::S(by_id.into())),
            ("requested_by_name", Val::S(clip(by_name, 200))),
            ("result", Val::J(json!({}))),
            ("error", Val::S(String::new())),
            ("created_at", Val::T(now())),
        ],
    )
    .await
    .db()?;
    Ok(id)
}

/// A check of the policy's CURRENT version. None when one is already waiting or running.
pub async fn enqueue_check(
    conn: &mut PgConnection,
    policy: &Row,
    host_id: &str,
    trigger: &str,
    by_id: &str,
    by_name: &str,
    not_before: Option<DateTime<Utc>>,
) -> Res<Option<String>> {
    let pid = st(policy, "id");
    if live_run(conn, &pid, host_id, "check").await?.is_some() {
        return Ok(None);
    }
    let Some(v) = version_row(conn, &pid, db::i(policy, "current_version")).await? else {
        return Err(Fail::Unhandled);
    };
    let nb = not_before.unwrap_or_else(now);
    let id = insert_run(conn, &pid, host_id, None, "check", trigger, db::i(&v, "version"), &st(&v, "content_hash"), nb, by_id, by_name).await?;
    Ok(Some(id))
}

/// Everyone who may NOT approve applying this version.
pub async fn accountable(conn: &mut PgConnection, policy: &Row, upto_version: i64, requester: &str) -> Res<Vec<String>> {
    let authors: Vec<String> = sqlx::query_scalar("SELECT created_by FROM posture_policy_versions WHERE policy_id=$1 AND version <= $2")
        .bind(st(policy, "id"))
        .bind(upto_version as i32)
        .fetch_all(conn)
        .await
        .db()?;
    Ok(pure::accountable_ids(requester, &st(policy, "created_by"), &strs(policy.get("editor_ids")), &authors))
}

pub fn approval_of(req: &Row) -> Option<Value> {
    pure::approval_of(&st(req, "id"), db::so(req, "approved_by").as_deref(), &st(req, "requested_by"), &strs(req.get("accountable_ids")))
}

/// One apply run per host of an approved request.
pub async fn start_request(conn: &mut PgConnection, req: &Row) -> Res<()> {
    let base = now();
    for (i, hid) in strs(req.get("host_ids")).iter().enumerate() {
        insert_run(
            conn,
            &st(req, "policy_id"),
            hid,
            Some(&st(req, "id")),
            "apply",
            "apply",
            db::i(req, "version"),
            &st(req, "content_hash"),
            base + Duration::seconds(i as i64 * pure::MANUAL_STAGGER_SECS),
            &st(req, "requested_by"),
            &st(req, "requested_by_name"),
        )
        .await?;
    }
    Ok(())
}

pub async fn get_request(conn: &mut PgConnection, id: &str) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_policy_requests WHERE id=$1", &[id]).await
}

/// Apply/fix request for the policy's current version. Approved at once when the requester
/// is an admin; otherwise it waits for one. Returns the request row as stored.
#[allow(clippy::too_many_arguments)]
pub async fn create_request(
    conn: &mut PgConnection,
    policy: &Row,
    kind: &str,
    host_ids: &[String],
    reason: &str,
    by_id: &str,
    by_name: &str,
    by_admin: bool,
) -> Res<Row> {
    let pid = st(policy, "id");
    let Some(v) = version_row(conn, &pid, db::i(policy, "current_version")).await? else {
        return Err(Fail::Unhandled);
    };
    let version = db::i(&v, "version");
    let hosts = pure::dedupe_hosts(host_ids);
    let acc = accountable(conn, policy, version, by_id).await?;
    let id = uuid::Uuid::new_v4().to_string();
    pol_db::insert(
        conn,
        "posture_policy_requests",
        &[
            ("id", Val::S(id.clone())),
            ("policy_id", Val::S(pid.clone())),
            ("version", Val::I(version)),
            ("content_hash", Val::S(st(&v, "content_hash"))),
            ("kind", Val::S(kind.into())),
            ("host_ids", Val::J(json!(hosts))),
            ("status", Val::S(if by_admin { "approved" } else { "pending_approval" }.into())),
            ("reason", Val::S(clip(reason, 2000))),
            ("requested_by", Val::S(by_id.into())),
            ("requested_by_name", Val::S(clip(by_name, 200))),
            ("accountable_ids", Val::J(json!(acc))),
            ("approved_by_name", Val::S(String::new())),
            ("decided_reason", Val::S(String::new())),
            ("created_at", Val::T(now())),
        ],
    )
    .await
    .db()?;
    let detail = clip(&format!("v{version} on {} host(s): {reason}", hosts.len()), 4000);
    add_event(conn, &pid, &format!("{kind}_requested"), None, by_name, &detail).await?;
    if by_admin {
        sqlx::query("UPDATE posture_policy_requests SET approved_by=$1, approved_by_name=$2, approved_at=$3 WHERE id=$4")
            .bind(by_id)
            .bind(clip(by_name, 200))
            .bind(now())
            .bind(&id)
            .execute(&mut *conn)
            .await
            .db()?;
        add_event(conn, &pid, "approved", None, by_name, NOT_REQUIRED).await?;
        let req = get_request(conn, &id).await?.ok_or(Fail::Unhandled)?;
        start_request(conn, &req).await?;
    }
    get_request(conn, &id).await?.ok_or(Fail::Unhandled)
}

async fn set_host(conn: &mut PgConnection, run: &Row, h: &pure::HostUpdate) -> Res<()> {
    let pid = st(run, "policy_id");
    let hid = st(run, "host_id");
    let row = one(conn, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1 AND host_id=$2", &[&pid, &hid]).await?;
    let t = now();
    let before = match &row {
        None => {
            pol_db::insert(
                conn,
                "posture_policy_hosts",
                &[
                    ("id", Val::S(uuid::Uuid::new_v4().to_string())),
                    ("policy_id", Val::S(pid.clone())),
                    ("host_id", Val::S(hid.clone())),
                    ("hostname", Val::S(String::new())),
                    ("status", Val::S(h.status.clone())),
                    ("version", Val::I(db::i(run, "version"))),
                    ("content_hash", Val::S(st(run, "content_hash"))),
                    ("items", Val::J(Value::Array(h.items.clone()))),
                    ("unmanaged", Val::J(Value::Array(h.unmanaged.clone().unwrap_or_default()))),
                    ("error", Val::S(h.error.clone())),
                    ("checked_at", Val::T(t)),
                    ("applied_at", Val::OT(h.applied.then_some(t))),
                ],
            )
            .await
            .db()?;
            "unknown".to_string()
        }
        Some(r) => {
            let mut cols = vec![
                ("status", Val::S(h.status.clone())),
                ("items", Val::J(Value::Array(h.items.clone()))),
                ("error", Val::S(h.error.clone())),
            ];
            if let Some(u) = &h.unmanaged {
                cols.push(("unmanaged", Val::J(Value::Array(u.clone()))));
            }
            cols.push(("version", Val::OI(Some(db::i(run, "version")))));
            cols.push(("content_hash", Val::S(st(run, "content_hash"))));
            cols.push(("checked_at", Val::T(t)));
            if h.applied {
                cols.push(("applied_at", Val::OT(Some(t))));
            }
            pol_db::update(conn, "posture_policy_hosts", &st(r, "id"), &cols, r, false).await.db()?;
            st(r, "status")
        }
    };
    if let Some((ev, detail)) = pure::host_event(&before, &h.status, &st(run, "kind"), &st(run, "trigger"), db::i(run, "version"), &h.error) {
        add_event(conn, &pid, &ev, Some(&hid), &st(run, "requested_by_name"), &detail).await?;
    }
    Ok(())
}

async fn request_progress(conn: &mut PgConnection, run: &Row) -> Res<()> {
    let Some(rid) = db::so(run, "request_id").filter(|x| !x.is_empty()) else { return Ok(()) };
    let Some(req) = get_request(conn, &rid).await? else { return Ok(()) };
    if st(&req, "status") != "approved" {
        return Ok(());
    }
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_policy_runs WHERE request_id=$1 AND status = ANY($2) AND id <> $3")
        .bind(&rid)
        .bind(live_list())
        .bind(st(run, "id"))
        .fetch_one(&mut *conn)
        .await
        .db()?;
    if left == 0 {
        sqlx::query("UPDATE posture_policy_requests SET status='done', finished_at=$1 WHERE id=$2").bind(now()).bind(&rid).execute(conn).await.db()?;
    }
    Ok(())
}

async fn get_run(conn: &mut PgConnection, id: &str) -> Res<Option<Row>> {
    one(conn, "SELECT * FROM posture_policy_runs WHERE id=$1", &[id]).await
}

/// `_fail`: the run failed, the host's row shows the error.
async fn fail(conn: &mut PgConnection, run: &Row, error: &str) -> Res<()> {
    let f = pure::fail_outcome(error);
    sqlx::query("UPDATE posture_policy_runs SET status='failed', error=$1, finished_at=$2 WHERE id=$3")
        .bind(&f.run_error)
        .bind(now())
        .bind(st(run, "id"))
        .execute(&mut *conn)
        .await
        .db()?;
    let mut run = run.clone();
    run.insert("status".into(), json!("failed"));
    set_host(conn, &run, &f.host).await?;
    request_progress(conn, &run).await
}

async fn cancel_run(conn: &mut PgConnection, run_id: &str, error: &str) -> Res<()> {
    sqlx::query("UPDATE posture_policy_runs SET status='cancelled', error=$1, finished_at=$2 WHERE id=$3")
        .bind(error)
        .bind(now())
        .bind(run_id)
        .execute(conn)
        .await
        .db()?;
    Ok(())
}

/// `clients.notify` (best effort).
pub async fn notify(s: &S, title: &str, source_id: &str) {
    let body = json!({"user_id": Value::Null, "severity": "medium", "title": clip(title, 300), "message": "",
                      "source_type": "patch_rollout", "source_id": source_id});
    if let Err(e) = clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/notifications", None, Some(&body), &[], 30.0).await {
        tracing::error!(target: "app.clients", "notification failed: {}", e.detail);
    }
}

/// Start one due run in automation-service.
pub async fn dispatch(s: &S, run_id: &str, cover: Option<&Cover>) -> Res<()> {
    let mut conn = s.db.acquire().await.db()?;
    let conn = &mut *conn;
    let Some(mut run) = get_run(conn, run_id).await? else { return Ok(()) };
    if st(&run, "status") != "scheduled" {
        return Ok(());
    }
    let policy = get_policy(conn, &st(&run, "policy_id")).await?;
    let mut v = match &policy {
        Some(_) => version_row(conn, &st(&run, "policy_id"), db::i(&run, "version")).await?,
        None => None,
    };
    let (Some(policy), Some(_)) = (&policy, &v) else {
        return cancel_run(conn, run_id, "the policy was deleted").await;
    };
    if st(&run, "kind") == "check" && db::i(&run, "version") != db::i(policy, "current_version") {
        let cur = version_row(conn, &st(policy, "id"), db::i(policy, "current_version")).await?.ok_or(Fail::Unhandled)?;
        run.insert("version".into(), json!(db::i(&cur, "version")));
        run.insert("content_hash".into(), json!(st(&cur, "content_hash")));
        sqlx::query("UPDATE posture_policy_runs SET version=$1, content_hash=$2 WHERE id=$3")
            .bind(db::i(&cur, "version") as i32)
            .bind(st(&cur, "content_hash"))
            .bind(run_id)
            .execute(&mut *conn)
            .await
            .db()?;
        v = Some(cur);
    }
    let v = v.expect("checked");
    let content = v.get("content").cloned().unwrap_or(Value::Null);
    if st(&v, "content_hash") != st(&run, "content_hash") || sp::content_hash(&content) != st(&v, "content_hash") {
        return fail(conn, &run, "the policy version does not match its recorded hash; nothing was run").await;
    }
    let host_id = st(&run, "host_id");
    let pid = st(policy, "id");
    let checked: Res<(bool, Vec<String>)> = async {
        let owned;
        let cov = match cover {
            Some(c) => c,
            None => {
                owned = coverage(s, conn, Some(std::slice::from_ref(&pid))).await?;
                &owned
            }
        };
        let covered = cov.get(&pid).is_some_and(|c| c.contains(&host_id));
        let clash = if covered { conflicts_on(s, conn, policy, &host_id, cover).await? } else { vec![] };
        Ok((covered, clash))
    }
    .await;
    let (covered, clash) = match checked {
        Ok(x) => x,
        Err(e) => {
            let msg = match e {
                Fail::Http(_, d) => d,
                _ => "Internal Server Error".into(),
            };
            sqlx::query("UPDATE posture_policy_runs SET not_before=$1, error=$2 WHERE id=$3")
                .bind(now() + Duration::seconds(pure::BUSY_RETRY_SECS))
                .bind(clip(&msg, 300))
                .bind(run_id)
                .execute(&mut *conn)
                .await
                .db()?;
            return Ok(());
        }
    };
    if !covered {
        return cancel_run(conn, run_id, "the host is no longer covered by this policy").await;
    }
    if !clash.is_empty() {
        return fail(conn, &run, &format!("conflict: {}. Nothing was changed.", clash.join("; "))).await;
    }
    let req = match db::so(&run, "request_id").filter(|x| !x.is_empty()) {
        Some(rid) => get_request(conn, &rid).await?,
        None => None,
    };
    if st(&run, "kind") == "apply" && !req.as_ref().is_some_and(|r| st(r, "status") == "approved") {
        return cancel_run(conn, run_id, "the request is no longer approved").await;
    }
    let requested_by = st(&run, "requested_by");
    let body = json!({
        "action": pure::ACTION,
        "op": if st(&run, "kind") == "check" { "policy_check" } else { "policy_apply" },
        "args": {"content": content, "label": pure::label(&st(policy, "name"), db::i(&v, "version"))},
        "host_id": host_id,
        "token": format!("pol-{run_id}"),
        "requested_by": requested_by,
        "approval": req.as_ref().and_then(approval_of).unwrap_or(Value::Null),
        "accountable_user_ids": match &req { Some(r) => json!(strs(r.get("accountable_ids"))), None => json!([requested_by]) },
    });
    let out = clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/posture/host-runs", Some(&requested_by), Some(&body), &[], 30.0).await;
    let Some(run) = get_run(conn, run_id).await? else { return Ok(()) };
    match out {
        Err(e) => {
            if pure::is_busy(e.status as i64) && db::i(&run, "tries") < pure::MAX_TRIES {
                sqlx::query("UPDATE posture_policy_runs SET tries=$1, not_before=$2, error=$3 WHERE id=$4")
                    .bind((db::i(&run, "tries") + 1) as i32)
                    .bind(now() + Duration::seconds(pure::BUSY_RETRY_SECS))
                    .bind(clip(&e.detail, 300))
                    .bind(run_id)
                    .execute(&mut *conn)
                    .await
                    .db()?;
                Ok(())
            } else {
                fail(conn, &run, &e.detail).await
            }
        }
        Ok(o) => {
            let Some(jr) = o.get("run_id") else { return Err(Fail::Unhandled) };
            let status = if o.get("status").and_then(|x| x.as_str()) == Some("pending_approval") { "awaiting_approval" } else { "queued" };
            sqlx::query("UPDATE posture_policy_runs SET job_run_id=$1, tries=$2, started_at=$3, error='', status=$4 WHERE id=$5")
                .bind(if jr.is_null() { None } else { Some(py_str(jr)) })
                .bind((db::i(&run, "tries") + 1) as i32)
                .bind(now())
                .bind(status)
                .bind(run_id)
                .execute(&mut *conn)
                .await
                .db()?;
            Ok(())
        }
    }
}

/// `_finish`: the job run's report becomes the run's result and the host's row.
async fn finish(conn: &mut PgConnection, run: &Row, job: Option<&Value>) -> Res<Row> {
    let f = pure::finish_outcome(&st(run, "kind"), db::i(run, "version"), job);
    let mut run = run.clone();
    let Some(result) = f.run_result.clone() else {
        fail(conn, &run, &f.run_error).await?;
        return Ok(run);
    };
    sqlx::query("UPDATE posture_policy_runs SET finished_at=$1, result=$2::text::json, status=$3, error=$4 WHERE id=$5")
        .bind(now())
        .bind(crate::pyval::dumps_db(&result))
        .bind(f.run_status)
        .bind(&f.run_error)
        .bind(st(&run, "id"))
        .execute(&mut *conn)
        .await
        .db()?;
    run.insert("result".into(), result);
    run.insert("status".into(), json!(f.run_status));
    set_host(conn, &run, &f.host).await?;
    if let Some((ev, detail)) = &f.apply_event {
        add_event(conn, &st(&run, "policy_id"), ev, Some(&st(&run, "host_id")), &st(&run, "requested_by_name"), detail).await?;
    }
    request_progress(conn, &run).await?;
    Ok(run)
}

pub async fn poll(s: &S, run_id: &str) -> Res<()> {
    let (follow, drifted, run) = {
        let mut conn = s.db.acquire().await.db()?;
        let conn = &mut *conn;
        let Some(run) = get_run(conn, run_id).await? else { return Ok(()) };
        if !["queued", "awaiting_approval", "running"].contains(&st(&run, "status").as_str()) || !run.get("job_run_id").is_some_and(truthy) {
            return Ok(());
        }
        let job = match clients::job_run(s, &st(&run, "job_run_id")).await {
            Ok(j) => j,
            Err(_) => return Ok(()),
        };
        let n = Utc::now();
        let started = ts(&run, "started_at").or_else(|| ts(&run, "created_at")).unwrap_or(n);
        match pure::poll_decision(job.as_ref(), db::i(&run, "tries"), started, n, s.cfg.posture_policy_run_timeout_minutes) {
            PollAction::Relaunch => {
                sqlx::query("UPDATE posture_policy_runs SET status='scheduled', not_before=$1, job_run_id=NULL WHERE id=$2")
                    .bind(now())
                    .bind(run_id)
                    .execute(&mut *conn)
                    .await
                    .db()?;
                return Ok(());
            }
            PollAction::Fail(msg) => return fail(conn, &run, &msg).await,
            PollAction::Status(stt) => {
                sqlx::query("UPDATE posture_policy_runs SET status=$1 WHERE id=$2").bind(stt).bind(run_id).execute(&mut *conn).await.db()?;
                return Ok(());
            }
            PollAction::Finish => {}
        }
        let run = finish(conn, &run, job.as_ref()).await?;
        let follow = st(&run, "kind") == "apply";
        let drifted = st(&run, "kind") == "check" && run.get("result").and_then(|r| r.get("status")).and_then(|x| x.as_str()) == Some("drift");
        (follow, drifted, run)
    };
    if follow {
        let mut conn = s.db.acquire().await.db()?;
        if let Some(policy) = get_policy(&mut conn, &st(&run, "policy_id")).await? {
            enqueue_check(&mut conn, &policy, &st(&run, "host_id"), "after_apply", &st(&run, "requested_by"), &st(&run, "requested_by_name"), None).await?;
        }
    } else if drifted {
        maybe_auto_fix(s, &st(&run, "policy_id"), &st(&run, "host_id"), &st(&run, "content_hash")).await?;
    }
    Ok(())
}

/// A check found drift on a policy set to auto-fix: ask for the fix in the name of whoever
/// wrote the version in force. At most once a day per host and version.
pub async fn maybe_auto_fix(s: &S, policy_id: &str, host_id: &str, content_hash: &str) -> Res<()> {
    let waiting = {
        let mut conn = s.db.acquire().await.db()?;
        let conn = &mut *conn;
        let Some(policy) = get_policy(conn, policy_id).await? else { return Ok(()) };
        if st(&policy, "drift_action") != "auto_fix" {
            return Ok(());
        }
        let Some(v) = version_row(conn, policy_id, db::i(&policy, "current_version")).await? else { return Ok(()) };
        if st(&v, "content_hash") != content_hash {
            return Ok(());
        }
        let recent = sqlx::query("SELECT * FROM posture_policy_requests WHERE policy_id=$1 AND content_hash=$2 AND created_at >= $3")
            .bind(policy_id)
            .bind(content_hash)
            .bind(Utc::now() - Duration::days(1))
            .fetch_all(&mut *conn)
            .await
            .db()?;
        let recent: Vec<pure::RecentRequest> = recent
            .iter()
            .map(db::row_map)
            .map(|r| pure::RecentRequest { host_ids: strs(r.get("host_ids")), status: st(&r, "status"), kind: st(&r, "kind") })
            .collect();
        if pure::auto_fix_suppressed(&recent, host_id) {
            return Ok(());
        }
        if live_run(conn, policy_id, host_id, "apply").await?.is_some() {
            return Ok(());
        }
        let req = create_request(
            conn,
            &policy,
            "auto_fix",
            &[host_id.to_string()],
            "drift found by a check; the policy is set to auto-fix",
            &st(&v, "created_by"),
            &st(&v, "created_by_name"),
            true,
        )
        .await?;
        st(&req, "status") == "pending_approval"
    };
    if waiting {
        notify(s, "A server policy fix is waiting for approval", policy_id).await;
    }
    Ok(())
}

// ── nightly sweep ────────────────────────────────────────────────────────────

/// Once a day after the configured time: one check per covered host and policy.
pub async fn schedule_nightly(s: &S, at: DateTime<Utc>) -> Res<i64> {
    let start = match pure::nightly_start(&s.cfg.posture_policy_check_time, &s.cfg.posture_policy_check_timezone, at) {
        NightlyStart::Off => return Ok(0),
        NightlyStart::Invalid => {
            tracing::error!(target: "app.policy_engine", "POSTURE_POLICY_CHECK_TIME/TIMEZONE is invalid");
            return Ok(0);
        }
        NightlyStart::Crash(m) => {
            tracing::error!(target: "app.policy_engine", "nightly policy scheduling failed: {}", m);
            return Err(Fail::Unhandled);
        }
        NightlyStart::Start(x) => x,
    };
    {
        let done = NIGHTLY_DONE.lock().unwrap_or_else(|e| e.into_inner());
        if !pure::nightly_due(at, &start, done.as_ref()) {
            return Ok(0);
        }
    }
    let set_done = |x: &LocalStart| *NIGHTLY_DONE.lock().unwrap_or_else(|e| e.into_inner()) = Some(x.clone());
    let mut tx = s.db.begin().await.db()?;
    let done: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_policy_runs WHERE \"trigger\"='nightly' AND created_at >= $1")
        .bind(start.utc)
        .fetch_one(&mut *tx)
        .await
        .db()?;
    if done > 0 {
        set_done(&start);
        return Ok(0);
    }
    let policies = all(&mut tx, "SELECT * FROM posture_policies ORDER BY name", &[]).await?;
    if policies.is_empty() {
        set_done(&start);
        return Ok(0);
    }
    let ids: Vec<String> = policies.iter().map(|p| st(p, "id")).collect();
    let cover = coverage(s, &mut tx, Some(&ids)).await?;
    let step = Duration::seconds(s.cfg.posture_policy_check_stagger_seconds.max(0));
    let mut n: i64 = 0;
    for p in &policies {
        let pid = st(p, "id");
        let empty = BTreeSet::new();
        let cov = cover.get(&pid).unwrap_or(&empty);
        for row in all(&mut tx, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1", &[&pid]).await? {
            if !cov.contains(&st(&row, "host_id")) {
                sqlx::query("DELETE FROM posture_policy_hosts WHERE id=$1").bind(st(&row, "id")).execute(&mut *tx).await.db()?;
            }
        }
        if cov.is_empty() {
            continue;
        }
        let by = one(&mut tx, "SELECT * FROM posture_policy_assignments WHERE policy_id=$1 ORDER BY created_at LIMIT 1", &[&pid]).await?.ok_or(Fail::Unhandled)?;
        for hid in cov {
            if enqueue_check(&mut tx, p, hid, "nightly", &st(&by, "created_by"), &st(&by, "created_by_name"), Some(at + step * n as i32)).await?.is_some() {
                n += 1;
            }
        }
    }
    tx.commit().await.db()?;
    set_done(&start);
    tracing::info!(target: "app.policy_engine", "nightly policy check: {} run(s) scheduled", n);
    Ok(n)
}

// ── loop ─────────────────────────────────────────────────────────────────────

pub async fn tick(s: &S) {
    if !clients::module_enabled(s, "server_policy").await {
        return;
    }
    let _g = TICK_LOCK.lock().await;
    if schedule_nightly(s, Utc::now()).await.is_err() {
        tracing::error!(target: "app.policy_engine", "nightly policy scheduling failed");
    }
    let lists: Res<(Vec<String>, Vec<String>)> = async {
        let mut conn = s.db.acquire().await.db()?;
        let due: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_policy_runs WHERE status='scheduled' AND not_before <= $1 ORDER BY not_before LIMIT 50")
            .bind(Utc::now())
            .fetch_all(&mut *conn)
            .await
            .db()?;
        let live: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_policy_runs WHERE status IN ('queued','awaiting_approval','running')")
            .fetch_all(&mut *conn)
            .await
            .db()?;
        Ok((due, live))
    }
    .await;
    let Ok((due, live)) = lists else {
        tracing::error!(target: "app.policy_engine", "policy tick failed");
        return;
    };
    let mut cover = None;
    if !due.is_empty() {
        let c: Res<Cover> = async {
            let mut conn = s.db.acquire().await.db()?;
            coverage(s, &mut conn, None).await
        }
        .await;
        match c {
            Ok(c) => cover = Some(c),
            Err(_) => {
                tracing::warn!(target: "app.policy_engine", "inventory unavailable; policy runs wait");
                return;
            }
        }
    }
    for rid in &due {
        if dispatch(s, rid, cover.as_ref()).await.is_err() {
            tracing::error!(target: "app.policy_engine", "policy run {} could not be dispatched", rid);
        }
    }
    for rid in &live {
        if poll(s, rid).await.is_err() {
            tracing::error!(target: "app.policy_engine", "policy run {} could not be polled", rid);
        }
    }
}

/// Start the background loop.
pub fn spawn(s: &S) {
    let s = s.clone();
    tokio::spawn(async move {
        let interval = s.cfg.posture_rollout_tick_seconds.max(1) as u64;
        loop {
            tick(&s).await;
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        }
    });
}
