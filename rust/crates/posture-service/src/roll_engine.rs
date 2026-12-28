//! The rollout engine proper (app/rollout_engine.py from `_job` on): every host step, the
//! rollout state machine (windows, waves, soak, halt, completion), package operations outside
//! a rollout and the Zabbix maintenance keep-alive. All state is in the database.
//!
//! Python works on ORM objects and commits them; here a row is a JSON map with the columns it
//! changed (`Row::dirty`), and `Sess::commit` writes exactly those columns plus the events
//! added since the last commit, in one transaction (expire_on_commit=False: the in-memory row
//! stays what the code made of it).

use super::{approval_of, config_of, lock, LIVE_ROLLOUT};
use crate::clients::{self, UpstreamError};
use crate::db::{row_map, Dbx};
use crate::fapi::Fail;
use crate::pyval::{py_str, truthy};
use crate::rollout_core as core;
use crate::state::S;
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use std::sync::OnceLock;

type Obj = Map<String, Value>;

const STEPS: [&str; 13] = [
    "proxy", "repos", "precheck", "maintenance", "drain", "patch", "facts", "reboot", "postcheck", "rescan", "undrain", "release",
    "finish",
];
const DONE: [&str; 6] = ["success", "failed", "error", "cancelled", "rejected", "timeout"];
const BUSY_RETRY: [u16; 6] = [0, 409, 500, 502, 503, 504];
const MAX_TRIES: i64 = 10;
const RELAUNCH_AFTER_S: i64 = 60;
const SCAN_WAIT_MIN: i64 = 10;
const MAINTENANCE_MINUTES: i64 = 360;
const MAX_PLAYBOOK_CHANGES: usize = 500;
const PLAYBOOK_GRACE_MIN: i64 = 2;
const IN_FLIGHT: [&str; 3] = ["queued", "running", "awaiting_approval"];

static NULL: Value = Value::Null;

fn now() -> DateTime<Utc> {
    super::now()
}

fn iso(dt: DateTime<Utc>) -> String {
    core::isoformat(dt)
}

fn from_iso(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Utc))
}

fn g<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&NULL)
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn lines_of(run: &Value) -> Vec<String> {
    match run.get("output_lines") {
        Some(Value::Array(a)) => a.iter().map(py_str).collect(),
        _ => vec![],
    }
}

/// How a step ends early: `StepFailed` (the host fails / rolls back) or any other exception
/// (logged; the transaction is not committed).
#[derive(Debug)]
enum E {
    Failed(String),
    Other(String),
}

impl From<Fail> for E {
    fn from(f: Fail) -> Self {
        E::Other(format!("{f:?}"))
    }
}

type R<T> = Result<T, E>;

fn failed<T>(m: impl Into<String>) -> R<T> {
    Err(E::Failed(m.into()))
}

fn other<T>(m: impl Into<String>) -> R<T> {
    Err(E::Other(m.into()))
}

// ── rows ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Row {
    table: &'static str,
    m: Obj,
    dirty: Vec<String>,
}

impl Row {
    fn get(&self, k: &str) -> &Value {
        self.m.get(k).unwrap_or(&NULL)
    }
    fn s(&self, k: &str) -> String {
        match self.get(k) {
            Value::String(s) => s.clone(),
            _ => String::new(),
        }
    }
    fn set(&mut self, k: &str, v: Value) {
        if self.m.get(k) != Some(&v) && !self.dirty.iter().any(|d| d == k) {
            self.dirty.push(k.to_string());
        }
        self.m.insert(k.to_string(), v);
    }
    /// `_set(rh, field, **kv)`: a new dict, keys kept in place, new keys at the end.
    fn set_in(&mut self, field: &str, kv: Vec<(&str, Value)>) {
        let mut d = match self.get(field) {
            Value::Object(o) => o.clone(),
            _ => Obj::new(),
        };
        for (k, v) in kv {
            d.insert(k.to_string(), v);
        }
        self.set(field, Value::Object(d));
    }
    /// `{k: v for k, v in rh.runs.items() if k != key}`
    fn drop_key(&mut self, field: &str, key: &str) {
        let d: Obj = match self.get(field) {
            Value::Object(o) => o.iter().filter(|(k, _)| k.as_str() != key).map(|(k, v)| (k.clone(), v.clone())).collect(),
            _ => Obj::new(),
        };
        self.set(field, Value::Object(d));
    }
    fn data(&self, k: &str) -> &Value {
        g(self.get("data"), k)
    }
    fn plan(&self, k: &str) -> &Value {
        g(self.get("plan"), k)
    }
}

fn kind(col: &str) -> &'static str {
    match col {
        "plan" | "accountable_ids" | "runs" | "data" | "checks" | "args" | "result" => "json",
        "soak_until" | "approved_at" | "created_at" | "started_at" | "finished_at" | "step_started_at" => "ts",
        "drained" | "changed" => "bool",
        "current_wave" | "wave" | "attempt" => "int",
        _ => "text",
    }
}

async fn write_row(conn: &mut PgConnection, row: &Row) -> R<()> {
    if row.dirty.is_empty() {
        return Ok(());
    }
    let mut sets = vec![];
    let mut vals: Vec<Option<String>> = vec![];
    for (i, c) in row.dirty.iter().enumerate() {
        let k = kind(c);
        let cast = match k {
            "json" => "::text::json",
            "ts" => "::text::timestamptz",
            "bool" => "::text::boolean",
            "int" => "::text::integer",
            _ => "",
        };
        sets.push(format!("\"{c}\"=${}{cast}", i + 1));
        let v = row.get(c);
        vals.push(match (k, v) {
            ("json", v) => Some(crate::pyval::dumps_db(v)),
            (_, Value::Null) => None,
            (_, Value::String(s)) => Some(s.clone()),
            (_, Value::Bool(b)) => Some(b.to_string()),
            (_, v) => Some(v.to_string()),
        });
    }
    let sql = format!("UPDATE {} SET {} WHERE id=${}", row.table, sets.join(","), vals.len() + 1);
    let mut q = sqlx::query(&sql);
    for v in vals {
        q = q.bind(v);
    }
    q.bind(row.s("id")).execute(conn).await.db()?;
    Ok(())
}

async fn load(s: &S, table: &'static str, id: &str) -> R<Option<Row>> {
    let r = sqlx::query(&format!("SELECT * FROM {table} WHERE id=$1")).bind(id).fetch_optional(&s.db).await.db()?;
    Ok(r.map(|r| Row { table, m: row_map(&r), dirty: vec![] }))
}

struct Ev {
    rid: String,
    host: Option<String>,
    event: String,
    detail: String,
}

/// The session: the events added since the last commit.
struct Sess {
    s: S,
    events: Vec<Ev>,
}

impl Sess {
    fn new(s: &S) -> Self {
        Sess { s: s.clone(), events: vec![] }
    }
    fn ev(&mut self, rid: &str, event: &str, host: Option<&str>, detail: &str) {
        self.events.push(Ev { rid: rid.into(), host: host.map(String::from), event: event.into(), detail: detail.into() });
    }
    async fn commit(&mut self, rows: &mut [&mut Row]) -> R<()> {
        if self.events.is_empty() && rows.iter().all(|r| r.dirty.is_empty()) {
            return Ok(());
        }
        let mut tx = self.s.db.begin().await.db()?;
        for r in rows.iter() {
            write_row(&mut tx, r).await?;
        }
        for e in std::mem::take(&mut self.events) {
            super::add_event(&mut tx, &e.rid, &e.event, e.host.as_deref(), "", &e.detail).await?;
        }
        tx.commit().await.db()?;
        for r in rows.iter_mut() {
            r.dirty.clear();
        }
        Ok(())
    }
}

fn host_plan(r: &Row, host_id: &str) -> R<Value> {
    match r.plan("hosts") {
        Value::Array(a) => match a.iter().find(|h| g(h, "host_id").as_str() == Some(host_id)) {
            Some(h) => Ok(h.clone()),
            None => other("StopIteration"),
        },
        _ => other("plan has no hosts"),
    }
}

fn raw_cfg(r: &Row) -> Obj {
    r.plan("config").as_object().cloned().unwrap_or_default()
}

fn cs(cfg: &Obj, k: &str) -> String {
    py_str(cfg.get(k).unwrap_or(&NULL))
}

fn ct(cfg: &Obj, k: &str) -> bool {
    truthy(cfg.get(k).unwrap_or(&NULL))
}

fn ci(cfg: &Obj, k: &str) -> i64 {
    cfg.get(k).and_then(|v| v.as_i64()).unwrap_or(0)
}

fn add_checks(rh: &mut Row, phase: &str, checks: &[Value]) {
    let mut all = match rh.get("checks") {
        Value::Array(a) => a.clone(),
        _ => vec![],
    };
    for c in checks {
        let mut m = Obj::new();
        m.insert("phase".into(), json!(phase));
        if let Value::Object(o) = c {
            for (k, v) in o {
                m.insert(k.clone(), v.clone());
            }
        }
        all.push(Value::Object(m));
    }
    rh.set("checks", Value::Array(all));
}

fn fail_on(checks: &[Value], prefix: &str) -> R<()> {
    let bad = core::failed(checks);
    if bad.is_empty() {
        return Ok(());
    }
    let parts: Vec<String> = bad.iter().map(|c| format!("{} ({})", py_str(g(c, "name")), py_str(g(c, "detail")))).collect();
    failed(format!("{prefix}{}", parts.join("; ")))
}

fn go(rh: &mut Row, step: &str) {
    rh.set("step", json!(step));
    rh.set("step_started_at", json!(iso(now())));
}

fn tail(run: &Value, n: usize) -> String {
    let lines: Vec<String> = lines_of(run)
        .into_iter()
        .map(|x| match x.split_once("] ") {
            Some((_, b)) => b.to_string(),
            None => x,
        })
        .filter(|x| !x.is_empty() && !x.starts_with("SEYALRUN-") && x.chars().count() < 300 && x.contains(' '))
        .collect();
    let from = lines.len().saturating_sub(n);
    let t = clip(&lines[from..].join(" / "), 600);
    if t.is_empty() {
        format!("exit code {}", py_str(run.get("exit_code").unwrap_or(&NULL)))
    } else {
        t
    }
}

/// `finish_host` on the in-memory rows.
fn finish_host(x: &mut Sess, r: &Row, rh: &mut Row, status: &str, error: &str) {
    rh.set("status", json!(status));
    rh.set("finished_at", json!(iso(now())));
    if !error.is_empty() {
        rh.set("error", json!(clip(error, 4000)));
    }
    let held = truthy(rh.get("drained")) || truthy(rh.get("maintenance_id"));
    if !(held || (status == "failed" && LIVE_ROLLOUT.contains(&r.s("status").as_str()))) {
        rh.set("active_host_id", Value::Null);
    }
    let (rid, hid) = (r.s("id"), rh.s("host_id"));
    x.ev(&rid, &format!("host_{status}"), Some(&hid), error);
}

// ── upstream calls (clients.host_op_run / hook_run / zabbix / notify) ─────────

fn accountable(r: &Row) -> Value {
    match r.get("accountable_ids") {
        Value::Array(a) => Value::Array(a.clone()),
        _ => json!([]),
    }
}

async fn host_op_run(s: &S, action: &str, op: &str, args: &Value, host_id: &str, token: &str, requested_by: &str, approval: Option<Value>, acc: Value) -> Result<Value, UpstreamError> {
    let acc = if truthy(&acc) { acc } else { json!([]) };
    let body = json!({"action": action, "op": op, "args": args, "host_id": host_id, "token": token,
                      "requested_by": requested_by, "approval": approval.unwrap_or(Value::Null), "accountable_user_ids": acc});
    clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/posture/host-runs", Some(requested_by), Some(&body), &[], 30.0).await
}

async fn hook_run(s: &S, template_id: &Value, expect_updated_at: &Value, host_id: &str, requested_by: &str, approval: Option<Value>, acc: Value, extra: Option<Value>, timeout: Option<i64>) -> Result<Value, UpstreamError> {
    let acc = if truthy(&acc) { acc } else { json!([]) };
    let mut body = json!({"job_template_id": template_id, "expect_updated_at": expect_updated_at, "host_id": host_id,
                          "requested_by": requested_by, "approval": approval.unwrap_or(Value::Null), "accountable_user_ids": acc});
    if let Some(e) = extra.filter(truthy) {
        body["extra_vars"] = e;
    }
    if let Some(t) = timeout.filter(|t| *t != 0) {
        body["timeout_minutes"] = json!(t);
    }
    clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/posture/hook-runs", Some(requested_by), Some(&body), &[], 30.0).await
}

async fn zabbix(s: &S, method: &str, path: &str, body: Option<&Value>, params: &[(&str, String)]) -> Result<Value, UpstreamError> {
    clients::call(s, method, &s.cfg.zabbix_integration_service_url, "zabbix-integration-service", &format!("/api/v1/internal/zabbix{path}"), None, body, params, 30.0).await
}

/// Best effort: a rollout must not stop because a notification could not be sent.
async fn notify(s: &S, user_id: &str, severity: &str, title: &str, message: &str, source_id: &str) {
    let body = json!({"user_id": user_id, "severity": severity, "title": clip(title, 300), "message": clip(message, 2000),
                      "source_type": "patch_rollout", "source_id": source_id});
    if let Err(e) = clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/notifications", None, Some(&body), &[], 30.0).await {
        tracing::error!(target: "app.clients", "notification failed: {}", e.detail);
    }
}

// ── jobs ─────────────────────────────────────────────────────────────────────

enum Start {
    Op { action: &'static str, op: &'static str, args: Value },
    Hook { template_id: Value, expect_updated_at: Value, extra: Option<Value>, timeout: Option<i64> },
}

async fn start(x: &Sess, r: &Row, rh: &Row, key: &str, st: &Start) -> Result<Value, UpstreamError> {
    let created_by = r.s("created_by");
    match st {
        Start::Op { action, op, args } => {
            let token = format!("{}-{}-{key}", rh.s("id"), py_str(rh.get("attempt")));
            host_op_run(&x.s, action, op, args, &rh.s("host_id"), &token, &created_by, approval_of(&r.m), accountable(r)).await
        }
        Start::Hook { template_id, expect_updated_at, extra, timeout } => {
            hook_run(&x.s, template_id, expect_updated_at, &rh.s("host_id"), &created_by, approval_of(&r.m), accountable(r), extra.clone(), *timeout).await
        }
    }
}

async fn launch(x: &mut Sess, r: &Row, rh: &mut Row, key: &str, st: &Start, once: bool, tries: i64) -> R<()> {
    if once {
        rh.set_in("runs", vec![(key, json!({"run_id": null, "tries": tries, "at": iso(now())}))]);
    }
    x.commit(&mut [rh]).await?;
    match start(x, r, rh, key, st).await {
        Err(e) => {
            if BUSY_RETRY.contains(&e.status) && !(once && [0, 409, 504].contains(&e.status)) {
                rh.set_in("data", vec![("last_wait", json!(clip(&e.detail, 300)))]);
                if once {
                    rh.drop_key("runs", key);
                }
                return Ok(());
            }
            failed(e.detail)
        }
        Ok(run) => {
            let Some(id) = run.get("run_id") else { return other("KeyError: 'run_id'") };
            rh.set_in("runs", vec![(key, json!({"run_id": id, "tries": tries, "at": iso(now())}))]);
            Ok(())
        }
    }
}

/// `_job`: start the run for `key` once, then poll it. The finished run, or None while waiting.
async fn job(x: &mut Sess, r: &Row, rh: &mut Row, key: &str, st: Start, once: bool) -> R<Option<Value>> {
    let Some(rec) = rh.get("runs").get(key).cloned() else {
        launch(x, r, rh, key, &st, once, 1).await?;
        return Ok(None);
    };
    if !truthy(g(&rec, "run_id")) {
        return failed(format!("the service stopped while starting the {key} run; check whether it ran on the host"));
    }
    x.commit(&mut [rh]).await?;
    let run = match clients::job_run(&x.s, &py_str(g(&rec, "run_id"))).await {
        Err(_) => return Ok(None),
        Ok(None) => return failed("the job run no longer exists in automation-service"),
        Ok(Some(v)) => v,
    };
    let status = g(&run, "status").as_str().map(String::from);
    let st_s = status.as_deref().unwrap_or("");
    if st_s == "cancelled" || st_s == "rejected" {
        return failed(format!("the {key} run was {st_s}; check the host before retrying"));
    }
    let lost = (st_s == "error" || st_s == "timeout") && !once;
    if status.is_some() && DONE.contains(&st_s) && !lost {
        return Ok(Some(run));
    }
    let relaunch = lost
        || (status.as_deref() != Some("pending_approval")
            && !truthy(g(&run, "live"))
            && match from_iso(g(&rec, "at")) {
                Some(at) => now() - at > Duration::seconds(RELAUNCH_AFTER_S),
                None => return other("KeyError: 'at'"),
            });
    if relaunch {
        if once {
            return failed(format!("the {key} run was interrupted; check the host before retrying"));
        }
        let tries = g(&rec, "tries").as_i64().unwrap_or(0);
        if tries >= MAX_TRIES {
            return failed(format!("the {key} run stopped responding"));
        }
        launch(x, r, rh, key, &st, once, tries + 1).await?;
    }
    Ok(None)
}

async fn host_job(x: &mut Sess, r: &Row, rh: &mut Row, key: &str, action: &'static str, op: &'static str, args: Value) -> R<Option<Value>> {
    job(x, r, rh, key, Start::Op { action, op, args }, false).await
}

fn status_of(run: &Value) -> &str {
    g(run, "status").as_str().unwrap_or("")
}

// ── steps ────────────────────────────────────────────────────────────────────

async fn step_proxy(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let plan = host_plan(r, &rh.s("host_id"))?;
    let Some(px) = plan.get("proxy") else { return Ok(true) };
    let (op, args) = if truthy(px) {
        let mut p = Obj::new();
        for k in ["url", "families", "no_proxy", "credential_id", "scope"] {
            match px.get(k) {
                Some(v) => p.insert(k.into(), v.clone()),
                None => return other(format!("KeyError: '{k}'")),
            };
        }
        ("proxy_apply", json!({"proxy": p}))
    } else {
        ("proxy_remove", json!({"only": "rollout"}))
    };
    let Some(run) = host_job(x, r, rh, "proxy", "package_ops", op, args).await? else { return Ok(false) };
    if status_of(&run) != "success" {
        return failed(format!("the package proxy could not be set: {}", tail(&run, 3)));
    }
    Ok(true)
}

async fn release_proxy(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let plan = host_plan(r, &rh.s("host_id"))?;
    let px = g(&plan, "proxy");
    if !truthy(px) || g(px, "scope").as_str() != Some("rollout") || rh.get("runs").get("proxy").is_none() {
        return Ok(true);
    }
    let (rid, hid) = (r.s("id"), rh.s("host_id"));
    match host_job(x, r, rh, "proxy_release", "package_ops", "proxy_remove", json!({"only": "rollout"})).await {
        Err(E::Failed(m)) => {
            x.ev(&rid, "proxy_not_removed", Some(&hid), &m);
            Ok(true)
        }
        Err(e) => Err(e),
        Ok(None) => Ok(false),
        Ok(Some(run)) => {
            if status_of(&run) != "success" {
                x.ev(&rid, "proxy_not_removed", Some(&hid), &tail(&run, 3));
            }
            Ok(true)
        }
    }
}

async fn step_repos(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let plan = host_plan(r, &rh.s("host_id"))?;
    let repos = if truthy(g(&plan, "repos")) { g(&plan, "repos").clone() } else { json!([]) };
    let Some(run) = host_job(x, r, rh, "repos", "package_ops", "repo_apply", json!({"repos": repos})).await? else { return Ok(false) };
    if status_of(&run) != "success" {
        return failed(format!("mirror repos could not be applied: {}", tail(&run, 3)));
    }
    Ok(true)
}

async fn snapshot(x: &mut Sess, r: &Row, rh: &mut Row, key: &str, phase: &str) -> R<Option<Obj>> {
    let args = Value::Object(core::snapshot_args(&config_of(&r.m), phase));
    let Some(run) = host_job(x, r, rh, key, "host_reboot", "snapshot", args).await? else { return Ok(None) };
    if status_of(&run) != "success" {
        return failed(format!("the host state could not be read: {}", tail(&run, 3)));
    }
    match core::parse_snapshot(&lines_of(&run)) {
        Ok(s) => Ok(Some(s)),
        Err(e) => failed(e.to_string()),
    }
}

/// Open Zabbix problems, or None when Zabbix is not usable for this host. The caller commits
/// first (Python commits inside).
async fn problems(x: &mut Sess, r: &Row, rh: &mut Row) -> R<Option<Vec<Value>>> {
    let cfg = config_of(&r.m);
    if cs(&cfg, "zabbix") == "off" {
        return Ok(None);
    }
    let params = [("host_id", rh.s("host_id")), ("min_severity", py_str(cfg.get("zabbix_min_severity").unwrap_or(&NULL)))];
    match zabbix(&x.s, "GET", "/problems", None, &params).await {
        Ok(res) => match res.get("problems") {
            Some(Value::Array(a)) => Ok(Some(a.clone())),
            Some(Value::Null) | None => other("KeyError: 'problems'"),
            Some(_) => other("problems is not a list"),
        },
        Err(e) => {
            if cs(&cfg, "zabbix") == "required" {
                return failed(format!("Zabbix is required and unavailable: {}", e.detail));
            }
            rh.set_in("data", vec![("zabbix_note", json!(clip(&e.detail, 300)))]);
            Ok(None)
        }
    }
}

fn str_set(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    if let Value::Array(a) = v {
        for x in a {
            let s = py_str(x);
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

async fn step_precheck(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let cfg = config_of(&r.m);
    let hid = rh.s("host_id");
    if !truthy(rh.data("pre_basic_done")) {
        let Some(snap) = snapshot(x, r, rh, "precheck", "pre").await? else { return Ok(false) };
        let mut checks = core::precheck(&snap, &cfg);
        let probs = if ct(&cfg, "pre_checks") || ct(&cfg, "post_checks") {
            x.commit(&mut [rh]).await?;
            problems(x, r, rh).await?
        } else {
            None
        };
        if ct(&cfg, "pre_checks") {
            match &probs {
                None => {
                    let note = rh.data("zabbix_note");
                    let d = if truthy(note) { py_str(note) } else { "Zabbix checks are off".into() };
                    checks.push(core::check("no open Zabbix problems", None, &d));
                }
                Some(p) => {
                    let names: Vec<String> = p.iter().take(5).map(|q| py_str(g(q, "name"))).collect();
                    checks.push(core::check("no open Zabbix problems", Some(p.is_empty()), &names.join("; ")));
                }
            }
        }
        let plan = host_plan(r, &hid)?;
        let Some(cl) = plan.get("clusters") else { return other("KeyError: 'clusters'") };
        let mine = str_set(cl);
        if !mine.is_empty() && ct(&cfg, "pre_checks") && ct(&cfg, "pre_cluster") {
            let mut peers: Vec<String> = vec![];
            if let Value::Array(hs) = r.plan("hosts") {
                for h in hs {
                    let h_id = py_str(g(h, "host_id"));
                    if h_id == hid {
                        continue;
                    }
                    let Some(hc) = h.get("clusters") else { return other("KeyError: 'clusters'") };
                    if str_set(hc).iter().any(|c| mine.contains(c)) {
                        peers.push(h_id);
                    }
                }
            }
            let want = if peers.is_empty() { vec![String::new()] } else { peers.clone() };
            let rows = sqlx::query("SELECT status, drained FROM posture_rollout_hosts WHERE rollout_id=$1 AND host_id = ANY($2)")
                .bind(r.s("id"))
                .bind(&want)
                .fetch_all(&x.s.db)
                .await
                .db()?;
            let bad = rows
                .iter()
                .map(row_map)
                .filter(|p| matches!(crate::db::s(p, "status").as_str(), "running" | "failed") || crate::db::b(p, "drained"))
                .count();
            checks.push(core::check("cluster peers healthy", Some(bad == 0), &format!("{bad} of {} peers running, failed or drained", peers.len())));
        }
        add_checks(rh, "pre", &checks);
        let before: Vec<Value> = probs.unwrap_or_default().iter().map(|p| g(p, "trigger_id").clone()).collect();
        let first = rh.data("snapshot_first").clone();
        let sb = if truthy(&first) { first } else { Value::Object(snap) };
        rh.set_in("data", vec![("problems_before", Value::Array(before)), ("snapshot_before", sb), ("pre_basic_done", json!(true))]);
        fail_on(&checks, "pre-check failed: ")?;
    }
    if ct(&cfg, "pre_checks") && ct(&cfg, "pre_repo_reachable") && !truthy(rh.data("pre_repo_done")) {
        let plan = host_plan(r, &hid)?;
        let mode = if truthy(g(&plan, "repos")) { "managed" } else { "host" };
        let Some(run) = host_job(x, r, rh, "repocheck", "package_ops", "refresh", json!({"repo_mode": mode})).await? else { return Ok(false) };
        let ok = status_of(&run) == "success";
        let c = core::check("repositories reachable", Some(ok), &if ok { "metadata refreshed".into() } else { tail(&run, 3) });
        add_checks(rh, "pre", std::slice::from_ref(&c));
        rh.set_in("data", vec![("pre_repo_done", json!(true))]);
        fail_on(&[c], "pre-check failed: ")?;
    }
    let pref = r.plan("pre_playbook").clone();
    if ct(&cfg, "pre_checks") && truthy(&pref) && !truthy(rh.data("pre_playbook_done")) {
        let t = ci(&cfg, "pre_playbook_timeout");
        if playbook(x, r, rh, "pre", &pref, t).await?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn pb_ok(v: &Value, rx: &regex::Regex) -> bool {
    v.as_str().is_some_and(|s| rx.is_match(s))
}

/// `playbook_changes`: only plain names and versions reach a health-check playbook.
pub fn playbook_changes(changes: &Value) -> Vec<Value> {
    static RX: OnceLock<(regex::Regex, regex::Regex, regex::Regex)> = OnceLock::new();
    let (name, arch, ver) = RX.get_or_init(|| {
        (
            regex::Regex::new(r"^[A-Za-z0-9._+-]{1,200}$").unwrap(),
            regex::Regex::new(r"^[A-Za-z0-9_]{0,20}$").unwrap(),
            regex::Regex::new(r"^[A-Za-z0-9._+:~^-]{1,200}$").unwrap(),
        )
    });
    let mut out = vec![];
    if let Value::Array(a) = changes {
        for c in a {
            let Value::Object(_) = c else { continue };
            let (n, ar, old, new) = (g(c, "name"), g(c, "arch"), g(c, "old"), g(c, "new"));
            if !(pb_ok(n, name) && pb_ok(ar, arch)) {
                continue;
            }
            if ![old, new].iter().all(|v| v.is_null() || pb_ok(v, ver)) {
                continue;
            }
            out.push(json!({"name": n, "arch": ar, "old": old, "new": new}));
        }
    }
    out.truncate(MAX_PLAYBOOK_CHANGES);
    out
}

/// A health-check playbook on this host. None while it runs.
async fn playbook(x: &mut Sess, r: &Row, rh: &mut Row, phase: &str, pref: &Value, timeout_minutes: i64) -> R<Option<bool>> {
    let key = format!("{phase}_playbook");
    let mut extra = json!({"seyalrun_phase": phase, "seyalrun_rollout_id": r.s("id")});
    if phase == "post" {
        extra["seyalrun_changes"] = Value::Array(playbook_changes(rh.data("changes")));
    }
    let (Some(tid), Some(upd)) = (pref.get("id"), pref.get("updated_at")) else { return other("KeyError: playbook ref") };
    let st = Start::Hook { template_id: tid.clone(), expect_updated_at: upd.clone(), extra: Some(extra), timeout: Some(timeout_minutes) };
    let pname = py_str(g(pref, "name"));
    let Some(run) = job(x, r, rh, &key, st, true).await? else {
        let rec = rh.get("runs").get(&key).cloned().unwrap_or(json!({}));
        if truthy(g(&rec, "at")) {
            let at = from_iso(g(&rec, "at")).ok_or(E::Other("bad at".into()))?;
            if now() - at > Duration::minutes(timeout_minutes) + Duration::minutes(PLAYBOOK_GRACE_MIN) {
                let c = core::check(&format!("{phase}-check playbook {pname}"), Some(false), &format!("did not finish within {timeout_minutes} min"));
                add_checks(rh, phase, std::slice::from_ref(&c));
                rh.set_in("data", vec![(&format!("{key}_done"), json!(true))]);
                fail_on(&[c], &format!("{phase}-check failed: "))?;
            }
        }
        return Ok(None);
    };
    let ok = status_of(&run) == "success";
    let all: Vec<String> = lines_of(&run)
        .into_iter()
        .map(|x| match x.split_once("] ") {
            Some((_, b)) => b.to_string(),
            None => x,
        })
        .collect();
    let lines: Vec<Value> = all[all.len().saturating_sub(200)..].iter().map(|l| json!(clip(l, 500))).collect();
    let c = core::check(&format!("{phase}-check playbook {pname}"), Some(ok), &if ok { "passed".into() } else { tail(&run, 3) });
    add_checks(rh, phase, std::slice::from_ref(&c));
    let (k1, k2) = (format!("{key}_done"), format!("{key}_output"));
    rh.set_in("data", vec![(&k1, json!(true)), (&k2, Value::Array(lines))]);
    fail_on(&[c], &format!("{phase}-check failed: "))?;
    Ok(Some(true))
}

/// One maintenance per host in a rollout (retries reuse it), extended while needed.
async fn open_maintenance(s: &S, rh: &mut Row) -> R<Result<(), UpstreamError>> {
    let body = json!({"host_id": rh.s("host_id"), "reference": rh.s("id"), "minutes": MAINTENANCE_MINUTES,
                      "description": "Opened by a SeyalRun patch rollout"});
    match zabbix(s, "POST", "/maintenance", Some(&body), &[]).await {
        Err(e) => Ok(Err(e)),
        Ok(res) => {
            let Some(mid) = res.get("maintenance_id") else { return other("KeyError: 'maintenance_id'") };
            rh.set("maintenance_id", json!(py_str(mid)));
            rh.set_in("data", vec![("maintenance_until", json!(iso(now() + Duration::minutes(MAINTENANCE_MINUTES))))]);
            Ok(Ok(()))
        }
    }
}

/// A host still being worked on, or waiting for a person after a failure, must not drift
/// out of maintenance.
async fn extend_maintenance(s: &S) -> R<()> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_rollout_hosts WHERE maintenance_id IS NOT NULL").fetch_all(&s.db).await.db()?;
    for rid in ids {
        let _g = lock(&rid).await;
        let mut x = Sess::new(s);
        let Some(mut rh) = load(s, "posture_rollout_hosts", &rid).await? else { continue };
        let until = if truthy(rh.get("maintenance_id")) { rh.data("maintenance_until").clone() } else { Value::Null };
        if !truthy(&until) {
            continue;
        }
        let Some(u) = from_iso(&until) else { return other("bad maintenance_until") };
        if u - now() > Duration::minutes(MAINTENANCE_MINUTES / 2) {
            continue;
        }
        if let Err(e) = open_maintenance(s, &mut rh).await? {
            tracing::error!(target: "app.rollout_engine", "maintenance of rollout host {} not extended: {}", rid, e.detail);
            rh.set_in("data", vec![("maintenance_until", json!(iso(now() + Duration::minutes(MAINTENANCE_MINUTES / 2 + 5))))]);
        }
        x.commit(&mut [&mut rh]).await?;
    }
    Ok(())
}

async fn step_maintenance(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let cfg = raw_cfg(r);
    let Some(z) = cfg.get("zabbix") else { return other("KeyError: 'zabbix'") };
    if z.as_str() == Some("off") {
        return Ok(true);
    }
    x.commit(&mut [rh]).await?;
    match open_maintenance(&x.s, rh).await? {
        Ok(()) => {
            let d = format!("maintenance {}", py_str(rh.get("maintenance_id")));
            add_checks(rh, "pre", &[core::check("Zabbix maintenance", Some(true), &d)]);
        }
        Err(e) => {
            if z.as_str() == Some("required") {
                return failed(format!("Zabbix maintenance could not be opened: {}", e.detail));
            }
            add_checks(rh, "pre", &[core::check("Zabbix maintenance", None, &e.detail)]);
        }
    }
    Ok(true)
}

async fn hook(x: &mut Sess, r: &Row, rh: &mut Row, which: &str) -> R<bool> {
    let h = r.plan(&format!("{which}_hook")).clone();
    if !truthy(&h) {
        return Ok(true);
    }
    let (Some(tid), Some(upd)) = (h.get("id"), h.get("updated_at")) else { return other("KeyError: hook ref") };
    let st = Start::Hook { template_id: tid.clone(), expect_updated_at: upd.clone(), extra: None, timeout: None };
    let Some(run) = job(x, r, rh, which, st, true).await? else { return Ok(false) };
    if status_of(&run) != "success" {
        return failed(format!("the {which} hook failed: {}", tail(&run, 3)));
    }
    Ok(true)
}

async fn step_drain(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    if !truthy(r.plan("drain_hook")) {
        return Ok(true);
    }
    rh.set("drained", json!(true));
    hook(x, r, rh, "drain").await
}

async fn step_patch(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let plan = host_plan(r, &rh.s("host_id"))?;
    let exact = cs(&raw_cfg(r), "versions") == "exact";
    let mut pkgs = vec![];
    if let Value::Array(ps) = g(&plan, "packages") {
        for p in ps {
            let arch = g(p, "arch");
            let a = if matches!(arch.as_str(), Some("") | Some("all") | Some("noarch")) { json!("") } else { arch.clone() };
            pkgs.push(json!({"name": g(p, "name"), "arch": a, "version": if exact { g(p, "target").clone() } else { json!("") }}));
        }
    } else {
        return other("KeyError: 'packages'");
    }
    if pkgs.is_empty() {
        return Ok(true);
    }
    if rh.get("runs").get("patch").is_none() {
        rh.set("changed", json!(true));
    }
    let mode = if truthy(g(&plan, "repos")) { "managed" } else { "host" };
    let Some(run) = host_job(x, r, rh, "patch", "package_ops", "upgrade", json!({"packages": pkgs, "repo_mode": mode})).await? else { return Ok(false) };
    match core::parse_changes(&lines_of(&run)) {
        Ok(ch) => {
            let prior = match rh.data("prior_changes") {
                Value::Array(a) => a.clone(),
                _ => vec![],
            };
            let changes = core::merge_changes(&prior, &core::pair_changes(&ch));
            let mut held: Vec<String> = str_set(ch.get("held").unwrap_or(&NULL));
            held.sort();
            let any = !changes.is_empty();
            rh.set_in("data", vec![("changes", Value::Array(changes)), ("held", json!(held))]);
            rh.set("changed", json!(any));
        }
        Err(e) => {
            if status_of(&run) == "success" {
                return failed(format!("the upgrade finished but {e}"));
            }
        }
    }
    if status_of(&run) != "success" && g(&run, "exit_code").as_f64() != Some(65.0) {
        return failed(format!("the upgrade failed: {}", tail(&run, 3)));
    }
    Ok(true)
}

/// Facts collected AFTER this call started. None while waiting.
async fn collect(x: &mut Sess, r: &Row, rh: &mut Row, key: &str) -> R<Option<Obj>> {
    let Some(rec) = rh.get("runs").get(key).cloned() else {
        x.commit(&mut [rh]).await?;
        let host = json!({"id": rh.s("host_id"), "name": rh.get("hostname"), "os_type": "linux"});
        let appr = approval_of(&r.m);
        match crate::collector::request_collection(&x.s, &[host], &r.s("created_by"), appr.as_ref()).await {
            Err(f) => {
                let d = match f {
                    Fail::Http(_, d) => d,
                    other => format!("{other:?}"),
                };
                rh.set_in("data", vec![("last_wait", json!(clip(&d, 300)))]);
            }
            Ok(runs) => {
                if let Some(first) = runs.first() {
                    if !truthy(g(first, "reused")) {
                        rh.set_in("runs", vec![(key, json!({"run_id": g(first, "run_id"), "tries": 1, "at": iso(now())}))]);
                    }
                }
            }
        }
        return Ok(None);
    };
    let row = sqlx::query("SELECT * FROM posture_hosts WHERE host_id=$1").bind(rh.s("host_id")).fetch_optional(&x.s.db).await.db()?;
    let Some(row) = row.map(|r| row_map(&r)) else { return Ok(None) };
    if IN_FLIGHT.contains(&crate::db::s(&row, "collect_state").as_str()) {
        return Ok(None);
    }
    if crate::db::s(&row, "last_result") == "failed" {
        let rk = format!("{key}_retries");
        let retries = rh.data(&rk).as_i64().unwrap_or(0) + 1;
        if retries < 3 {
            rh.set_in("data", vec![(&rk, json!(retries))]);
            rh.drop_key("runs", key);
            return Ok(None);
        }
        let le = row.get("last_error").cloned().unwrap_or(Value::Null);
        let le = if truthy(&le) { py_str(&le) } else { "unknown error".into() };
        return failed(format!("host facts could not be collected: {le}"));
    }
    let collected = from_iso(row.get("collected_at").unwrap_or(&NULL));
    let Some(at) = from_iso(g(&rec, "at")) else { return other("KeyError: 'at'") };
    match collected {
        Some(c) if c >= at => Ok(Some(row)),
        _ => Ok(None),
    }
}

async fn step_facts(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    if !truthy(rh.data("changes")) {
        return Ok(true);
    }
    let Some(row) = collect(x, r, rh, "facts").await? else { return Ok(false) };
    let changes = match rh.data("changes") {
        Value::Array(a) => a.clone(),
        _ => vec![],
    };
    let flag = row.get("reboot_required").and_then(|v| v.as_bool());
    let (need, why) = core::reboot_needed(&cs(&raw_cfg(r), "reboot"), flag, &changes);
    rh.set_in("data", vec![("reboot", json!({"needed": need, "why": why}))]);
    Ok(true)
}

async fn step_reboot(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let cfg = raw_cfg(r);
    let mut decision = rh.data("reboot").clone();
    if decision.is_null() {
        decision = json!({"needed": cs(&cfg, "reboot") == "always", "why": format!("policy: {}; nothing changed", cs(&cfg, "reboot"))});
        rh.set_in("data", vec![("reboot", decision.clone())]);
    }
    if !truthy(g(&decision, "needed")) {
        return Ok(true);
    }
    rh.set("changed", json!(true));
    let urls = if core::health_on(&config_of(&r.m), "post") { cfg.get("health_urls").cloned().unwrap_or(Value::Null) } else { json!([]) };
    let args = json!({"health_urls": urls, "wait_seconds": cfg.get("reboot_wait_seconds").cloned().unwrap_or(Value::Null)});
    let Some(run) = host_job(x, r, rh, "reboot", "host_reboot", "reboot", args).await? else { return Ok(false) };
    if status_of(&run) != "success" {
        return failed(format!("the reboot failed: {}", tail(&run, 3)));
    }
    Ok(true)
}

async fn step_postcheck(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    if !truthy(rh.data("changes")) && !truthy(g(rh.data("reboot"), "needed")) {
        return Ok(true);
    }
    let cfg = config_of(&r.m);
    if !truthy(rh.data("post_basic_done")) {
        let tries_v = match rh.get("data").get("post_tries") {
            Some(v) => v.clone(),
            None => json!(1),
        };
        let tries = tries_v.as_i64().unwrap_or(1);
        let Some(snap) = snapshot(x, r, rh, &format!("postcheck{}", py_str(&tries_v)), "post").await? else { return Ok(false) };
        let rebooted = truthy(g(rh.data("reboot"), "needed"));
        let Some(before) = rh.data("snapshot_before").as_object().cloned() else { return other("KeyError: 'snapshot_before'") };
        let checks = core::postcheck(&before, &snap, &cfg, rebooted);
        if !core::failed(&checks).is_empty() && tries < 4 {
            if !truthy(rh.data("post_wait")) {
                rh.set_in("data", vec![("post_wait", json!(iso(now() + Duration::seconds(45))))]);
                return Ok(false);
            }
            if let Some(w) = from_iso(rh.data("post_wait")) {
                if now() < w {
                    return Ok(false);
                }
            }
            rh.set_in("data", vec![("post_tries", json!(tries + 1)), ("post_wait", Value::Null)]);
            return Ok(false);
        }
        add_checks(rh, "post", &checks);
        rh.set_in("data", vec![("snapshot_after", Value::Object(snap)), ("post_basic_done", json!(true))]);
        fail_on(&checks, "post-check failed: ")?;
    }
    let pref = r.plan("post_playbook").clone();
    if ct(&cfg, "post_checks") && truthy(&pref) && !truthy(rh.data("post_playbook_done")) {
        let t = ci(&cfg, "post_playbook_timeout");
        if playbook(x, r, rh, "post", &pref, t).await?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn step_rescan(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    let hid = rh.s("host_id");
    let plan = host_plan(r, &hid)?;
    let Some(row) = collect(x, r, rh, "rescan").await? else { return Ok(false) };
    let Some(since) = from_iso(g(g(rh.get("runs"), "rescan"), "at")) else { return other("KeyError: 'rescan'") };
    let scan = sqlx::query(
        "SELECT * FROM posture_scans WHERE scanner='native' AND host_id=$1 AND started_at >= $2 ORDER BY started_at DESC LIMIT 1",
    )
    .bind(&hid)
    .bind(since)
    .fetch_optional(&x.s.db)
    .await
    .db()?
    .map(|r| row_map(&r));
    let running = scan.as_ref().map(|s| crate::db::s(s, "status") == "running").unwrap_or(true);
    if running && now() - since < Duration::minutes(SCAN_WAIT_MIN) {
        return Ok(false);
    }
    let installed: Vec<Value> = sqlx::query("SELECT name, arch, version FROM posture_installed_packages WHERE host_id=$1")
        .bind(&hid)
        .fetch_all(&x.s.db)
        .await
        .db()?
        .iter()
        .map(|r| {
            let m = row_map(r);
            json!({"name": m.get("name"), "arch": m.get("arch"), "version": m.get("version")})
        })
        .collect();
    let scheme = if crate::db::s(&row, "pkg_manager") == "dpkg" { "deb" } else { "rpm" };
    let pkgs = match g(&plan, "packages") {
        Value::Array(a) => a.clone(),
        _ => return other("KeyError: 'packages'"),
    };
    let held: Vec<String> = match rh.data("held") {
        Value::Array(a) => a.iter().map(py_str).collect(),
        _ => vec![],
    };
    let mut checks = core::verify_packages(&pkgs, &installed, scheme, &held);
    let ids: Vec<String> = match plan.get("findings") {
        Some(Value::Array(a)) => a.iter().map(|f| py_str(g(f, "id"))).collect(),
        _ => return other("KeyError: 'findings'"),
    };
    if !ids.is_empty() {
        let rows = sqlx::query("SELECT cve_id, status FROM posture_findings WHERE id = ANY($1)").bind(&ids).fetch_all(&x.s.db).await.db()?;
        let mut still: Vec<String> = vec![];
        for m in rows.iter().map(row_map) {
            if crate::db::s(&m, "status") == "open" {
                let c = crate::db::s(&m, "cve_id");
                if !still.contains(&c) {
                    still.push(c);
                }
            }
        }
        still.sort();
        match &scan {
            Some(sc) if crate::db::s(sc, "status") == "ok" => {
                let mut d = format!("{} of {} closed", ids.len() - still.len(), ids.len());
                if !still.is_empty() {
                    d.push_str(&format!("; open: {}", still.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
                }
                checks.push(core::check("findings closed", if still.is_empty() { Some(true) } else { None }, &d));
            }
            _ => {
                let err = scan.as_ref().and_then(|s| s.get("error")).filter(|e| truthy(e)).map(py_str);
                checks.push(core::check("findings closed", None, &err.unwrap_or_else(|| "the vulnerability match did not run".into())));
            }
        }
    }
    add_checks(rh, "verify", &checks);
    let bad = core::failed(&checks);
    if !bad.is_empty() {
        let parts: Vec<String> = bad.iter().take(10).map(|c| format!("{} ({})", py_str(g(c, "name")), py_str(g(c, "detail")))).collect();
        return failed(format!("verification failed: {}", parts.join("; ")));
    }
    Ok(true)
}

async fn step_undrain(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    if !truthy(rh.get("drained")) {
        return Ok(true);
    }
    let res = hook(x, r, rh, "undrain").await?;
    if res {
        rh.set("drained", json!(false));
    }
    Ok(res)
}

async fn step_release(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    if !release_proxy(x, r, rh).await? {
        return Ok(false);
    }
    if truthy(rh.get("maintenance_id")) {
        x.commit(&mut [rh]).await?;
        let mid = py_str(rh.get("maintenance_id"));
        if let Err(e) = zabbix(&x.s, "DELETE", &format!("/maintenance/{mid}"), None, &[]).await {
            if BUSY_RETRY.contains(&e.status) {
                return Ok(false);
            }
            let (rid, hid) = (r.s("id"), rh.s("host_id"));
            x.ev(&rid, "maintenance_not_closed", Some(&hid), &e.detail);
        }
        rh.set("maintenance_id", Value::Null);
    }
    Ok(true)
}

async fn step_rollback(x: &mut Sess, r: &Row, rh: &mut Row) -> R<bool> {
    // Python indexes c["old"], c["new"], c["name"], c["arch"]: a missing key is a KeyError, which
    // aborts the host step uncommitted (the host stays running), not a StepFailed.
    fn key(c: &Value, k: &str) -> R<Value> {
        match c.get(k) {
            Some(v) => Ok(v.clone()),
            None => other(format!("KeyError: '{k}'")),
        }
    }
    let mut changes: Vec<Value> = vec![];
    if let Value::Array(a) = rh.data("changes") {
        for c in a.iter() {
            if truthy(&key(c, "old")?) && truthy(&key(c, "new")?) {
                changes.push(c.clone());
            }
        }
    }
    if changes.is_empty() {
        return failed("there is no recorded package change to roll back");
    }
    let plan = host_plan(r, &rh.s("host_id"))?;
    let mode = if truthy(g(&plan, "repos")) { "managed" } else { "host" };
    let mut pk: Vec<Value> = vec![];
    for c in changes.iter() {
        let name = key(c, "name")?;
        let arch = key(c, "arch")?;
        let a = if matches!(arch.as_str(), Some("all") | Some("noarch")) { json!("") } else { arch.clone() };
        pk.push(json!({"name": name, "arch": a, "version": key(c, "old")?}));
    }
    let Some(run) = host_job(x, r, rh, "rollback", "package_ops", "rollback", json!({"repo_mode": mode, "packages": pk})).await? else { return Ok(false) };
    if status_of(&run) != "success" {
        return failed(format!("the rollback failed: {}", tail(&run, 3)));
    }
    add_checks(rh, "rollback", &[core::check("packages rolled back", Some(true), &format!("{} packages (kernels stay installed)", changes.len()))]);
    Ok(true)
}

async fn run_step(x: &mut Sess, r: &Row, rh: &mut Row, step: &str) -> R<bool> {
    match step {
        "proxy" => step_proxy(x, r, rh).await,
        "repos" => step_repos(x, r, rh).await,
        "precheck" => step_precheck(x, r, rh).await,
        "maintenance" => step_maintenance(x, r, rh).await,
        "drain" => step_drain(x, r, rh).await,
        "patch" => step_patch(x, r, rh).await,
        "facts" => step_facts(x, r, rh).await,
        "reboot" => step_reboot(x, r, rh).await,
        "postcheck" => step_postcheck(x, r, rh).await,
        "rescan" => step_rescan(x, r, rh).await,
        "undrain" => step_undrain(x, r, rh).await,
        "release" => step_release(x, r, rh).await,
        "rollback" => step_rollback(x, r, rh).await,
        other_step => other(format!("KeyError: {other_step:?}")),
    }
}

fn slots() -> &'static tokio::sync::Semaphore {
    static S8: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    S8.get_or_init(|| tokio::sync::Semaphore::new(8))
}

/// Advance one host until it has to wait.
async fn advance_host(s: S, rh_id: String) -> R<()> {
    let _permit = slots().acquire().await.map_err(|e| E::Other(e.to_string()))?;
    let _g = lock(&rh_id).await;
    let mut x = Sess::new(&s);
    let Some(mut rh) = load(&s, "posture_rollout_hosts", &rh_id).await? else { return Ok(()) };
    if rh.s("status") != "running" {
        return Ok(());
    }
    let Some(r) = load(&s, "posture_rollouts", &rh.s("rollout_id")).await? else { return other("rollout row is gone") };
    for _ in 0..STEPS.len() + 2 {
        let step = rh.s("step");
        if step == "finish" {
            let fs = rh.data("final_status");
            let fin = if truthy(fs) { py_str(fs) } else { "done".into() };
            let err = if fin == "failed" {
                let fe = rh.data("final_error");
                if truthy(fe) { py_str(fe) } else { String::new() }
            } else {
                String::new()
            };
            finish_host(&mut x, &r, &mut rh, &fin, &err);
            x.commit(&mut [&mut rh]).await?;
            return Ok(());
        }
        let started = from_iso(rh.get("step_started_at")).unwrap_or_else(now);
        let res = if now() - started > Duration::minutes(s.cfg.posture_step_timeout_minutes) {
            let w = rh.data("last_wait");
            let extra = if truthy(w) { format!(" ({})", py_str(w)) } else { String::new() };
            Err(E::Failed(format!("step '{step}' did not finish in time{extra}")))
        } else {
            run_step(&mut x, &r, &mut rh, &step).await
        };
        let next = match res {
            Err(E::Failed(msg)) => {
                host_failed(&mut x, &r, &mut rh, &msg);
                x.commit(&mut [&mut rh]).await?;
                return Ok(());
            }
            Err(e) => return Err(e),
            Ok(n) => n,
        };
        x.commit(&mut [&mut rh]).await?;
        if !next {
            return Ok(());
        }
        if step == "rollback" {
            rh.set_in("data", vec![("rolled_back", json!(true))]);
            let err = rh.s("error");
            finish_host(&mut x, &r, &mut rh, "rolled_back", &err);
            x.commit(&mut [&mut rh]).await?;
            return Ok(());
        }
        let Some(i) = STEPS.iter().position(|s| *s == step) else { return other(format!("ValueError: {step:?} is not in list")) };
        go(&mut rh, STEPS[i + 1]);
        x.commit(&mut [&mut rh]).await?;
    }
    Ok(())
}

fn host_failed(x: &mut Sess, r: &Row, rh: &mut Row, reason: &str) {
    let step = rh.s("step");
    if truthy(rh.data("final_status")) {
        finish_host(x, r, rh, "failed", &format!("{step}: {reason}"));
        return;
    }
    let rb = truthy(g(r.plan("config"), "rollback_on_failure"));
    let any_change = match rh.data("changes") {
        Value::Array(a) => a.iter().any(|c| truthy(g(c, "old")) && truthy(g(c, "new"))),
        _ => false,
    };
    if rb && matches!(step.as_str(), "patch" | "facts" | "postcheck" | "rescan") && any_change {
        rh.set("error", json!(clip(&format!("{step}: {reason}"), 4000)));
        let (rid, hid) = (r.s("id"), rh.s("host_id"));
        x.ev(&rid, "rollback_started", Some(&hid), reason);
        go(rh, "rollback");
        return;
    }
    let prev = rh.s("error");
    let pre = if step == "rollback" && !prev.is_empty() { format!("{prev}; ") } else { String::new() };
    finish_host(x, r, rh, "failed", &format!("{pre}{step}: {reason}"));
}

// ── rollouts ─────────────────────────────────────────────────────────────────

async fn commit_all(x: &mut Sess, r: &mut Row, hosts: &mut [Row]) -> R<()> {
    let mut rows: Vec<&mut Row> = vec![r];
    rows.extend(hosts.iter_mut());
    x.commit(&mut rows).await
}

async fn halt(x: &mut Sess, r: &mut Row, hosts: &mut [Row], reason: &str) -> R<()> {
    r.set("status", json!("halted"));
    r.set("status_reason", json!(clip(reason, 2000)));
    r.set("waiting", json!(""));
    let rid = r.s("id");
    x.ev(&rid, "halted", None, reason);
    commit_all(x, r, hosts).await?;
    let _ = crate::audit::log_action(&x.s, None, "posture-service", "posture.patch.halt", "patch_rollout", &rid,
        json!({"reason": clip(reason, 500)}), "", Some("failure"), false).await;
    let mut seen: Vec<String> = vec![];
    for u in [r.s("created_by"), r.s("approved_by")] {
        if !u.is_empty() && !seen.contains(&u) {
            seen.push(u);
        }
    }
    let title = format!("Patch rollout halted: {}", r.s("name"));
    for uid in seen {
        notify(&x.s, &uid, "critical", &title, reason, &rid).await;
    }
    Ok(())
}

/// Terminal, on the in-memory rows (`hosts` are every host of the rollout).
async fn close_rollout_mem(x: &mut Sess, r: &mut Row, hosts: &mut [Row], status: &str, reason: &str) -> R<()> {
    r.set("status", json!(status));
    r.set("status_reason", json!(clip(reason, 2000)));
    r.set("finished_at", json!(iso(now())));
    r.set("waiting", json!(""));
    let rid = r.s("id");
    // the order the database returns them in (Python's select has no ORDER BY)
    let order: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_rollout_hosts WHERE rollout_id=$1").bind(&rid).fetch_all(&x.s.db).await.db()?;
    for id in order {
        let Some(i) = hosts.iter().position(|h| h.s("id") == id) else { continue };
        let st = hosts[i].s("status");
        if st == "pending" {
            let rr = r.clone();
            finish_host(x, &rr, &mut hosts[i], "cancelled", "");
        } else if st == "failed" && !truthy(hosts[i].get("drained")) && !truthy(hosts[i].get("maintenance_id")) {
            hosts[i].set("active_host_id", Value::Null);
        }
    }
    x.ev(&rid, status, None, reason);
    commit_all(x, r, hosts).await
}

/// A Zabbix problem that was not there before patching, on this wave's hosts.
async fn soak_problem(x: &mut Sess, r: &mut Row, hosts: &mut [Row], wave: &[usize]) -> R<String> {
    let cfg = config_of(&r.m);
    if cs(&cfg, "zabbix") == "off" || !ct(&cfg, "post_checks") {
        return Ok(String::new());
    }
    for &i in wave {
        if hosts[i].s("status") != "done" {
            continue;
        }
        commit_all(x, r, hosts).await?;
        let rr = r.clone();
        let found = match problems(x, &rr, &mut hosts[i]).await {
            Err(E::Failed(m)) => return Ok(m),
            Err(e) => return Err(e),
            Ok(f) => f,
        };
        let before: Vec<Value> = match hosts[i].data("problems_before") {
            Value::Array(a) => a.clone(),
            _ => vec![],
        };
        let new: Vec<String> = found.unwrap_or_default().iter().filter(|p| !before.contains(g(p, "trigger_id"))).map(|p| py_str(g(p, "name"))).collect();
        if !new.is_empty() {
            let hid = hosts[i].s("host_id");
            x.ev(&rr.s("id"), "new_zabbix_problem", Some(&hid), &new.iter().take(5).cloned().collect::<Vec<_>>().join("; "));
            return Ok("a new Zabbix problem appeared on a patched host during the soak".into());
        }
    }
    Ok(String::new())
}

async fn advance_rollout(s: &S, rollout_id: &str) -> R<()> {
    let running: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_rollout_hosts WHERE rollout_id=$1 AND status='running'")
        .bind(rollout_id)
        .fetch_all(&s.db)
        .await
        .db()?;
    let mut set = tokio::task::JoinSet::new();
    for id in running {
        set.spawn(advance_host(s.clone(), id));
    }
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Err(e)) => tracing::error!(target: "app.rollout_engine", "rollout {}: host step raised: {:?}", rollout_id, e),
            Err(e) => tracing::error!(target: "app.rollout_engine", "rollout {}: host step raised: {}", rollout_id, e),
            _ => {}
        }
    }
    let _g = lock(rollout_id).await;
    let mut x = Sess::new(s);
    let Some(mut r) = load(s, "posture_rollouts", rollout_id).await? else { return Ok(()) };
    let rs = r.s("status");
    if rs != "approved" && rs != "running" {
        return Ok(());
    }
    let cfg = config_of(&r.m);
    let window = r.plan("window").clone();
    let at = now();
    let is_open = window.is_null() || core::window_end(&window, at).is_some();
    let wname = || py_str(g(&window, "name"));
    if rs == "approved" {
        if !is_open {
            let nxt = core::next_open(&window, at);
            let mut w = format!("waiting for window {}", wname());
            if nxt.is_some() {
                w.push_str(&format!(" (opens {})", super::roll_apptime::fmt(nxt, "%Y-%m-%d %H:%M")));
            }
            r.set("waiting", json!(w));
            x.commit(&mut [&mut r]).await?;
            return Ok(());
        }
        r.set("status", json!("running"));
        r.set("started_at", json!(iso(at)));
        r.set("waiting", json!(""));
        x.ev(rollout_id, "started", None, "");
        x.commit(&mut [&mut r]).await?;
    }
    let mut hosts: Vec<Row> = sqlx::query("SELECT * FROM posture_rollout_hosts WHERE rollout_id=$1 ORDER BY wave, host_id")
        .bind(rollout_id)
        .fetch_all(&s.db)
        .await
        .db()?
        .iter()
        .map(|row| Row { table: "posture_rollout_hosts", m: row_map(row), dirty: vec![] })
        .collect();
    let bad = hosts.iter().filter(|h| matches!(h.s("status").as_str(), "failed" | "rolled_back")).count() as i64;
    let maxf = ci(&cfg, "max_failures");
    if bad > maxf {
        halt(&mut x, &mut r, &mut hosts, &format!("{bad} host(s) failed (limit {})", py_str(cfg.get("max_failures").unwrap_or(&NULL)))).await?;
        return Ok(());
    }
    let cw = r.get("current_wave").as_i64().unwrap_or(0);
    let wave_of = |h: &Row| h.get("wave").as_i64().unwrap_or(0);
    let wave: Vec<usize> = (0..hosts.len()).filter(|&i| wave_of(&hosts[i]) == cw).collect();
    let pending: Vec<usize> = (0..hosts.len()).filter(|&i| wave_of(&hosts[i]) <= cw && hosts[i].s("status") == "pending").collect();
    let live = hosts.iter().filter(|h| h.s("status") == "running").count() as i64;
    if !pending.is_empty() {
        if !is_open {
            let nxt = core::next_open(&window, at);
            let mut w = format!("window {} is closed; {} host(s) of wave {} wait", wname(), pending.len(), cw + 1);
            if nxt.is_some() {
                w.push_str(&format!(" until {}", super::roll_apptime::fmt(nxt, "%Y-%m-%d %H:%M")));
            }
            r.set("waiting", json!(w));
            x.commit(&mut [&mut r]).await?;
            return Ok(());
        }
        r.set("waiting", json!(""));
        let n = (ci(&cfg, "concurrency") - live).max(0) as usize;
        for &i in pending.iter().take(n) {
            hosts[i].set("status", json!("running"));
            hosts[i].set("started_at", json!(iso(at)));
            go(&mut hosts[i], STEPS[0]);
            let hid = hosts[i].s("host_id");
            x.ev(rollout_id, "host_started", Some(&hid), "");
        }
        commit_all(&mut x, &mut r, &mut hosts).await?;
        return Ok(());
    }
    if live > 0 {
        return Ok(());
    }
    let Some(maxw) = hosts.iter().map(wave_of).max() else { return other("ValueError: max() arg is an empty sequence") };
    let last = cw >= maxw;
    if r.get("soak_until").is_null() {
        let soak = core::soak_minutes(&cfg);
        if wave.iter().any(|&i| hosts[i].s("status") == "done") && soak != 0 {
            r.set("soak_until", json!(iso(at + Duration::minutes(soak))));
            r.set("waiting", json!(format!("soaking wave {} for {soak} min", cw + 1)));
            x.ev(rollout_id, "wave_soaking", None, &format!("wave {}", cw + 1));
            x.commit(&mut [&mut r]).await?;
            return Ok(());
        }
    } else if let Some(su) = from_iso(r.get("soak_until")) {
        if at < su {
            return Ok(());
        }
    }
    let problem = soak_problem(&mut x, &mut r, &mut hosts, &wave).await?;
    if !problem.is_empty() {
        halt(&mut x, &mut r, &mut hosts, &problem).await?;
        return Ok(());
    }
    x.ev(rollout_id, "wave_done", None, &format!("wave {}", cw + 1));
    r.set("soak_until", Value::Null);
    r.set("waiting", json!(""));
    if !last {
        r.set("current_wave", json!(cw + 1));
        commit_all(&mut x, &mut r, &mut hosts).await?;
        return Ok(());
    }
    let done = hosts.iter().filter(|h| h.s("status") == "done").count();
    let total = hosts.len();
    close_rollout_mem(&mut x, &mut r, &mut hosts, "completed", &format!("{done} of {total} hosts patched")).await?;
    drop(_g);
    let _ = crate::audit::log_action(s, None, "posture-service", "posture.patch.complete", "patch_rollout", rollout_id,
        json!({"done": done, "hosts": total}), "", Some("success"), false).await;
    notify(s, &r.s("created_by"), "info", &format!("Patch rollout completed: {}", r.s("name")), &r.s("status_reason"), &r.s("id")).await;
    Ok(())
}

// ── package operations outside a rollout ─────────────────────────────────────

async fn poll_package_ops(s: &S) -> R<()> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_package_ops WHERE status IN ('queued','running','awaiting_approval')")
        .fetch_all(&s.db)
        .await
        .db()?;
    for id in ids {
        if let Err(e) = poll_package_op(s, &id).await {
            tracing::error!(target: "app.rollout_engine", "package operation {} could not be polled: {:?}", id, e);
        }
    }
    Ok(())
}

async fn poll_package_op(s: &S, op_id: &str) -> R<()> {
    let mut x = Sess::new(s);
    let Some(mut op) = load(s, "posture_package_ops", op_id).await? else { return other("AttributeError: package op is gone") };
    let run: Option<Value> = if truthy(op.get("job_run_id")) {
        match clients::job_run(s, &op.s("job_run_id")).await {
            Err(_) => return Ok(()),
            Ok(v) => v,
        }
    } else {
        None
    };
    let status = run.as_ref().and_then(|r| r.get("status")).and_then(|v| v.as_str()).map(String::from);
    let st = status.as_deref().unwrap_or("");
    let result = op.get("result").clone();
    let tries = g(&result, "tries").as_i64().unwrap_or(0);
    let created = from_iso(op.get("created_at")).unwrap_or_else(now);
    let orphaned = matches!(st, "pending" | "running")
        && !truthy(g(run.as_ref().unwrap_or(&NULL), "live"))
        && now() - created > Duration::seconds(RELAUNCH_AFTER_S);
    let opname = op.s("op");
    if (orphaned || st == "error" || st == "timeout") && tries < MAX_TRIES {
        let acc = g(&result, "accountable").clone();
        let acc = if truthy(&acc) { acc } else { json!([]) };
        let token = format!("op-{}", op.s("id"));
        match host_op_run(s, super::op_action(&opname), &opname, op.get("args"), &op.s("host_id"), &token, &op.s("requested_by"), None, acc).await {
            Err(e) => {
                if BUSY_RETRY.contains(&e.status) {
                    return Ok(());
                }
                op.set("status", json!("failed"));
                op.set("error", json!(clip(&e.detail, 2000)));
                op.set("finished_at", json!(iso(now())));
                x.commit(&mut [&mut op]).await?;
                return Ok(());
            }
            Ok(new) => {
                let Some(rid) = new.get("run_id") else { return other("KeyError: 'run_id'") };
                op.set("job_run_id", rid.clone());
                let mut res = result.as_object().cloned().unwrap_or_default();
                res.insert("tries".into(), json!(tries + 1));
                op.set("result", Value::Object(res));
                let ns = if g(&new, "status").as_str() == Some("pending_approval") { "awaiting_approval" } else { "queued" };
                op.set("status", json!(ns));
                x.commit(&mut [&mut op]).await?;
                return Ok(());
            }
        }
    }
    if run.is_some() && !DONE.contains(&st) {
        let ns = match st {
            "pending_approval" => "awaiting_approval",
            "running" => "running",
            _ => "queued",
        };
        op.set("status", json!(ns));
        x.commit(&mut [&mut op]).await?;
        return Ok(());
    }
    op.set("finished_at", json!(iso(now())));
    let exit = run.as_ref().map(|r| g(r, "exit_code").clone()).unwrap_or(Value::Null);
    if opname == "reboot" {
        let reason = result.get("reason").cloned().unwrap_or(json!(""));
        op.set("result", json!({"exit_code": exit, "reason": reason}));
    } else {
        let lines = run.as_ref().map(lines_of).unwrap_or_default();
        match core::parse_changes(&lines) {
            Ok(ch) => {
                let plan = match ch.get("plan") {
                    Some(Value::Array(a)) => Value::Array(a.iter().take(2000).cloned().collect()),
                    Some(v) => v.clone(),
                    None => json!([]),
                };
                op.set("result", json!({"exit_code": exit, "changes": core::pair_changes(&ch), "held": ch.get("held").cloned().unwrap_or(json!([])), "plan": plan}));
            }
            Err(e) => {
                op.set("result", json!({"exit_code": exit}));
                op.set("error", json!(e.to_string()));
            }
        }
    }
    let ok = run.is_some() && st == "success" && !truthy(op.get("error"));
    if ok {
        op.set("status", json!("ok"));
    } else {
        op.set("status", json!("failed"));
        let e = match &run {
            Some(r) => tail(r, 3),
            None => "the job run no longer exists".into(),
        };
        op.set("error", json!(clip(&e, 2000)));
    }
    x.commit(&mut [&mut op]).await?;
    if ok && opname != "plan" && opname != "refresh" {
        let host = json!({"id": op.s("host_id"), "os_type": "linux"});
        if crate::collector::request_collection(s, &[host], &op.s("requested_by"), None).await.is_err() {
            tracing::warn!(target: "app.rollout_engine", "facts refresh after package op {} failed", op_id);
        }
    }
    Ok(())
}

// ── the loop ─────────────────────────────────────────────────────────────────

async fn tick(s: &S) -> R<()> {
    // Module switched off (libs/modules): rollouts stay exactly where they are.
    if !clients::module_enabled(s, "patching").await {
        return Ok(());
    }
    if let Err(e) = poll_package_ops(s).await {
        tracing::error!(target: "app.rollout_engine", "poll_package_ops failed: {:?}", e);
    }
    if let Err(e) = extend_maintenance(s).await {
        tracing::error!(target: "app.rollout_engine", "extend_maintenance failed: {:?}", e);
    }
    let live: Vec<String> = LIVE_ROLLOUT.iter().map(|x| x.to_string()).collect();
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM posture_rollouts WHERE status = ANY($1)").bind(&live).fetch_all(&s.db).await.db()?;
    let extra: Vec<String> = sqlx::query_scalar("SELECT DISTINCT rollout_id FROM posture_rollout_hosts WHERE status='running'").fetch_all(&s.db).await.db()?;
    let mut all: Vec<String> = vec![];
    for id in ids.into_iter().chain(extra) {
        if !all.contains(&id) {
            all.push(id);
        }
    }
    for rid in all {
        if let Err(e) = advance_rollout(s, &rid).await {
            tracing::error!(target: "app.rollout_engine", "rollout {} tick failed: {:?}", rid, e);
        }
    }
    Ok(())
}

pub fn spawn(s: S) {
    tokio::spawn(async move {
        let interval = s.cfg.posture_rollout_tick_seconds.max(1) as u64;
        tracing::debug!(target: "app.rollout_engine", "rollout loop started, every {}s", interval);
        loop {
            // one task per tick: a panic is logged like Python's caught exception, the loop goes on
            let s2 = s.clone();
            match tokio::spawn(async move { tick(&s2).await }).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::error!(target: "app.rollout_engine", "rollout tick failed: {:?}", e),
                Err(e) => tracing::error!(target: "app.rollout_engine", "rollout tick failed: {}", e),
            }
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        }
    });
}
