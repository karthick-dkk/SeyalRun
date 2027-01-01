//! Executors package_ops, host_reboot, server_policy and posture_facts
//! (app/plugins/executors/{package_ops,host_reboot,server_policy,posture_facts}.py).
//! Everything that reaches a host is a script fixed in this binary plus arguments validated by
//! crate::host_ops; long operations run DETACHED on the host (host_op_launcher.sh) and are
//! followed across reconnects.

use super::bash::execute_bash;
use super::ssh::{HostSession, HostSessionError, SessionError, SshError};
use super::ssh_keys::a2b_base64;
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult, BASE_SUMMARY};
use crate::host_ops::{self, HostOpError, HOST_OP_PARAM, OP_TOKEN_PARAM, PACKAGE_ACTION, POLICY_ACTION, REBOOT_ACTION, BENCHMARK_ACTION};
use crate::pyval::truthy;
use crate::serverpolicy;
use crate::state::S;
use async_trait::async_trait;
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const LAUNCHER: &str = include_str!("../../scripts/host_op_launcher.sh");
pub const PACKAGE_WORKER: &str = include_str!("../../scripts/package_ops.sh");
pub const SNAPSHOT_SCRIPT: &str = include_str!("../../scripts/host_snapshot.sh");
pub const REBOOT_WORKER: &str = include_str!("../../scripts/host_reboot.sh");
pub const POLICY_WORKER: &str = include_str!("../../scripts/server_policy.sh");
pub const BENCHMARK_WORKER: &str = include_str!("../../scripts/benchmark_scan.sh");
pub const FACTS_SCRIPT: &str = include_str!("../../scripts/posture_facts.sh");
pub const RECONNECT_DELAY: Duration = Duration::from_secs(10);
pub const MAX_RECONNECTS: usize = 60;
pub const POLL: Duration = Duration::from_secs(10);
/// Of output, and again unpacked: a host controls both.
pub const MAX_SNAPSHOT: usize = 8 * 1024 * 1024;
/// Consecutive good snapshots before the host counts as back.
pub const SETTLE_ATTEMPTS: u32 = 2;

pub fn register(r: &mut Registry) {
    r.add(Arc::new(PackageOpsExecutor));
    r.add(Arc::new(HostRebootExecutor));
    r.add(Arc::new(ServerPolicyExecutor));
    r.add(Arc::new(BenchmarkScanExecutor));
    r.add(Arc::new(PostureFactsExecutor));
}

/// What the executors' `try` blocks can see.
enum OpErr {
    /// HostOpError / HostSessionError: `[refused] {exc}`.
    Refused(String),
    /// An SSH failure (LOST_ERRORS or not).
    Ssh(SshError),
    /// Anything else: escapes execute().
    Escape(String),
}

impl From<HostOpError> for OpErr {
    fn from(e: HostOpError) -> Self {
        if e.is_host_op_error() {
            OpErr::Refused(e.message().to_string())
        } else {
            OpErr::Escape(e.message().to_string())
        }
    }
}
impl From<SessionError> for OpErr {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::Host(h) => OpErr::Refused(h.0),
            SessionError::Ssh(s) => OpErr::Ssh(s),
            SessionError::Other(t) | SessionError::Http(_, t) => OpErr::Escape(t),
        }
    }
}
impl From<HostSessionError> for OpErr {
    fn from(e: HostSessionError) -> Self {
        OpErr::Refused(e.0)
    }
}

fn refused(msg: String) -> RunResult {
    RunResult::new(false, format!("[refused] {msg}"), Some(1))
}

/// package_ops does not catch LOST_ERRORS: they escape like any other exception.
fn finish_plain(r: Result<RunResult, OpErr>) -> Result<RunResult, ExecError> {
    match r {
        Ok(r) => Ok(r),
        Err(OpErr::Refused(m)) => Ok(refused(m)),
        Err(OpErr::Ssh(e)) => Err(ExecError(e.msg)),
        Err(OpErr::Escape(m)) => Err(ExecError(m)),
    }
}

/// host_reboot / server_policy: `except LOST_ERRORS` -> connection failed (exit 255).
fn finish_lost(r: Result<RunResult, OpErr>, host_id: &str) -> Result<RunResult, ExecError> {
    match r {
        Err(OpErr::Ssh(e)) if e.is_lost() => Ok(RunResult::new(
            false,
            format!("[host:{host_id}] connection failed: {}: {}", e.type_name(), e.msg),
            Some(255),
        )),
        other => finish_plain(other),
    }
}

/// `launcher_script(worker, secrets)`.
pub fn launcher_script(worker: &str, secrets: &str) -> String {
    let blob = if secrets.is_empty() {
        String::new()
    } else {
        base64::engine::general_purpose::STANDARD.encode(secrets.as_bytes())
    };
    LAUNCHER.replace("@@SECRETS@@", &blob).replace("@@WORKER@@", worker)
}

/// `host_op_of(request)` -> (op, args, token, host_id).
fn host_op_of(req: &RunRequest) -> Result<(String, Value, String, String), OpErr> {
    let spec = req.params.get(HOST_OP_PARAM);
    let op = match spec {
        Some(Value::Object(m)) => match m.get("op") {
            Some(Value::String(op)) => op.clone(),
            _ => return Err(OpErr::Refused("this template is run by Posture → Patching only".into())),
        },
        _ => return Err(OpErr::Refused("this template is run by Posture → Patching only".into())),
    };
    if req.target_host_ids.len() != 1 {
        return Err(OpErr::Refused("exactly one host per operation".into()));
    }
    let args = spec
        .and_then(|s| s.get("args"))
        .filter(|a| truthy(a))
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let token = host_ops::check_token(req.params.get(OP_TOKEN_PARAM).unwrap_or(&Value::Null))?;
    Ok((op, args, token, req.target_host_ids[0].clone()))
}

/// `operation_secrets(op, args, request)`: the proxy logins this operation writes on the host,
/// fetched through the audited inventory path and registered for masking.
async fn operation_secrets(s: &S, publish: &Publisher, op: &str, args: &Value, req: &RunRequest) -> Result<String, OpErr> {
    let ids = host_ops::credential_ids(op, args)?;
    if ids.is_empty() {
        return Ok(String::new());
    }
    let who = req.triggered_by.clone().unwrap_or_default();
    let subject = who.strip_prefix("user:").map(|x| x.to_string());
    let tok = s.token_for("inventory-service", subject.as_deref());
    let mut logins: Vec<(String, Value, Value)> = Vec::new();
    for cid in &ids {
        let cred = match HostSession::secret_of(s, publish, &tok, cid, subject.as_deref()).await {
            Ok(c) => c,
            Err(SessionError::Http(name, _)) => {
                return Err(OpErr::Refused(format!("the proxy credential could not be read: {name}")))
            }
            Err(e) => return Err(e.into()),
        };
        if cred.get("secret_type").and_then(|v| v.as_str()) != Some("password") {
            return Err(OpErr::Refused("a proxy login must be a username/password credential".into()));
        }
        let pw = cred
            .get("secret")
            .filter(|v| truthy(v))
            .and_then(|sec| sec.get("password"))
            .filter(|v| truthy(v))
            .cloned()
            .unwrap_or(Value::String(String::new()));
        if let Value::String(p) = &pw {
            publish.register(p);
        }
        let user = cred
            .get("username")
            .filter(|v| truthy(v))
            .cloned()
            .unwrap_or(Value::String(String::new()));
        match logins.iter_mut().find(|(c, _, _)| c == cid) {
            Some(slot) => *slot = (cid.clone(), user, pw),
            None => logins.push((cid.clone(), user, pw)),
        }
    }
    let blob = host_ops::secrets_blob(&logins)?;
    for line in blob.lines() {
        for (i, f) in line.split('\t').enumerate() {
            if i >= 2 && i % 2 == 0 {
                publish.register(f); // the encoded passwords too
            }
        }
    }
    Ok(blob)
}

/// `_Tail`: counts the worker's log lines so a reconnect continues where it stopped.
struct Tail {
    seen: usize,
    lines: VecDeque<String>,
    in_log: bool,
}

/// `run_detached(session, worker, token, argv, label, publish, secrets)`.
async fn run_detached(
    session: &HostSession,
    worker: &str,
    token: &str,
    argv: &[String],
    label: &str,
    publish: &Publisher,
    secrets: &str,
) -> Result<(i32, Vec<String>), OpErr> {
    let tail = Arc::new(Mutex::new(Tail {
        seen: 0,
        lines: VecDeque::new(),
        in_log: false,
    }));
    let script = launcher_script(worker, secrets);
    for attempt in 0..=MAX_RECONNECTS {
        let seen = {
            let mut t = tail.lock().unwrap_or_else(|e| e.into_inner());
            t.in_log = false;
            t.seen
        };
        let mut full = vec![token.to_string(), seen.to_string()];
        full.extend(argv.iter().cloned());
        let (t2, p2, label2) = (tail.clone(), publish.clone(), label.to_string());
        let on_line = move |line: String| {
            let (t, p, label) = (t2.clone(), p2.clone(), label2.clone());
            async move {
                {
                    let mut g = t.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.in_log && line == "SEYALRUN-LOG" {
                        g.in_log = true;
                        return;
                    }
                    if g.in_log {
                        g.seen += 1;
                        if g.lines.len() == 2000 {
                            g.lines.pop_front();
                        }
                        g.lines.push_back(line.clone());
                    }
                }
                p.line(format!("[host:{label}] {line}")).await;
            }
        };
        let rc = match session.run(&script, &full, on_line, true).await {
            Ok(rc) => rc,
            Err(SessionError::Ssh(e)) if e.is_lost() => {
                let seen = tail.lock().unwrap_or_else(|e| e.into_inner()).seen;
                if attempt == 0 && seen == 0 && !e.is_connection_or_timeout() {
                    return Err(OpErr::Refused(format!("cannot connect: {}: {}", e.type_name(), e.msg)));
                }
                None
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(rc) = rc.filter(|rc| *rc >= 0) {
            let lines = tail.lock().unwrap_or_else(|e| e.into_inner()).lines.iter().cloned().collect();
            return Ok((rc, lines));
        }
        publish
            .line(format!(
                "[host:{label}] connection lost; the operation continues on the host, reconnecting ({}/{MAX_RECONNECTS})",
                attempt + 1
            ))
            .await;
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
    Err(OpErr::Refused(
        "could not reconnect; the operation may still be running on the host".into(),
    ))
}

// ===================================================================== package_ops

pub struct PackageOpsExecutor;

#[async_trait]
impl Executor for PackageOpsExecutor {
    fn name(&self) -> &'static str {
        PACKAGE_ACTION
    }
    fn notify_on_success(&self) -> bool {
        false
    }
    fn notify_on_failure(&self) -> bool {
        false
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.package_ops"
    }
    fn class(&self) -> &'static str {
        "PackageOpsExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let r = async {
            let (op, args, token, host_id) = host_op_of(req)?;
            let argv = host_ops::argv_for(PACKAGE_ACTION, &op, &args)?;
            let session = HostSession::resolve(s, &host_id, req, publish).await?;
            let secrets = operation_secrets(s, publish, &op, &args, req).await?;
            let (rc, _) = run_detached(&session, PACKAGE_WORKER, &token, &argv, &host_id, publish, &secrets).await?;
            Ok(RunResult::new(rc == 0, "", Some(rc as i64)))
        }
        .await;
        finish_plain(r)
    }
}

// ===================================================================== host_reboot

/// `marker_in(lines)`: the boot marker inside a snapshot's payload, or "".
pub fn marker_in(lines: &[String]) -> String {
    let Some(b) = lines.iter().position(|l| l.starts_with("SEYALRUN-SNAP-BEGIN v1")).map(|i| i + 1) else {
        return String::new();
    };
    let Some(e) = lines.iter().position(|l| l == "SEYALRUN-SNAP-END") else {
        return String::new();
    };
    let joined: String = if b <= e { lines[b..e].concat() } else { String::new() };
    if !joined.is_ascii() {
        return String::new();
    }
    let Ok(mut raw) = a2b_base64(joined.as_bytes()) else {
        return String::new();
    };
    if lines[b - 1].ends_with(" gz") {
        let mut d = flate2::bufread::GzDecoder::new(&raw[..]);
        let mut out = Vec::new();
        let mut limited = (&mut d).take(MAX_SNAPSHOT as u64 + 1);
        if limited.read_to_end(&mut out).is_err() || out.len() > MAX_SNAPSHOT {
            return String::new(); // larger than the limit, or cut short
        }
        raw = out;
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    if !text.contains("\nZ\tend") {
        return String::new();
    }
    super::ssh_known::py_splitlines(&text)
        .into_iter()
        .find(|l| l.starts_with("B\t"))
        .map(|l| l.chars().skip(2).collect())
        .unwrap_or_default()
}

/// `_snapshot(session, urls)`: (rc, lines kept up to MAX_SNAPSHOT of output).
async fn snapshot(session: &HostSession, urls: &[String]) -> Result<(Option<i32>, Vec<String>), SessionError> {
    let kept = Arc::new(Mutex::new((Vec::<String>::new(), 0usize)));
    let k2 = kept.clone();
    let keep = move |line: String| {
        let k = k2.clone();
        async move {
            let mut g = k.lock().unwrap_or_else(|e| e.into_inner());
            g.1 += line.chars().count() + 1;
            if g.1 <= MAX_SNAPSHOT {
                g.0.push(line); // cut off = no end marker = not a snapshot
            }
        }
    };
    let rc = session.run(SNAPSHOT_SCRIPT, urls, keep, false).await?;
    let lines = std::mem::take(&mut kept.lock().unwrap_or_else(|e| e.into_inner()).0);
    Ok((rc, lines))
}

pub struct HostRebootExecutor;

impl HostRebootExecutor {
    async fn reboot(
        &self,
        session: &HostSession,
        token: &str,
        urls: &[String],
        host_id: &str,
        wait: i64,
        publish: &Publisher,
    ) -> Result<RunResult, OpErr> {
        let (rc, lines) = run_detached(session, REBOOT_WORKER, token, &[], host_id, publish, "").await?;
        let before = lines
            .iter()
            .find(|l| l.starts_with("SEYALRUN-MARKER "))
            .and_then(|l| l.split_once(' ').map(|(_, r)| r.to_string()))
            .unwrap_or_default();
        if rc != 0 || before.is_empty() {
            return Ok(RunResult::new(false, "", Some(if rc != 0 { rc as i64 } else { 1 })));
        }
        let deadline = Instant::now() + Duration::from_secs(wait.max(0) as u64);
        let (mut good, mut last) = (0u32, String::new());
        publish
            .line(format!("[host:{host_id}] waiting up to {wait}s for the host to come back"))
            .await;
        while Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
            let (src, snap) = match tokio::time::timeout(Duration::from_secs(90), snapshot(session, urls)).await {
                Err(_) => {
                    good = 0;
                    last = "TimeoutError".into();
                    continue;
                }
                Ok(Err(SessionError::Ssh(e))) if e.is_lost() => {
                    good = 0;
                    last = e.type_name().into();
                    continue;
                }
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(r)) => r,
            };
            let marker = marker_in(&snap);
            if src != Some(0) || marker.is_empty() || marker == before {
                good = 0;
                last = if marker == before {
                    "still on the old boot".into()
                } else {
                    "no snapshot yet".into()
                };
                continue;
            }
            good += 1;
            if good >= SETTLE_ATTEMPTS {
                publish
                    .line(format!("[host:{host_id}] SEYALRUN-REBOOTED the host is back on a new boot"))
                    .await;
                for ln in &snap {
                    publish.line(format!("[host:{host_id}] {ln}")).await;
                }
                return Ok(RunResult::new(true, "", Some(0)));
            }
        }
        Ok(RunResult::new(
            false,
            format!("[host:{host_id}] the host did not come back within {wait}s ({last})"),
            Some(76),
        ))
    }
}

#[async_trait]
impl Executor for HostRebootExecutor {
    fn name(&self) -> &'static str {
        REBOOT_ACTION
    }
    fn notify_on_success(&self) -> bool {
        false
    }
    fn notify_on_failure(&self) -> bool {
        false
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.host_reboot"
    }
    fn class(&self) -> &'static str {
        "HostRebootExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let mut hid = String::new();
        let r = async {
            let (op, args, token, host_id) = host_op_of(req)?;
            hid = host_id.clone();
            let argv = host_ops::argv_for(REBOOT_ACTION, &op, &args)?;
            let urls: Vec<String> = argv.into_iter().skip(1).collect();
            let session = HostSession::resolve(s, &host_id, req, publish).await?;
            if op == "snapshot" {
                let (rc, lines) = snapshot(&session, &urls).await?;
                for ln in &lines {
                    publish.line(format!("[host:{host_id}] {ln}")).await;
                }
                return Ok(RunResult::new(rc == Some(0), "", Some(rc.unwrap_or(255) as i64)));
            }
            let wait = host_ops::wait_seconds(&args)?;
            self.reboot(&session, &token, &urls, &host_id, wait, publish).await
        }
        .await;
        finish_lost(r, &hid)
    }
}

// ===================================================================== server_policy

/// `login_of(session)`: (account, auth method) SeyalRun uses for this host.
fn login_of(session: &HostSession) -> Result<(String, &'static str), OpErr> {
    if !serverpolicy::NAME.is_match(&session.username) && session.username != "root" {
        let short: String = session.username.chars().take(40).collect();
        return Err(OpErr::Refused(format!(
            "cannot check a policy against the login account {}: only plain local account names are supported",
            crate::pyval::py_repr(&Value::String(short))
        )));
    }
    let auth = if session.secret_type == "ssh_key" { "publickey" } else { "password" };
    Ok((session.username.clone(), auth))
}

pub struct ServerPolicyExecutor;

#[async_trait]
impl Executor for ServerPolicyExecutor {
    fn name(&self) -> &'static str {
        POLICY_ACTION
    }
    fn notify_on_success(&self) -> bool {
        false
    }
    fn notify_on_failure(&self) -> bool {
        false
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.server_policy"
    }
    fn class(&self) -> &'static str {
        "ServerPolicyExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let mut hid = String::new();
        let r = async {
            let (op, args, token, host_id) = host_op_of(req)?;
            hid = host_id.clone();
            let argv = host_ops::argv_for(POLICY_ACTION, &op, &args)?;
            let spec = argv.get(1).cloned().unwrap_or_default();
            let session = HostSession::resolve(s, &host_id, req, publish).await?;
            let (login, auth) = login_of(&session)?;
            if op == "policy_apply" {
                // args["content"]: a KeyError escapes.
                let content = args.get("content").cloned().ok_or_else(|| OpErr::Escape("'content'".into()))?;
                let canonical = serverpolicy::normalize(&content).map_err(|e| OpErr::Escape(e.message().to_string()))?;
                let problems = serverpolicy::lockout_problems(&canonical, &login, auth);
                if !problems.is_empty() {
                    return Err(OpErr::Refused(format!(
                        "the policy would lock SeyalRun out of this host: {}",
                        problems.join("; ")
                    )));
                }
            }
            let argv = vec![op.clone(), login, auth.to_string(), spec];
            if op == "policy_check" {
                let mut direct = vec!["--direct".to_string()];
                direct.extend(argv.iter().cloned());
                let (p, h) = (publish.clone(), host_id.clone());
                let line = move |text: String| {
                    let (p, h) = (p.clone(), h.clone());
                    async move { p.line(format!("[host:{h}] {text}")).await }
                };
                let rc = session.run(POLICY_WORKER, &direct, line, true).await?;
                return Ok(RunResult::new(rc == Some(0), "", Some(rc.unwrap_or(255) as i64)));
            }
            let (rc, _) = run_detached(&session, POLICY_WORKER, &token, &argv, &host_id, publish, "").await?;
            Ok(RunResult::new(rc == 0, "", Some(rc as i64)))
        }
        .await;
        finish_lost(r, &hid)
    }
}

// ===================================================================== posture_facts

/// Caller/template params that would change WHAT runs or WHERE.
const CODE_KEYS: [&str; 4] = ["script_content", "inline_script", "script_args", "run_local"];

/// A CIS benchmark scan with the host's own OpenSCAP (app/plugins/executors/benchmark_scan.py).
/// The SCAP Security Guide files SeyalRun ships for distributions that do not package a CIS profile.
/// `content/ssg` is a copy of the Python service's `app/content/ssg` (a test checks it).
const MANIFEST: &str = include_str!("../../content/ssg/manifest.json");
const SHIPPED: [(&str, &[u8]); 4] = [
    ("ubuntu2204", include_bytes!("../../content/ssg/ubuntu2204.xml.gz")),
    ("ubuntu2404", include_bytes!("../../content/ssg/ubuntu2404.xml.gz")),
    ("debian12", include_bytes!("../../content/ssg/debian12.xml.gz")),
    ("debian13", include_bytes!("../../content/ssg/debian13.xml.gz")),
];
/// Runs without root. Its answer only picks one of our own files; the worker looks again for itself.
const PROBE: &str = "ID=; VERSION_ID=; [ -r /etc/os-release ] && . /etc/os-release; printf \"SEYALRUN-OS %s %s\\n\" \"$ID\" \"$VERSION_ID\"\n";

/// The script, with the content for that distribution when SeyalRun ships one.
fn worker_for(os_name: &str) -> String {
    let m: Value = serde_json::from_str(MANIFEST).expect("content/ssg/manifest.json");
    let files = m["files"].as_object().expect("files");
    let hit = files.iter().find(|(_, f)| f["os"] == os_name).and_then(|(n, f)| {
        let (_, gz) = SHIPPED.iter().find(|(x, _)| x == n)?;
        Some((format!("{n} {} {}", f["sha256"].as_str()?, m["version"].as_str()?), *gz))
    });
    let (head, blob) = match hit {
        Some((head, gz)) => (head, base64::engine::general_purpose::STANDARD.encode(gz)),
        None => Default::default(),
    };
    BENCHMARK_WORKER.replace("@@SHIPPED@@", &head).replace("@@CONTENT@@", &blob)
}

/// "ubuntu 24.04", or "" when the host does not say.
async fn os_of(session: &HostSession, label: &str, publish: &Publisher) -> Result<String, OpErr> {
    let found = Arc::new(Mutex::new(String::new()));
    for attempt in 0..=MAX_RECONNECTS {
        let f = found.clone();
        let on_line = move |line: String| {
            if let Some(x) = line.strip_prefix("SEYALRUN-OS ") {
                *f.lock().unwrap_or_else(|e| e.into_inner()) = x.trim().to_string();
            }
            std::future::ready(())
        };
        match session.run(PROBE, &[], on_line, false).await {
            Ok(Some(_)) => return Ok(found.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            Ok(None) => {}
            Err(SessionError::Ssh(e)) if e.is_lost() => {
                if !e.is_connection_or_timeout() {
                    return Err(OpErr::Refused(format!("cannot connect: {}: {}", e.type_name(), e.msg)));
                }
            }
            Err(e) => return Err(e.into()),
        }
        if attempt < MAX_RECONNECTS {
            publish.line(format!("[host:{label}] no connection, trying again ({}/{MAX_RECONNECTS})", attempt + 1)).await;
            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    }
    Err(OpErr::Refused("could not connect".into()))
}

pub struct BenchmarkScanExecutor;

#[async_trait]
impl Executor for BenchmarkScanExecutor {
    fn name(&self) -> &'static str {
        BENCHMARK_ACTION
    }
    fn notify_on_success(&self) -> bool {
        false
    }
    fn notify_on_failure(&self) -> bool {
        false
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.benchmark_scan"
    }
    fn class(&self) -> &'static str {
        "BenchmarkScanExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let mut hid = String::new();
        let r = async {
            let (op, args, token, host_id) = host_op_of(req)?;
            hid = host_id.clone();
            let argv = host_ops::argv_for(BENCHMARK_ACTION, &op, &args)?;
            let session = HostSession::resolve(s, &host_id, req, publish).await?;
            let worker = worker_for(&os_of(&session, &host_id, publish).await?);
            let (rc, _) = run_detached(&session, &worker, &token, &argv, &host_id, publish, "").await?;
            Ok(RunResult::new(rc == 0, "", Some(rc as i64)))
        }
        .await;
        finish_lost(r, &hid)
    }
}

pub struct PostureFactsExecutor;

#[async_trait]
impl Executor for PostureFactsExecutor {
    fn name(&self) -> &'static str {
        "posture_facts"
    }
    fn notify_on_success(&self) -> bool {
        false
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.posture_facts"
    }
    fn class(&self) -> &'static str {
        "PostureFactsExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let mut params: Map<String, Value> = req
            .params
            .iter()
            .filter(|(k, _)| !CODE_KEYS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        params.insert("script_content".into(), Value::String(FACTS_SCRIPT.into()));
        params.insert("run_local".into(), Value::Bool(false));
        let mut r2 = req.clone();
        r2.params = params;
        execute_bash(s, &r2, publish).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_carries_the_content_for_that_distribution_only() {
        let m: Value = serde_json::from_str(MANIFEST).unwrap();
        let files = m["files"].as_object().unwrap();
        assert_eq!(files.len(), SHIPPED.len());
        for (name, f) in files {
            let w = worker_for(f["os"].as_str().unwrap());
            assert!(w.contains(&format!("SHIPPED='{name} {} {}'", f["sha256"].as_str().unwrap(), m["version"].as_str().unwrap())));
            let blob = w.split("<<'SEYALRUN_CONTENT_EOF'\n").nth(1).unwrap().split('\n').next().unwrap();
            let gz = base64::engine::general_purpose::STANDARD.decode(blob).unwrap();
            let mut raw = Vec::new();
            flate2::bufread::GzDecoder::new(&gz[..]).read_to_end(&mut raw).unwrap();
            use sha2::Digest;
            assert_eq!(hex::encode(sha2::Sha256::digest(&raw)), f["sha256"].as_str().unwrap());
        }
        for other in ["", "ubuntu 20.04", "rocky 9.5", "ubuntu 24.04 x", "ubuntu2404"] {
            let w = worker_for(other);
            assert!(w.contains("SHIPPED=''") && !w.contains("@@SHIPPED@@") && !w.contains("@@CONTENT@@"), "{other}");
        }
    }


    #[test]
    fn launcher_substitution() {
        let l = launcher_script("WORKER-BODY", "");
        assert!(l.contains("sr_secrets=''"));
        assert!(l.contains("SEYALRUN_WORKER_EOF'\nWORKER-BODY\nSEYALRUN_WORKER_EOF"));
        let l = launcher_script("W", "id\tdXNlcg==\n");
        assert!(l.contains("sr_secrets='aWQJZFhObGNnPT0K'"));
    }

    fn snap(payload: &str, gz: bool) -> Vec<String> {
        let data = if gz {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(payload.as_bytes()).unwrap();
            e.finish().unwrap()
        } else {
            payload.as_bytes().to_vec()
        };
        let b = base64::engine::general_purpose::STANDARD.encode(data);
        let mut v = vec!["noise".to_string(), format!("SEYALRUN-SNAP-BEGIN v1{}", if gz { " gz" } else { "" })];
        v.extend(b.as_bytes().chunks(76).map(|c| String::from_utf8(c.to_vec()).unwrap()));
        v.push("SEYALRUN-SNAP-END".into());
        v
    }

    #[test]
    fn marker_rules() {
        assert_eq!(marker_in(&snap("A\tx\nB\tboot-1.42\nZ\tend\n", false)), "boot-1.42");
        assert_eq!(marker_in(&snap("A\tx\nB\tboot-2.7\nZ\tend\n", true)), "boot-2.7");
        assert_eq!(marker_in(&snap("B\tboot\n", false)), ""); // no end marker
        assert_eq!(marker_in(&["x".to_string()]), "");
        let mut cut = snap("A\nB\tb\nZ\tend\n", true);
        cut.remove(2);
        assert_eq!(marker_in(&cut), "");
    }
}
