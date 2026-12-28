//! Executor bash_script (app/plugins/executors/bash_script.py): run a script locally (an
//! explicit opt-in) or over SSH on each target host, with the per-host credential and sudo
//! resolution. posture_facts (hostops.rs) runs this same machinery with a fixed script.

use crate::approval::seg;
use super::ssh::{self, port_of, shlex_quote, shlex_split};
use super::ssh_keys::py_type;
use super::ssh_known::py_splitlines;
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult, BASE_SUMMARY};
use crate::pyval::{py_str, py_strip, truthy};
use crate::state::S;
use async_trait::async_trait;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

pub fn register(r: &mut Registry) {
    r.add(Arc::new(BashScriptExecutor));
}

pub struct BashScriptExecutor;

#[async_trait]
impl Executor for BashScriptExecutor {
    fn name(&self) -> &'static str {
        "bash_script"
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.bash_script"
    }
    fn class(&self) -> &'static str {
        "BashScriptExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        execute_bash(s, req, publish).await
    }
}

/// `dict.get(k, default)` on a JSON object.
fn get<'a>(m: &'a serde_json::Map<String, Value>, k: &str) -> Option<&'a Value> {
    m.get(k)
}

/// `a or b` over JSON values.
fn or<'a>(a: Option<&'a Value>, b: &'a Value) -> &'a Value {
    match a {
        Some(v) if truthy(v) => v,
        _ => b,
    }
}

/// `x.get(...)` on a value that must be a dict: the AttributeError text otherwise.
pub(crate) fn as_dict(v: &Value) -> Result<&serde_json::Map<String, Value>, ExecError> {
    v.as_object()
        .ok_or_else(|| ExecError(format!("'{}' object has no attribute 'get'", py_type(v))))
}

/// `int(v)` as `_max_parallel` is parsed; Err = the exception text.
fn py_int_text(v: &Value) -> Result<i128, ExecError> {
    crate::pyval::py_int(v).map_err(|_| match v {
        Value::String(s) => ExecError(format!(
            "invalid literal for int() with base 10: {}",
            crate::pyval::py_repr(&Value::String(s.clone()))
        )),
        Value::Number(_) => ExecError("cannot convert float NaN to integer".into()),
        other => ExecError(format!(
            "int() argument must be a string, a bytes-like object or a real number, not '{}'",
            py_type(other)
        )),
    })
}

/// shlex.split on a JSON value: a non-str has no `.read` (shlex treats it as a stream).
pub(crate) fn split_value(v: &Value) -> Result<Vec<String>, ExecError> {
    match v {
        Value::String(s) => shlex_split(s).map_err(ExecError),
        other => Err(ExecError(format!("'{}' object has no attribute 'read'", py_type(other)))),
    }
}

/// `_quoted_args(raw)`.
pub(crate) fn quoted_args(raw: &Value) -> Result<String, ExecError> {
    if !truthy(raw) {
        return Ok(String::new());
    }
    Ok(split_value(raw)?
        .iter()
        .map(|t| shlex_quote(t))
        .collect::<Vec<_>>()
        .join(" "))
}

pub(crate) async fn execute_bash(s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
    let p = &req.params;
    let empty = Value::String(String::new());
    let script = or(get(p, "script_content"), get(p, "inline_script").unwrap_or(&empty)).clone();
    let run_local = get(p, "run_local").map(truthy).unwrap_or(false);
    if !truthy(&script) {
        return Ok(RunResult::new(false, "no script_content provided", Some(1)));
    }
    let script_args = get(p, "script_args").cloned().unwrap_or(Value::String(String::new()));
    if run_local {
        if get(p, "_dry_run").map(truthy).unwrap_or(false) {
            let Value::String(a) = &script_args else {
                return Err(ExecError(format!(
                    "can only concatenate str (not \"{}\") to str",
                    py_type(&script_args)
                )));
            };
            publish.line(format!("[dry-run] would run locally: bash -s -- {a}")).await;
            return Ok(RunResult::new(true, "", Some(0)));
        }
        return run_local_script(&script, &script_args, publish).await;
    }
    if req.target_host_ids.is_empty() {
        return Ok(RunResult::new(false, "no target_host_ids", Some(1)));
    }
    let mp = match get(p, "_max_parallel") {
        Some(v) if truthy(v) => py_int_text(v)?,
        _ => 1,
    };
    let max_parallel = mp.clamp(1, 1 << 20) as usize;
    let sem = Arc::new(tokio::sync::Semaphore::new(max_parallel));
    let script_ref = &script;
    let futs = req.target_host_ids.iter().map(|h| {
        let sem = sem.clone();
        async move {
            let _permit = sem.acquire().await.map_err(|_| ExecError("semaphore closed".into()))?;
            run_on_host(s, h, script_ref, req, publish).await
        }
    });
    // asyncio.gather: the first exception propagates. (Python leaves the other hosts' tasks
    // running detached; here they are cancelled with the run.)
    let results = futures_util::future::try_join_all(futs).await?;
    let all_ok = results.iter().all(|ok| *ok);
    Ok(RunResult::new(all_ok, "", Some(if all_ok { 0 } else { 1 })))
}

// ------------------------------------------------------------------ local run

/// Kills the script's process group when the run is cancelled (SIGTERM, SIGKILL after 5 s)
/// and removes the temp file.
struct LocalGuard {
    child: Option<tokio::process::Child>,
    tmp: Option<std::path::PathBuf>,
}

pub(crate) fn kill_group(pid: i32, sig: i32) {
    // os.killpg(os.getpgid(pid), sig); a vanished process is ignored.
    // SAFETY: plain syscalls on a pid we started.
    unsafe {
        let pg = libc::getpgid(pid);
        if pg > 0 {
            libc::killpg(pg, sig);
        }
    }
}

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let (Ok(None), Some(pid)) = (child.try_wait(), child.id()) {
                let pid = pid as i32;
                kill_group(pid, libc::SIGTERM);
                let wait = async move {
                    if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                        kill_group(pid, libc::SIGKILL);
                        let _ = child.wait().await;
                    }
                };
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        h.spawn(wait);
                    }
                    Err(_) => kill_group(pid, libc::SIGKILL),
                }
            }
        }
        if let Some(t) = self.tmp.take() {
            let _ = std::fs::remove_file(t);
        }
    }
}

/// `str(UnicodeDecodeError)` for `bytes.decode()` (utf-8, strict).
pub(crate) fn utf8_error_text(b: &[u8], e: std::str::Utf8Error) -> String {
    let p = e.valid_up_to();
    match e.error_len() {
        None => {
            let n = b.len() - p;
            if n == 1 {
                format!("'utf-8' codec can't decode byte 0x{:02x} in position {p}: unexpected end of data", b[p])
            } else {
                format!(
                    "'utf-8' codec can't decode bytes in position {p}-{}: unexpected end of data",
                    b.len() - 1
                )
            }
        }
        Some(n) => {
            let first = b[p];
            let bad_start = (0x80..=0xc1).contains(&first) || first >= 0xf5;
            if bad_start {
                format!("'utf-8' codec can't decode byte 0x{first:02x} in position {p}: invalid start byte")
            } else if n == 1 {
                format!("'utf-8' codec can't decode byte 0x{first:02x} in position {p}: invalid continuation byte")
            } else {
                format!(
                    "'utf-8' codec can't decode bytes in position {p}-{}: invalid continuation byte",
                    p + n - 1
                )
            }
        }
    }
}

/// asyncio StreamReader line limit (2**16).
const LINE_LIMIT: usize = 65536;

async fn run_local_script(script: &Value, script_args: &Value, publish: &Publisher) -> Result<RunResult, ExecError> {
    let Value::String(body) = script else {
        return Err(ExecError(format!("write() argument must be str, not {}", py_type(script))));
    };
    // tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) then chmod 0700.
    let dir = std::env::var_os("TMPDIR")
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let tmp = tempfile::Builder::new()
        .prefix("tmp")
        .suffix(".sh")
        .rand_bytes(8)
        .tempfile_in(dir)
        .map_err(|e| ExecError(format!("{e}")))?;
    let (file, path) = tmp.keep().map_err(|e| ExecError(format!("{e}")))?;
    let mut guard = LocalGuard {
        child: None,
        tmp: Some(path.clone()),
    };
    {
        use std::io::Write;
        let mut f = file;
        f.write_all(body.as_bytes()).map_err(|e| ExecError(format!("{e}")))?;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).map_err(|e| ExecError(format!("{e}")))?;
    }
    let args = if truthy(script_args) {
        split_value(script_args)?
    } else {
        Vec::new()
    };
    let (rd, wr) = std::io::pipe().map_err(|e| ExecError(format!("{e}")))?;
    let wr2 = wr.try_clone().map_err(|e| ExecError(format!("{e}")))?;
    let mut cmd = tokio::process::Command::new("bash");
    // Allowlisted environment only: the script is template-author code and must not see this
    // service's secrets (agent::env_with).
    cmd.env_clear()
        .envs(super::agent::env_with(&[]))
        .arg(&path)
        .args(&args)
        .stdin(std::process::Stdio::inherit())
        .stdout(wr)
        .stderr(wr2)
        .kill_on_drop(false);
    // start_new_session=True: a new session, so the script and its children form one group.
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| ExecError(format!("{e}")))?;
    drop(cmd); // closes our copies of the pipe's write end
    guard.child = Some(child);
    let mut reader = tokio::net::unix::pipe::Receiver::from_owned_fd(std::os::fd::OwnedFd::from(rd))
        .map_err(|e| ExecError(format!("{e}")))?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 65536];
    loop {
        let n = reader.read(&mut chunk).await.map_err(|e| ExecError(format!("{e}")))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        loop {
            match buf.iter().position(|&c| c == b'\n') {
                Some(i) if i > LINE_LIMIT => {
                    return Err(ExecError("Separator is found, but chunk is longer than limit".into()));
                }
                Some(i) => {
                    let line: Vec<u8> = buf.drain(..=i).collect();
                    publish.line(decode_line(&line)?).await;
                }
                None => {
                    if buf.len() > LINE_LIMIT {
                        return Err(ExecError("Separator is not found, and chunk exceed the limit".into()));
                    }
                    break;
                }
            }
        }
    }
    if !buf.is_empty() {
        publish.line(decode_line(&buf)?).await;
    }
    let status = match guard.child.as_mut() {
        Some(c) => c.wait().await.map_err(|e| ExecError(format!("{e}")))?,
        None => return Err(ExecError("no child".into())),
    };
    guard.child = None;
    use std::os::unix::process::ExitStatusExt;
    let rc = status.code().map(i64::from).or_else(|| status.signal().map(|s| -(s as i64))).unwrap_or(-1);
    Ok(RunResult::new(rc == 0, "", Some(rc)))
}

/// `line.decode().rstrip()`.
fn decode_line(b: &[u8]) -> Result<String, ExecError> {
    let s = std::str::from_utf8(b).map_err(|e| ExecError(utf8_error_text(b, e)))?;
    Ok(s.trim_end_matches(crate::pyval::is_py_space).to_string())
}

// ------------------------------------------------------------------ inventory calls

/// One GET to inventory-service: (status, response). Transport failures escape (the runner
/// prints them as `[error] ...`).
/// A path segment WHATWG URL parsing collapses (seg() gives "." / ".." ids as %2E / %2E%2E).
pub(crate) fn is_dot_segment(p: &str) -> bool {
    p.eq_ignore_ascii_case("%2e") || p.eq_ignore_ascii_case("%2e%2e") || p == "." || p == ".."
}

/// The answer to a request never sent: an id that cannot be one path segment is not found.
pub(crate) fn not_found() -> reqwest::Response {
    reqwest::Response::from(axum::http::Response::builder().status(404).body(Vec::<u8>::new()).unwrap())
}

pub(crate) async fn inv_get(
    s: &S,
    path: &str,
    query: Option<(&str, &str)>,
    tok: &str,
    caller: bool,
) -> Result<reqwest::Response, ExecError> {
    if path.split('/').any(is_dot_segment) {
        return Ok(not_found());
    }
    let url = format!("{}{}", s.cfg.inventory_service_url.trim_end_matches('/'), path);
    let mut rq = s
        .http
        .get(url)
        .timeout(Duration::from_secs(10))
        .header("X-Service-Token", tok);
    if let Some(q) = query {
        rq = rq.query(&[q]);
    }
    if caller {
        for (k, v) in s.caller_headers(None) {
            rq = rq.header(k, v);
        }
    }
    rq.send().await.map_err(|e| ExecError(ssh::http_err_text(&e)))
}

pub(crate) async fn json(r: reqwest::Response) -> Result<Value, ExecError> {
    ssh::json_of(r).await.map_err(ExecError)
}

/// `x[key]` with a str key on a non-dict: Python's TypeError text.
fn str_index_err(v: &Value) -> ExecError {
    ExecError(match v {
        Value::String(_) => "string indices must be integers, not 'str'".into(),
        Value::Array(_) => "list indices must be integers or slices, not str".into(),
        other => format!("'{}' object is not subscriptable", py_type(other)),
    })
}

/// `rr.json()[0]["id"]` on a truthy JSON body.
pub(crate) fn first_id(v: &Value) -> Result<Value, ExecError> {
    let first = match v {
        Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
        // A decoded JSON object only has str keys: dict[0] is KeyError(0).
        Value::Object(_) => return Err(ExecError("0".into())),
        Value::String(s) => Value::String(s.chars().next().map(String::from).unwrap_or_default()),
        other => return Err(ExecError(format!("'{}' object is not subscriptable", py_type(other)))),
    };
    match &first {
        Value::Object(m) => m.get("id").cloned().ok_or_else(|| ExecError("'id'".into())),
        other => Err(str_index_err(other)),
    }
}

/// `host.get("ip") or host.get("ip_address") or host.get("hostname") or ""`.
pub(crate) fn host_addr(host: &Value) -> String {
    ["ip", "ip_address", "hostname"]
        .iter()
        .filter_map(|k| host.get(*k))
        .find(|v| truthy(v))
        .map(py_str)
        .unwrap_or_default()
}

/// `host.get("port") or host.get("ssh_port") or 22`.
pub(crate) fn host_port(host: &Value) -> u16 {
    ["port", "ssh_port"]
        .iter()
        .filter_map(|k| host.get(*k))
        .find(|v| truthy(v))
        .map(|v| port_of(v, 22))
        .unwrap_or(22)
}

/// `cred.get(k, default)` as the str Python would pass on.
pub(crate) fn cred_str(cred: &Value, k: &str, default: &str) -> String {
    match cred.get(k) {
        None => default.to_string(),
        Some(v) => py_str(v),
    }
}

/// `cred.get("secret", {})` where the callee calls `.get` on it.
pub(crate) fn cred_secret(cred: &Value, secret_type: &str) -> Result<Value, ExecError> {
    match cred.get("secret") {
        None => Ok(Value::Object(Default::default())),
        Some(v @ Value::Object(_)) => Ok(v.clone()),
        Some(v) if secret_type == "password" || secret_type == "ssh_key" => {
            Err(ExecError(format!("'{}' object has no attribute 'get'", py_type(v))))
        }
        Some(v) => Ok(v.clone()),
    }
}

/// `_ssh_exec.run_command(...)` with an inventory credential; an exception escapes.
pub(crate) async fn ssh_run(
    s: &S,
    addr: &str,
    port: u16,
    cred: &Value,
    command: &str,
    stdin: &str,
) -> Result<(i32, String, String), ExecError> {
    let stype = cred_str(cred, "secret_type", "password");
    let secret = cred_secret(cred, &stype)?;
    let user = cred_str(cred, "username", "root");
    ssh::run_command(s, addr, port, &user, &stype, &secret, command, Some(stdin), None)
        .await
        .map_err(|e| ExecError(e.msg))
}

/// `_run_on_host`: Ok(ok) or the exception that escapes.
async fn run_on_host(s: &S, host_id: &str, script: &Value, req: &RunRequest, publish: &Publisher) -> Result<bool, ExecError> {
    publish.line(format!("[host:{host_id}] fetching host info...")).await;
    let p = &req.params;
    let tok = s.token("inventory-service");
    let resp = inv_get(s, &format!("/api/v1/internal/hosts/{}", seg(host_id)), None, &tok, false).await?;
    if resp.status().as_u16() != 200 {
        publish
            .line(format!("[host:{host_id}] host lookup failed: {}", resp.status().as_u16()))
            .await;
        return Ok(false);
    }
    let host = json(resp).await?;
    // host_cred_map.get(...) is evaluated here, after the host lookup.
    let host_cred_map = match get(p, "_host_credentials") {
        Some(v) if truthy(v) => as_dict(v)?.clone(),
        _ => serde_json::Map::new(),
    };
    let mut cred_id: Option<Value> = host_cred_map
        .get(host_id)
        .filter(|v| truthy(v))
        .cloned()
        .or_else(|| req.credential_id.clone().filter(|c| !c.is_empty()).map(Value::String));
    if cred_id.is_none() {
        let rr = inv_get(s, "/api/v1/credentials", Some(("host_id", host_id)), &tok, true).await?;
        if rr.status().as_u16() == 200 {
            let body = json(rr).await?;
            if truthy(&body) {
                cred_id = Some(first_id(&body)?).filter(truthy);
            }
        }
    }
    let Some(cred_id) = cred_id else {
        publish.line(format!("[host:{host_id}] no credential available to connect")).await;
        return Ok(false);
    };
    let cid = py_str(&cred_id);
    let cr = inv_get(s, &format!("/api/v1/internal/credentials/{}/secret", seg(&cid)), None, &tok, true).await?;
    if cr.status().as_u16() != 200 {
        publish.line(format!("[host:{host_id}] credential lookup failed")).await;
        return Ok(false);
    }
    let cred = json(cr).await?;
    if let Some(sec) = as_dict(&cred)?.get("secret") {
        publish.register_secret_dict(sec);
    }
    let use_sudo = get(p, "use_sudo").map(truthy).unwrap_or(false);
    let mut sudo_pw = Value::String(String::new());
    if use_sudo {
        let sudo_cred_id = or(get(p, "sudo_credential_id"), &cred_id).clone();
        let sudo_cred = if sudo_cred_id == cred_id {
            cred.clone()
        } else {
            let sc = inv_get(
                s,
                &format!("/api/v1/internal/credentials/{}/secret", seg(&py_str(&sudo_cred_id))),
                None,
                &tok,
                true,
            )
            .await?;
            if sc.status().as_u16() != 200 {
                publish.line(format!("[host:{host_id}] sudo credential lookup failed")).await;
                return Ok(false);
            }
            let c = json(sc).await?;
            if let Some(sec) = as_dict(&c)?.get("secret") {
                publish.register_secret_dict(sec);
            }
            c
        };
        let st = sudo_cred.get("secret_type").cloned().unwrap_or(Value::Null);
        if st != Value::String("password".into()) {
            publish
                .line(format!(
                    "[host:{host_id}] use_sudo requires a password-type credential (the resolved credential is {}) — set sudo_credential_id to a password credential",
                    py_str(&st)
                ))
                .await;
            return Ok(false);
        }
        // sudo_cred.get("secret", {}).get("password", "")
        let sec = match sudo_cred.get("secret") {
            None => Value::Object(Default::default()),
            Some(v) => v.clone(),
        };
        sudo_pw = as_dict(&sec)?
            .get("password")
            .cloned()
            .unwrap_or(Value::String(String::new()));
    }
    as_dict(&host)?;
    let addr = host_addr(&host);
    let port = host_port(&host);
    let args = quoted_args(get(p, "script_args").unwrap_or(&Value::String(String::new())))?;
    let mut remote_cmd = if args.is_empty() {
        "bash -s".to_string()
    } else {
        py_strip(&format!("bash -s -- {args}")).to_string()
    };
    let script_text = py_str(script);
    let mut stdin_data = script_text.clone();
    let mut shown_cmd = remote_cmd.clone();
    if use_sudo {
        // sudo does not ask under a NOPASSWD rule, and the password line must not then become
        // the first line of the script: sudo starts a reader that discards stdin up to a
        // one-time sentinel line, and only that starts `bash -s` (see ssh::sudo_guard).
        let mark = ssh::new_sentinel();
        shown_cmd = format!("sudo -k -S -p '' -- {remote_cmd}");
        remote_cmd = format!("sudo -k -S -p '' -- {}", ssh::sudo_guard(&mark, &args));
        stdin_data = ssh::guarded_stdin(&py_str(&sudo_pw), &mark, &script_text);
    }
    let sudo_tag = if use_sudo { " (sudo)" } else { "" };
    if get(p, "_dry_run").map(truthy).unwrap_or(false) {
        publish
            .line(format!("[host:{addr}] [dry-run] would run: {shown_cmd}{sudo_tag}"))
            .await;
        return Ok(true);
    }
    publish.line(format!("[host:{addr}] connecting...{sudo_tag}")).await;
    let (code, stdout, stderr) = ssh_run(s, &addr, port, &cred, &remote_cmd, &stdin_data).await?;
    let both = format!("{stdout}{stderr}");
    for line in py_splitlines(&both) {
        publish.line(format!("[host:{host_id}] {line}")).await;
    }
    Ok(code == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_args_match_python() {
        let (mut n, mut bad) = (0, Vec::new());
        for l in include_str!("../../tests/b1_shlex.jsonl").lines() {
            let r: Value = serde_json::from_str(l).unwrap();
            if r["fn"] != "quoted_args" {
                continue;
            }
            let got = match quoted_args(&r["in"]) {
                Ok(v) => serde_json::json!({ "out": v }),
                Err(e) => serde_json::json!({ "err": e.0 }),
            };
            let mut want = r.clone();
            let w = want.as_object_mut().unwrap();
            for k in ["fn", "in", "type"] {
                w.remove(k);
            }
            n += 1;
            if got != want {
                bad.push(format!("{}: got {got} want {want}", r["in"]));
            }
        }
        assert!(bad.is_empty(), "{} of {n} differ:\n{}", bad.len(), bad.join("\n"));
        eprintln!("quoted_args_match_python: {n} cases identical");
    }

    /// Hostile ids stay one literal path segment of the upstream URL (as reqwest sends it).
    #[test]
    fn hostile_ids_stay_one_segment() {
        for id in ["a/../b", "x?y", "x#y", "%2e%2e", "..", ".", "a b", "\u{1}", "é"] {
            if id == "." || id == ".." {
                // WHATWG collapses %2E%2E too: inv_get never sends such a path.
                let u = reqwest::Url::parse(&format!("http://inv/api/v1/internal/hosts/{}", seg(id))).unwrap();
                assert_ne!(u.path_segments().unwrap().next_back(), Some(seg(id).as_str()), "{id:?} -> {u}");
                assert!(is_dot_segment(&seg(id)));
                continue;
            }
            assert!(!is_dot_segment(&seg(id)));
            let u =reqwest::Url::parse(&format!("http://inv/api/v1/internal/hosts/{}", seg(id))).unwrap();
            let segs: Vec<&str> = u.path_segments().unwrap().collect();
            assert_eq!(segs.len(), 5, "{id:?} -> {u}");
            assert!(u.query().is_none() && u.fragment().is_none(), "{id:?} -> {u}");
            let back = percent_encoding::percent_decode_str(segs[4]).decode_utf8().unwrap();
            assert_eq!(back, id, "{id:?} -> {u}");
        }
    }

    #[test]
    fn decode_errors() {
        assert_eq!(decode_line(b"x \t\n").unwrap(), "x");
        let b = b"\xffok";
        let e = std::str::from_utf8(b).unwrap_err();
        assert_eq!(
            utf8_error_text(b, e),
            "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte"
        );
    }
}
