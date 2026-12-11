//! Account management: app/_account_ops.py and the executors account_push, rotate_secret,
//! disable_account and remove_account (app/plugins/executors/*.py).

use crate::approval::seg;
use super::bash::{as_dict, cred_str, first_id, host_addr, host_port, inv_get, json, ssh_run};
use super::ssh::{guarded_stdin, new_sentinel, shlex_quote, sudo_guard};
use super::ssh_keys::{generate_private_key, openssh_public_line, py_type};
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult, BASE_SUMMARY};
use crate::pyval::{py_repr, py_str, truthy};
use crate::state::S;
use async_trait::async_trait;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

pub fn register(r: &mut Registry) {
    r.add(Arc::new(AccountPushExecutor));
    r.add(Arc::new(RotateSecretExecutor));
    r.add(Arc::new(DisableAccountExecutor));
    r.add(Arc::new(RemoveAccountExecutor));
}

// ===================================================================== _account_ops

/// `get_secret(client, token, cred_id)`: the credential, registered for masking; None when
/// inventory does not answer 200.
pub async fn get_secret(s: &S, publish: &Publisher, tok: &str, cred_id: &str) -> Result<Option<Value>, ExecError> {
    let r = inv_get(s, &format!("/api/v1/internal/credentials/{}/secret", seg(cred_id)), None, tok, true).await?;
    if r.status().as_u16() != 200 {
        return Ok(None);
    }
    let data = json(r).await?;
    if let Some(sec) = as_dict(&data)?.get("secret") {
        publish.register_secret_dict(sec);
    }
    Ok(Some(data))
}

/// `host_admin_cred_id`: push account, then sudo-capable, then the first linked credential.
pub async fn host_admin_cred_id(s: &S, tok: &str, host_id: &str) -> Result<Option<Value>, ExecError> {
    let r = inv_get(s, "/api/v1/credentials", Some(("host_id", host_id)), tok, true).await?;
    if r.status().as_u16() != 200 {
        return Ok(None);
    }
    let creds = json(r).await?;
    if !truthy(&creds) {
        return Ok(None);
    }
    // `for c in creds`: a dict iterates its (str) keys, a str its characters.
    match &creds {
        Value::Object(_) | Value::String(_) => {
            return Err(ExecError("'str' object has no attribute 'get'".into()))
        }
        Value::Number(_) | Value::Bool(_) => {
            return Err(ExecError(format!("'{}' object is not iterable", py_type(&creds))))
        }
        _ => {}
    }
    if let Value::Array(list) = &creds {
        for key in ["is_push_account", "is_sudo"] {
            for c in list {
                let flag = match c {
                    Value::Object(m) => m.get(key).map(truthy).unwrap_or(false),
                    other => return Err(ExecError(format!("'{}' object has no attribute 'get'", py_type(other)))),
                };
                if flag {
                    return c.get("id").cloned().map(Some).ok_or_else(|| ExecError("'id'".into()));
                }
            }
        }
    }
    first_id(&creds).map(Some)
}

/// `is_privileged(cred)`.
pub fn is_privileged(cred: &Value) -> bool {
    cred.get("is_sudo").map(truthy).unwrap_or(false)
        || cred.get("is_push_account").map(truthy).unwrap_or(false)
        || cred.get("username") == Some(&Value::String("root".into()))
}

/// `conn_command(cred)`.
pub fn conn_command(cred: &Value) -> &'static str {
    if cred.get("is_sudo").map(truthy).unwrap_or(false) && cred.get("username") != Some(&Value::String("root".into())) {
        "sudo -n bash -s"
    } else {
        "bash -s"
    }
}

/// `sudo_exec(cred, script)` -> (command, stdin_data), with a fresh random sentinel.
pub fn sudo_exec(cred: &Value, script: &str) -> (String, String) {
    sudo_exec_with(cred, script, &new_sentinel())
}

/// `sudo_exec(cred, script, sentinel)`.
pub fn sudo_exec_with(cred: &Value, script: &str, sentinel: &str) -> (String, String) {
    if cred.get("username") == Some(&Value::String("root".into())) || !cred.get("is_sudo").map(truthy).unwrap_or(false) {
        return ("bash -s".into(), script.into());
    }
    if cred.get("secret_type") == Some(&Value::String("password".into())) {
        let pw = match cred.get("secret") {
            Some(v @ Value::Object(_)) => v.get("password").map(py_str).unwrap_or_default(),
            Some(v) if truthy(v) => String::new(), // a non-dict secret has no .get (not reachable from inventory)
            _ => String::new(),
        };
        // `-k`: a cached sudo timestamp is ignored. Under a NOPASSWD rule sudo still does not
        // read the password line, so it does not start the script's bash itself: the reader
        // discards stdin up to the sentinel line first (see ssh::sudo_guard).
        return (
            format!("sudo -k -S -p '' {}", sudo_guard(sentinel, "")),
            guarded_stdin(&pw, sentinel, script),
        );
    }
    ("sudo -n bash -s".into(), script.into())
}

/// `get_host(client, token, host_id)`.
pub async fn get_host(s: &S, tok: &str, host_id: &str) -> Result<Option<Value>, ExecError> {
    let r = inv_get(s, &format!("/api/v1/internal/hosts/{}", seg(host_id)), None, tok, true).await?;
    if r.status().as_u16() != 200 {
        return Ok(None);
    }
    json(r).await.map(Some)
}

const USERNAME_PATTERN: &str = r"^[a-z_][a-z0-9_-]{0,31}\$?$";

/// `_USERNAME_RE.match(s)` with Python's `$` (end of string or before a final newline).
fn username_ok(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let body = body.strip_suffix('$').unwrap_or(body);
    let mut it = body.chars();
    match it.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    let rest: Vec<char> = it.collect();
    rest.len() <= 31 && rest.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
}

/// `validate_username(username)`; Err = the UnsafeAccountValue / TypeError text.
pub fn validate_username(u: &Value) -> Result<String, ExecError> {
    let s = match u {
        v if !truthy(v) => String::new(),
        Value::String(s) => s.clone(),
        other => {
            return Err(ExecError(format!(
                "expected string or bytes-like object, got '{}'",
                py_type(other)
            )))
        }
    };
    if !username_ok(&s) {
        return Err(ExecError(format!(
            "unsafe account name {} — must match {USERNAME_PATTERN}",
            py_repr(u)
        )));
    }
    Ok(s)
}

/// `sh_quote(value)` = shlex.quote(value or "").
pub fn sh_quote(v: &str) -> String {
    shlex_quote(v)
}

/// `chpasswd_script(username, password)`.
pub fn chpasswd_script(username: &Value, password: &Value) -> Result<String, ExecError> {
    let u = validate_username(username)?;
    Ok(format!("printf '%s\\n' {} | chpasswd\n", sh_quote(&format!("{u}:{}", py_str(password)))))
}

/// `_USER_SH`: runs a fixed script with /bin/sh AS the account, never as root (the shape of
/// server_policy.sh's user_sh). Whatever the account does to its own home (symlinks, races),
/// the script can only reach what the account could reach anyway.
const USER_SH: &str = concat!(
    "user_sh() {\n",
    "  if command -v runuser >/dev/null 2>&1; then SR_HOME=\"$2\" SR_KEY=\"$3\" runuser -u \"$1\" -- /bin/sh -c \"$4\"\n",
    "  else SR_HOME=\"$2\" SR_KEY=\"$3\" su -s /bin/sh -c \"$4\" \"$1\"; fi\n",
    "}\n",
);

/// As the account, inside its home: refuse a symlinked .ssh or authorized_keys, write a
/// temporary file next to the target and rename it into place.
const KEYS_HEAD: &str = concat!(
    "set -e\n",
    "umask 077\n",
    "cd -- \"$SR_HOME\"\n",
    "if [ -L .ssh ]; then echo \"$SR_HOME/.ssh is a symbolic link; refused\" >&2; exit 1; fi\n",
    "mkdir -p .ssh\n",
    "chmod 700 .ssh\n",
    "if [ -L .ssh/authorized_keys ]; then echo \"$SR_HOME/.ssh/authorized_keys is a symbolic link; refused\" >&2; exit 1; fi\n",
    "if [ -e .ssh/authorized_keys ] && [ ! -f .ssh/authorized_keys ]; then ",
    "echo \"$SR_HOME/.ssh/authorized_keys is not a regular file; refused\" >&2; exit 1; fi\n",
);
const KEYS_APPEND: &str = concat!(
    "if [ -f .ssh/authorized_keys ] && grep -qF -- \"$SR_KEY\" .ssh/authorized_keys; then exit 0; fi\n",
    "t=\"$(mktemp .ssh/.authorized_keys.XXXXXX)\"\n",
    "if [ -f .ssh/authorized_keys ]; then cat .ssh/authorized_keys > \"$t\"; fi\n",
    "printf '%s\\n' \"$SR_KEY\" >> \"$t\"\n",
);
const KEYS_REPLACE: &str = concat!(
    "t=\"$(mktemp .ssh/.authorized_keys.XXXXXX)\"\n",
    "printf '%s\\n' \"$SR_KEY\" > \"$t\"\n",
);
const KEYS_TAIL: &str = concat!("chmod 600 \"$t\"\n", "mv -f \"$t\" .ssh/authorized_keys\n");

/// `authorized_keys_script(username, public_key, replace)`: the root-side snippet that installs
/// `public_key` for `username`, appended when missing (account push) or as the only key
/// (rotation). Everything inside the home directory is done as the account; any refusal exits
/// non-zero, so the caller never records a key the host does not have.
pub fn authorized_keys_script(username: &Value, public_key: &str, replace: bool) -> Result<String, ExecError> {
    let u = sh_quote(&validate_username(username)?);
    let inner = format!("{KEYS_HEAD}{}{KEYS_TAIL}", if replace { KEYS_REPLACE } else { KEYS_APPEND });
    Ok(format!(
        "{USER_SH}sr_home=\"$(getent passwd {u} | cut -d: -f6)\"\n\
         if [ -z \"$sr_home\" ] || [ ! -d \"$sr_home\" ] || [ -L \"$sr_home\" ]; then \
         echo \"home directory of {u} is missing\" >&2; exit 1; fi\n\
         user_sh {u} \"$sr_home\" {} {} </dev/null\n",
        sh_quote(public_key),
        sh_quote(&inner)
    ))
}

/// `_op_snippet(op, username)`.
pub fn op_snippet(op: &str, username: &Value) -> Result<String, ExecError> {
    let u = sh_quote(&validate_username(username)?);
    match op {
        "disable" => Ok(format!(
            "if id {u} &>/dev/null; then usermod -L {u}; usermod -e 1 {u} 2>/dev/null || true; echo \"[ok] $(printf '%s' {u}) disabled\"; else echo \"[skip] no such user $(printf '%s' {u})\"; fi"
        )),
        "remove" => Ok(format!(
            "if id {u} &>/dev/null; then userdel -r {u} 2>/dev/null && echo \"[ok] $(printf '%s' {u}) removed\" || (userdel {u} && echo \"[ok] $(printf '%s' {u}) removed (home kept)\"); else echo \"[skip] no such user $(printf '%s' {u})\"; fi"
        )),
        other => Err(ExecError(format!(
            "unknown account op {}",
            py_repr(&Value::String(other.into()))
        ))),
    }
}

fn subject_id(p: &Map<String, Value>) -> Option<Value> {
    [p.get("subject_credential_id"), p.get("subject_cred_id")]
        .into_iter()
        .flatten()
        .find(|v| truthy(v))
        .cloned()
}

/// `request.params.get("_host_credentials") or {}` (its `.get` is only called per host).
fn host_cred_map(p: &Map<String, Value>) -> Value {
    match p.get("_host_credentials") {
        Some(v) if truthy(v) => v.clone(),
        _ => Value::Object(Map::new()),
    }
}

/// `host_cred_map.get(hid) or request.credential_id or await host_admin_cred_id(...)`.
async fn admin_id_for(
    s: &S,
    tok: &str,
    map: &Value,
    req: &RunRequest,
    hid: &str,
) -> Result<Option<Value>, ExecError> {
    if let Some(v) = as_dict(map)?.get(hid).filter(|v| truthy(v)) {
        return Ok(Some(v.clone()));
    }
    if let Some(c) = req.credential_id.clone().filter(|c| !c.is_empty()) {
        return Ok(Some(Value::String(c)));
    }
    Ok(host_admin_cred_id(s, tok, hid).await?.filter(truthy))
}

fn not_authorized(addr: &str, admin: &Value) -> String {
    format!(
        "[host:{addr}] credential '{}' is not authorized for account operations — enable 'sudo' or mark it a 'push account'",
        admin.get("username").map(py_str).unwrap_or_else(|| "None".into())
    )
}

fn counts(success: i64, failure: i64) -> Map<String, Value> {
    let mut d = Map::new();
    d.insert("success".into(), json!(success));
    d.insert("failure".into(), json!(failure));
    d
}

/// `run_account_op(request, publish_line, op)`.
pub async fn run_account_op(s: &S, req: &RunRequest, publish: &Publisher, op: &str) -> Result<RunResult, ExecError> {
    let tok = s.token("inventory-service");
    let Some(subject_cred_id) = subject_id(&req.params) else {
        return Ok(RunResult::new(false, "subject_credential_id is required", Some(1)));
    };
    let subject = get_secret(s, publish, &tok, &py_str(&subject_cred_id)).await?;
    let Some(subject) = subject.filter(truthy) else {
        return Ok(RunResult::new(false, "subject credential lookup failed", Some(1)));
    };
    let target_user = subject.get("username").cloned().unwrap_or(Value::String(String::new()));
    if !truthy(&target_user) {
        return Ok(RunResult::new(false, "subject credential has no username", Some(1)));
    }
    let snippet = op_snippet(op, &target_user)?;
    let tu = py_str(&target_user);
    let map = host_cred_map(&req.params);
    let (mut success, mut failure) = (0i64, 0i64);
    for hid in &req.target_host_ids {
        let Some(host) = get_host(s, &tok, hid).await?.filter(truthy) else {
            publish.line(format!("[host:{hid}] not found")).await;
            failure += 1;
            continue;
        };
        as_dict(&host)?;
        let addr = host_addr(&host);
        let port = host_port(&host);
        let admin_id = admin_id_for(s, &tok, &map, req, hid).await?;
        let admin = match admin_id {
            Some(id) => get_secret(s, publish, &tok, &py_str(&id)).await?,
            None => None,
        };
        let Some(admin) = admin.filter(truthy) else {
            publish.line(format!("[host:{addr}] no privileged credential available to connect")).await;
            failure += 1;
            continue;
        };
        if !is_privileged(&admin) {
            publish.line(not_authorized(&addr, &admin)).await;
            failure += 1;
            continue;
        }
        publish.line(format!("[host:{addr}] {op} account '{tu}'...")).await;
        let (cmd, stdin) = sudo_exec(&admin, &format!("{snippet}\n"));
        let (code, out, err) = match ssh_run(s, &addr, port, &admin, &cmd, &stdin).await {
            Ok(r) => r,
            Err(e) => {
                publish.line(format!("[host:{addr}] connection error: {e}")).await;
                failure += 1;
                continue;
            }
        };
        for line in super::ssh_known::py_splitlines(&out) {
            publish.line(format!("[host:{addr}] {line}")).await;
        }
        if code == 0 {
            success += 1;
        } else {
            publish
                .line(format!("[host:{addr}] failed (exit={code}): {}", crate::pyval::py_strip(&err)))
                .await;
            failure += 1;
        }
    }
    let ok = failure == 0;
    let summary = format!("{op}: {success} ok, {failure} failed");
    publish.line(&summary).await;
    let mut r = RunResult::new(ok, summary, Some(if ok { 0 } else { 1 }));
    r.details = counts(success, failure);
    Ok(r)
}

// ===================================================================== executors

macro_rules! meta {
    ($name:expr, $module:expr, $class:expr) => {
        fn name(&self) -> &'static str {
            $name
        }
        fn module(&self) -> &'static str {
            $module
        }
        fn class(&self) -> &'static str {
            $class
        }
        fn summary(&self) -> &'static str {
            BASE_SUMMARY
        }
    };
}

pub struct DisableAccountExecutor;
#[async_trait]
impl Executor for DisableAccountExecutor {
    meta!("disable_account", "app.plugins.executors.disable_account", "DisableAccountExecutor");
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        run_account_op(s, req, publish, "disable").await
    }
}

pub struct RemoveAccountExecutor;
#[async_trait]
impl Executor for RemoveAccountExecutor {
    meta!("remove_account", "app.plugins.executors.remove_account", "RemoveAccountExecutor");
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        run_account_op(s, req, publish, "remove").await
    }
}

/// `str` argument check for values Python formats into a shell snippet via sh_quote.
fn quote_value(v: &Value) -> Result<String, ExecError> {
    match v {
        v if !truthy(v) => Ok(sh_quote("")),
        Value::String(s) => Ok(sh_quote(s)),
        other => Err(ExecError(format!(
            "expected string or bytes-like object, got '{}'",
            py_type(other)
        ))),
    }
}

pub struct AccountPushExecutor;
#[async_trait]
impl Executor for AccountPushExecutor {
    meta!("account_push", "app.plugins.executors.account_push", "AccountPushExecutor");
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let Some(subject_cred_id) = subject_id(&req.params) else {
            return Ok(RunResult::new(false, "account_push requires subject_credential_id", Some(1)));
        };
        let tok = s.token("inventory-service");
        let Some(subject) = get_secret(s, publish, &tok, &py_str(&subject_cred_id)).await?.filter(truthy) else {
            return Ok(RunResult::new(false, "subject credential lookup failed", Some(1)));
        };
        let map = host_cred_map(&req.params);
        let mut targets: Vec<(Value, Option<Value>)> = Vec::new();
        for hid in &req.target_host_ids {
            let Some(host) = get_host(s, &tok, hid).await?.filter(truthy) else { continue };
            let admin_id = admin_id_for(s, &tok, &map, req, hid).await?;
            let admin = match admin_id {
                Some(id) => get_secret(s, publish, &tok, &py_str(&id)).await?,
                None => None,
            };
            targets.push((host, admin));
        }
        let (mut success, mut failure) = (0i64, 0i64);
        let target_user = subject.get("username").cloned().unwrap_or(Value::String(String::new()));
        let tu = py_str(&target_user);
        let secret_type = cred_str(&subject, "secret_type", "password");
        let secret = subject.get("secret").cloned().unwrap_or(Value::Object(Map::new()));
        for (h, admin) in &targets {
            as_dict(h)?;
            let addr = host_addr(h);
            let port = host_port(h);
            let Some(admin) = admin.as_ref().filter(|a| truthy(a)) else {
                publish.line(format!("[host:{addr}] no privileged credential available to connect")).await;
                failure += 1;
                continue;
            };
            if !is_privileged(admin) {
                publish.line(not_authorized(&addr, admin)).await;
                failure += 1;
                continue;
            }
            publish.line(format!("[host:{addr}] pushing account '{tu}'...")).await;
            let (exit_code, stderr) = if secret_type == "password" {
                let u = quote_value(&target_user)?;
                let pw = as_dict(&secret)?.get("password").cloned().unwrap_or(Value::String(String::new()));
                let script = format!("id {u} &>/dev/null || useradd -m {u}\n{}", chpasswd_script(&target_user, &pw)?);
                let (cmd, stdin) = sudo_exec(admin, &script);
                let (c, _o, e) = ssh_run(s, &addr, port, admin, &cmd, &stdin).await?;
                (c, e)
            } else if secret_type == "ssh_key" {
                // Python: everything from secret.get(...) to the public key is inside try/except.
                let pk: Result<String, String> = match &secret {
                    Value::Object(m) => match m.get("private_key") {
                        None => Ok(String::new()),
                        Some(Value::String(k)) => Ok(k.clone()),
                        Some(other) => Err(format!("'{}' object has no attribute 'encode'", py_type(other))),
                    },
                    other => Err(format!("'{}' object has no attribute 'get'", py_type(other))),
                };
                let public = match tokio::task::spawn_blocking(move || pk.and_then(|k| openssh_public_line(&k))).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => {
                        publish.line(format!("[host:{addr}] key parse error: {e}")).await;
                        failure += 1;
                        continue;
                    }
                    Err(_) => return Err(ExecError("key parsing task failed".into())),
                };
                let user = validate_username(&target_user)?;
                let u = sh_quote(&user);
                // The key is appended by the account itself, never by root inside a directory
                // the account controls.
                let script = format!(
                    "id {u} &>/dev/null || useradd -m {u}\n{}",
                    authorized_keys_script(&target_user, &public, false)?
                );
                let (cmd, stdin) = sudo_exec(admin, &script);
                let (c, _o, e) = ssh_run(s, &addr, port, admin, &cmd, &stdin).await?;
                (c, e)
            } else {
                publish.line(format!("[host:{addr}] unsupported secret_type: {secret_type}")).await;
                failure += 1;
                continue;
            };
            if exit_code == 0 {
                publish.line(format!("[host:{addr}] account push ok")).await;
                success += 1;
            } else {
                publish
                    .line(format!(
                        "[host:{addr}] account push failed (exit={exit_code}): {}",
                        crate::pyval::py_strip(&stderr)
                    ))
                    .await;
                failure += 1;
            }
        }
        let ok = failure == 0;
        let summary = format!("account_push complete: {success} ok, {failure} failed");
        publish.line(&summary).await;
        let mut r = RunResult::new(ok, summary, Some(if ok { 0 } else { 1 }));
        r.details = counts(success, failure);
        Ok(r)
    }
}

/// `secrets.token_urlsafe(nbytes)` with Python's argument handling.
pub fn token_urlsafe(n: &Value) -> Result<String, ExecError> {
    let nbytes: usize = match n {
        Value::Null => 32,
        Value::Bool(b) => *b as usize,
        Value::Number(num) if py_type(n) == "int" => {
            let t = num.to_string();
            if t.starts_with('-') {
                return Err(ExecError("negative argument not allowed".into()));
            }
            t.parse::<usize>().map_err(|_| ExecError("cannot fit 'int' into an index-sized integer".into()))?
        }
        other => {
            return Err(ExecError(format!(
                "'{}' object cannot be interpreted as an integer",
                py_type(other)
            )))
        }
    };
    if nbytes > 64 * 1024 * 1024 {
        return Err(ExecError("MemoryError".into()));
    }
    let mut b = vec![0u8; nbytes];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut b);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

pub struct RotateSecretExecutor;
#[async_trait]
impl Executor for RotateSecretExecutor {
    meta!("rotate_secret", "app.plugins.executors.rotate_secret", "RotateSecretExecutor");
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let p = &req.params;
        let subject_cred_id = subject_id(p);
        let policy = p.get("policy").cloned().unwrap_or(Value::Object(Map::new()));
        let map = host_cred_map(p);
        let Some(subject_cred_id) = subject_cred_id else {
            return Ok(RunResult::new(false, "rotate_secret requires subject_credential_id", Some(1)));
        };
        let sid = py_str(&subject_cred_id);
        let tok = s.token("inventory-service");
        // The subject and admin secrets are registered where they are fetched, so a host that
        // echoes one cannot put it in the run output.
        let r = inv_get(s, &format!("/api/v1/internal/credentials/{}/secret", seg(&sid)), None, &tok, true).await?;
        if r.status().as_u16() != 200 {
            return Ok(RunResult::new(
                false,
                format!("subject credential lookup failed: {}", r.status().as_u16()),
                Some(1),
            ));
        }
        let subject = json(r).await?;
        if let Some(sec) = subject.get("secret") {
            publish.register_secret_dict(sec);
        }
        let mut targets: Vec<(Value, Option<Value>)> = Vec::new();
        for hid in &req.target_host_ids {
            let resp = inv_get(s, &format!("/api/v1/internal/hosts/{}", seg(hid)), None, &tok, false).await?;
            if resp.status().as_u16() != 200 {
                continue;
            }
            let admin_id = admin_id_for(s, &tok, &map, req, hid).await?;
            let mut admin = None;
            if let Some(id) = admin_id {
                let ar = inv_get(
                    s,
                    &format!("/api/v1/internal/credentials/{}/secret", seg(&py_str(&id))),
                    None,
                    &tok,
                    true,
                )
                .await?;
                if ar.status().as_u16() == 200 {
                    let a = json(ar).await?;
                    if let Some(sec) = a.get("secret") {
                        publish.register_secret_dict(sec);
                    }
                    admin = Some(a);
                }
            }
            targets.push((json(resp).await?, admin));
        }
        let subj = as_dict(&subject)?;
        let target_user = subj.get("username").cloned().unwrap_or(Value::String(String::new()));
        let tu = py_str(&target_user);
        let secret_type = cred_str(&subject, "secret_type", "password");
        let new_secret: Value = if secret_type == "password" {
            let length = as_dict(&policy)?.get("length").cloned().unwrap_or(json!(24));
            let pw = token_urlsafe(&length)?;
            publish.register(&pw);
            json!({ "password": pw })
        } else if secret_type == "ssh_key" {
            let kt = as_dict(&policy)?.get("key_type").cloned().unwrap_or(json!("ed25519"));
            let (pem, _public) = tokio::task::spawn_blocking(move || generate_private_key(&kt))
                .await
                .map_err(|_| ExecError("key generation task failed".into()))?
                .map_err(ExecError)?;
            json!({ "private_key": pem, "passphrase": "" })
        } else {
            return Ok(RunResult::new(false, format!("unsupported secret_type: {secret_type}"), Some(1)));
        };
        let (mut success, mut failure) = (0i64, 0i64);
        for (h, admin) in &targets {
            as_dict(h)?;
            let addr = host_addr(h);
            let port = host_port(h);
            let Some(admin) = admin.as_ref().filter(|a| truthy(a)) else {
                publish.line(format!("[host:{addr}] no privileged credential available to connect")).await;
                failure += 1;
                continue;
            };
            as_dict(admin)?; // ar.json() is used as is: is_privileged calls .get on it
            if !is_privileged(admin) {
                publish.line(not_authorized(&addr, admin)).await;
                failure += 1;
                continue;
            }
            publish.line(format!("[host:{addr}] rotating secret for '{tu}'...")).await;
            let script = if secret_type == "password" {
                chpasswd_script(&target_user, &new_secret["password"])?
            } else {
                let pem = new_secret["private_key"].as_str().unwrap_or_default().to_string();
                let public = tokio::task::spawn_blocking(move || openssh_public_line(&pem))
                    .await
                    .map_err(|_| ExecError("key parsing task failed".into()))?
                    .map_err(ExecError)?;
                // Written by the account itself (temp file + rename), never by root inside a
                // directory the account controls.
                authorized_keys_script(&target_user, &public, true)?
            };
            let (cmd, stdin) = sudo_exec(admin, &script);
            let (exit_code, _out, stderr) = ssh_run(s, &addr, port, admin, &cmd, &stdin).await?;
            if exit_code == 0 {
                publish.line(format!("[host:{addr}] rotation applied")).await;
                success += 1;
            } else {
                publish
                    .line(format!(
                        "[host:{addr}] rotation failed (exit={exit_code}): {}",
                        crate::pyval::py_strip(&stderr)
                    ))
                    .await;
                failure += 1;
            }
        }
        if failure > 0 {
            let mut r = RunResult::new(
                false,
                format!("rotation failed on {failure}/{} hosts — DB not updated", success + failure),
                Some(1),
            );
            r.details = counts(success, failure);
            return Ok(r);
        }
        let tok = s.token("inventory-service");
        let url = format!(
            "{}/api/v1/internal/credentials/{}/secret",
            s.cfg.inventory_service_url.trim_end_matches('/'),
            seg(&sid)
        );
        let body = crate::pyval::dumps_db(&json!({ "secret": new_secret }));
        let mut rq = s
            .http
            .put(url)
            .timeout(Duration::from_secs(10))
            .header("X-Service-Token", &tok)
            .header("Content-Type", "application/json")
            .body(body);
        for (k, v) in s.caller_headers(None) {
            rq = rq.header(k, v);
        }
        let upd = rq.send().await.map_err(|e| ExecError(super::ssh::http_err_text(&e)))?;
        let code = upd.status().as_u16();
        if code != 200 && code != 204 {
            publish
                .line(format!("[warn] secret rotated on hosts but DB update failed: {code}"))
                .await;
        }
        let summary = format!("rotate_secret complete: {success} hosts updated");
        publish.line(&summary).await;
        let mut r = RunResult::new(true, summary, Some(0));
        r.details = counts(success, 0);
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// validate / chpasswd / op_snippet / sudo_exec / conn_command / is_privileged against the
    /// recorded Python outcomes.
    #[test]
    fn builders_match_python() {
        let (mut n, mut bad) = (0, Vec::new());
        for l in include_str!("../../tests/b1_shlex.jsonl").lines() {
            let r: Value = serde_json::from_str(l).unwrap();
            let f = r["fn"].as_str().unwrap();
            let i = &r["in"];
            let res: Result<Value, ExecError> = match f {
                "validate" => validate_username(i).map(Value::String),
                "chpasswd" => chpasswd_script(&i[0], &i[1]).map(Value::String),
                "op_snippet" => op_snippet(i[0].as_str().unwrap(), &i[1]).map(Value::String),
                "sudo_exec" => Ok(json!(sudo_exec_with(i, "SCRIPT\n", "SENTINEL"))),
                "keys_script" => authorized_keys_script(&i[0], i[1].as_str().unwrap(), i[2].as_bool().unwrap()).map(Value::String),
                "conn_command" => Ok(json!(conn_command(i))),
                "is_privileged" => Ok(json!(is_privileged(i))),
                _ => continue,
            };
            let got = match res {
                Ok(v) => json!({ "out": v }),
                Err(e) => json!({ "err": e.0 }),
            };
            let mut want = r.clone();
            let w = want.as_object_mut().unwrap();
            for k in ["fn", "in", "type"] {
                w.remove(k);
            }
            n += 1;
            if got != want {
                bad.push(format!("{f} {i}: got {got} want {want}"));
            }
        }
        assert!(bad.is_empty(), "{} of {n} differ:\n{}", bad.len(), bad.join("\n"));
        eprintln!("builders_match_python: {n} cases identical");
    }

    /// What sudo starts, on the stdin sudo leaves behind: all of it under NOPASSWD, all but the
    /// first line when it asked for the password.
    fn as_sudo_would(stdin: &str, args: &[&str], sudo_reads_password: bool) -> (Option<i32>, String, String) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let stdin = if sudo_reads_password { stdin.split_once('\n').unwrap().1 } else { stdin };
        let mut child = Command::new("bash")
            .arg("-c")
            .arg(super::super::ssh::SUDO_READER)
            .arg("MARK")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("bash");
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let o = child.wait_with_output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }

    /// A password that is itself a command is never run, whether or not sudo consumed its line
    /// (under NOPASSWD the old `sudo -S bash -s` ran it as the first line of the script).
    #[test]
    fn sudo_password_line_is_never_run() {
        let proof = std::env::temp_dir().join(format!("sr-sudo-guard-{}", new_sentinel()));
        let password = format!("touch {}; echo LEAKED", proof.display());
        let script = "echo \"script ran: $1 $2\"; cat\nthe rest of stdin\n";
        for asked in [true, false] {
            let (code, out, err) = as_sudo_would(&guarded_stdin(&password, "MARK", script), &["a", "b c"], asked);
            assert_eq!((code, out.as_str()), (Some(0), "script ran: a b c\nthe rest of stdin\n"), "asked={asked} {err}");
            assert!(!proof.exists() && !format!("{out}{err}").contains("LEAKED"), "asked={asked}");
        }
        // no sentinel: nothing runs
        let (code, out, err) = as_sudo_would("echo LEAKED\necho script\n", &[], false);
        assert_eq!((code, out.as_str(), err.as_str()), (Some(97), "", ""));
        for pw in [super::super::ssh::SUDO_READER, "$(echo LEAKED)", "`echo LEAKED`", "'; echo LEAKED; '", "-n", "exit 0"] {
            let (code, out, err) = as_sudo_would(&guarded_stdin(pw, "MARK", "echo ok\n"), &[], false);
            assert_eq!((code, out.as_str(), err.as_str()), (Some(0), "ok\n", ""), "{pw}");
        }
    }

    #[test]
    fn sudo_exec_never_starts_the_script_shell_on_the_shared_stdin() {
        let cred = json!({"username": "ops", "is_sudo": true, "secret_type": "password", "secret": {"password": "pw"}});
        let (cmd, stdin) = sudo_exec_with(&cred, "SCRIPT\n", "MARK");
        assert_eq!(cmd, format!("sudo -k -S -p '' bash -c '{}' MARK", super::super::ssh::SUDO_READER));
        assert_eq!(stdin, "pw\nMARK\nSCRIPT\n");
        assert!(!super::super::ssh::SUDO_READER.contains('\''));
        // a fresh, unguessable sentinel per call
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let (cmd, stdin) = sudo_exec(&cred, "S");
            let mark = cmd.rsplit(' ').next().unwrap().to_string();
            assert!(mark.len() == 32 && mark.chars().all(|c| c.is_ascii_hexdigit()));
            assert_eq!(stdin, format!("pw\n{mark}\nS"));
            seen.insert(mark);
        }
        assert_eq!(seen.len(), 50);
    }

    #[test]
    fn token_rules() {
        assert_eq!(token_urlsafe(&json!(24)).unwrap().len(), 32);
        assert_eq!(token_urlsafe(&json!(null)).unwrap().len(), 43);
        assert_eq!(token_urlsafe(&json!(true)).unwrap().len(), 2);
        assert_eq!(token_urlsafe(&json!(0)).unwrap(), "");
        assert_eq!(token_urlsafe(&json!(-1)).unwrap_err().0, "negative argument not allowed");
        assert_eq!(
            token_urlsafe(&json!(2.0)).unwrap_err().0,
            "'float' object cannot be interpreted as an integer"
        );
        assert_eq!(
            token_urlsafe(&json!("5")).unwrap_err().0,
            "'str' object cannot be interpreted as an integer"
        );
        let t = token_urlsafe(&json!(48)).unwrap();
        assert!(t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }
}
