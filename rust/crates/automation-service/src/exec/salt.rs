//! app/plugins/executors/salt_ssh.py: executors `salt_ssh_command` (`salt-ssh -r '<cmd>'`,
//! nothing needed on the target) and `salt_ssh_state` (SLS content from the template).
//!
//! The roster is generated per run from inventory into a private tempdir (0600), keys go into
//! a per-run ssh-agent (`priv: agent-forwarding`), passwords are registered with the run's
//! masking scope before the roster is written, and zone gateway chains become ProxyJump.

use super::agent::{
    agent_add_key, dget, env_with, makedirs, merged_output, oserror, returncode, seg,
    start_ssh_agent, tname, write_text, Inventory, Proc, Scope, Spawn, TmpDir,
};
use super::ansible::{host_addr, host_key, host_port, resolve_cred, resolve_login_cred, sudo_password};
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult};
use crate::pyval::{py_str, py_strip, truthy};
use crate::state::S;
use async_trait::async_trait;
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub fn register(r: &mut Registry) {
    r.add(Arc::new(SaltSshCommandExecutor));
    r.add(Arc::new(SaltSshStateExecutor));
}

const SSH_OPTIONS_BASE: [&str; 2] = ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"];

/// Host-key posture. Python's salt_ssh.py ALWAYS disables verification (its own comment says
/// "Set SSH_KNOWN_HOSTS_PATH to enforce verification instead", but the code never reads it).
/// DELIBERATE DIFFERENCE (security): with SSH_KNOWN_HOSTS_PATH configured the Rust port
/// verifies host keys against it (StrictHostKeyChecking=yes, no `-i`); unset = Python's
/// permissive options, with a warning in the log.
pub(crate) fn host_key_options(known_hosts: &str) -> Vec<String> {
    if known_hosts.is_empty() {
        SSH_OPTIONS_BASE.iter().map(|o| o.to_string()).collect()
    } else {
        vec![
            "StrictHostKeyChecking=yes".into(),
            format!("UserKnownHostsFile={known_hosts}"),
        ]
    }
}

/// Python `int(v)` with its error texts (the ProxyJump port is converted unguarded).
fn py_int_strict(v: &Value) -> Result<i128, ExecError> {
    match crate::pyval::py_int(v) {
        Ok(i) => Ok(i),
        Err(()) => Err(ExecError(match v {
            Value::String(s) => format!(
                "invalid literal for int() with base 10: {}",
                super::agent::repr(s)
            ),
            other => format!(
                "int() argument must be a string, a bytes-like object or a real number, not '{}'",
                tname(other)
            ),
        })),
    }
}

/// `(v or "").strip()` where v must be a str when truthy.
fn strip_or_empty(v: Option<&Value>) -> Result<String, ExecError> {
    match v.filter(|v| truthy(v)) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(py_strip(s).to_string()),
        Some(other) => Err(super::agent::no_attr(other, "strip")),
    }
}

/// `proxy_jump_spec(chain)`: `ssh -J` value, root ancestor first.
pub(crate) fn proxy_jump_spec(chain: &[Value]) -> Result<String, ExecError> {
    let mut hops = vec![];
    for hop in chain {
        let host = strip_or_empty(dget(hop, "host")?)?;
        if host.is_empty() {
            continue;
        }
        let user = strip_or_empty(dget(hop, "username")?)?;
        let port = match dget(hop, "port")?.filter(|v| truthy(v)) {
            Some(v) => py_int_strict(v)?,
            None => 22,
        };
        hops.push(if user.is_empty() {
            format!("{host}:{port}")
        } else {
            format!("{user}@{host}:{port}")
        });
    }
    Ok(hops.join(","))
}

/// One resolved target: (host, cred, sudo_pw, proxy_jump, agent_hops).
pub(crate) struct Target {
    host: Value,
    cred: Value,
    sudo_pw: Option<Value>,
    proxy_jump: String,
    agent_hops: Vec<Value>,
}

/// `(cred or {}).get(k, default)`.
fn cget(cred: &Value, k: &str, default: Value) -> Result<Value, ExecError> {
    if !truthy(cred) {
        return Ok(default);
    }
    Ok(dget(cred, k)?.cloned().unwrap_or(default))
}

/// `build_roster(targets, agent_sock_path, thin_dir)` -> (roster, passwords).
pub(crate) fn build_roster(
    targets: &[(Value, Value, Option<Value>, String)],
    agent_sock: &str,
    thin_dir: &str,
    known_hosts: &str,
) -> Result<(Map<String, Value>, Vec<Value>), ExecError> {
    let mut roster = Map::new();
    let mut passwords: Vec<Value> = vec![];
    for (idx, (host, cred, sudo_pw, proxy_jump)) in targets.iter().enumerate() {
        let addr = host_addr(host)?;
        let port = host_port(host)?;
        let key = host_key(host, idx)?;
        let mut entry = Map::new();
        entry.insert("host".into(), addr);
        entry.insert("port".into(), port);
        entry.insert("user".into(), cget(cred, "username", json!("root"))?);
        entry.insert("thin_dir".into(), json!(thin_dir));
        let secret_type = cget(cred, "secret_type", Value::Null)?;
        if secret_type == json!("ssh_key") {
            entry.insert("priv".into(), json!("agent-forwarding"));
        } else if secret_type == json!("password") {
            let secret = cget(cred, "secret", json!({}))?;
            let password = dget(&secret, "password")?.cloned().unwrap_or(json!(""));
            entry.insert("passwd".into(), password.clone());
            if truthy(&password) {
                passwords.push(password);
            }
        }
        let mut opts: Vec<Value> = host_key_options(known_hosts).into_iter().map(Value::String).collect();
        if secret_type == json!("ssh_key") {
            opts.push(json!(format!("IdentityAgent={agent_sock}")));
        }
        if !proxy_jump.is_empty() {
            opts.push(json!(format!("ProxyJump={proxy_jump}")));
        }
        entry.insert("ssh_options".into(), Value::Array(opts));
        if let Some(pw) = sudo_pw.as_ref().filter(|p| !p.is_null()) {
            entry.insert("sudo".into(), json!(true));
            entry.insert("tty".into(), json!(true));
            if truthy(pw) && !passwords.contains(pw) {
                passwords.push(pw.clone());
            }
            if !entry.contains_key("passwd") {
                entry.insert("passwd".into(), pw.clone());
            }
        }
        roster.insert(key, Value::Object(entry));
    }
    Ok((roster, passwords))
}

/// `master_config(tmpdir, states_dir)`.
pub(crate) fn master_config(tmpdir: &str, states_dir: &str) -> Value {
    json!({
        "root_dir": tmpdir,
        "cachedir": format!("{tmpdir}/cache"),
        "pki_dir": format!("{tmpdir}/pki"),
        "log_file": format!("{tmpdir}/salt-ssh.log"),
        "file_roots": {"base": [states_dir]},
        "ssh_log_file": format!("{tmpdir}/ssh.log"),
    })
}

/// `(stdout or "").rstrip()` on a value that must be a str when truthy.
fn rstrip_val(v: Option<&Value>) -> Result<String, ExecError> {
    match v.filter(|v| truthy(v)) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.trim_end_matches(crate::pyval::is_py_space).to_string()),
        Some(other) => Err(super::agent::no_attr(other, "rstrip")),
    }
}

/// `summarize(payload, raw)` -> (ok, output).
pub(crate) fn summarize(payload: &Value, raw: bool) -> Result<(bool, String), ExecError> {
    let m = match payload {
        Value::Object(m) if !m.is_empty() => m,
        _ => return Ok((false, "salt-ssh returned no result".into())),
    };
    let mut ok = true;
    let mut lines: Vec<String> = vec![];
    let mut items: Vec<(&String, &Value)> = m.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    for (target, result) in items {
        if let Value::Object(r) = result {
            if r.get("retcode").is_some_and(truthy) {
                ok = false;
            }
        }
        if raw {
            if let Value::Object(r) = result {
                let stdout = rstrip_val(r.get("stdout"))?;
                let stderr = rstrip_val(r.get("stderr"))?;
                let rc = r.get("retcode").cloned().unwrap_or(json!(0));
                lines.push(format!("--- {target} (exit {})", py_str(&rc)));
                if !stdout.is_empty() {
                    lines.push(stdout);
                }
                if !stderr.is_empty() {
                    lines.push(format!("[stderr] {stderr}"));
                }
            } else {
                lines.push(format!("--- {target}\n{}", py_str(result)));
            }
            continue;
        }
        if let Value::Object(r) = result {
            let states: Vec<(&String, &Map<String, Value>)> = r
                .iter()
                .filter_map(|(k, v)| match v {
                    Value::Object(sr) if sr.contains_key("result") => Some((k, sr)),
                    _ => None,
                })
                .collect();
            if !states.is_empty() {
                let failed: Vec<&(&String, &Map<String, Value>)> = states
                    .iter()
                    .filter(|(_, sr)| sr.get("result") == Some(&Value::Bool(false)))
                    .collect();
                let changed = states
                    .iter()
                    .filter(|(_, sr)| sr.get("changes").is_some_and(truthy))
                    .count();
                if !failed.is_empty() {
                    ok = false;
                    lines.push(format!(
                        "--- {target}: FAILED ({}/{} states)",
                        failed.len(),
                        states.len()
                    ));
                    for (sid, sr) in failed.iter().take(10) {
                        let c = sr.get("comment").cloned().unwrap_or(json!(""));
                        lines.push(format!("    {sid}: {}", py_str(&c)));
                    }
                } else {
                    lines.push(format!(
                        "--- {target}: ok ({} states, {changed} changed)",
                        states.len()
                    ));
                }
                continue;
            }
            if r.contains_key("stderr") || r.contains_key("stdout") {
                ok = ok && !r.get("retcode").is_some_and(truthy);
                let pick = r
                    .get("stdout")
                    .filter(|v| truthy(v))
                    .or_else(|| r.get("stderr").filter(|v| truthy(v)));
                lines.push(format!("--- {target}: {}", rstrip_val(pick)?));
                continue;
            }
        }
        ok = false;
        lines.push(format!("--- {target}: {}", py_str(result)));
    }
    Ok((ok, lines.join("\n")))
}

/// `salt_ssh_argv(conf_dir, roster_path, target_keys, raw_command=, state_name=)`.
pub(crate) fn salt_ssh_argv(
    conf_dir: &str,
    roster_path: &str,
    keys: &[String],
    raw_command: &str,
    state_name: &str,
    ignore_host_keys: bool,
) -> Vec<String> {
    let mut argv: Vec<String> = [
        "salt-ssh",
        "-c",
        conf_dir,
        "--roster-file",
        roster_path,
        "--out",
        "json",
        "--static",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if ignore_host_keys {
        argv.push("-i".into());
    }
    argv.push("-L".into());
    argv.push(keys.join(","));
    if !raw_command.is_empty() {
        argv.push("-r".into());
        argv.push(raw_command.into());
    } else {
        argv.push("state.apply".into());
        argv.push(state_name.into());
    }
    argv
}

/// `shlex.quote(s)`.
pub(crate) fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        return s.into();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// Python iteration over a JSON value (list items, dict keys, str characters).
fn py_iter(v: &Value) -> Result<Vec<Value>, ExecError> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::Object(m) => Ok(m.keys().map(|k| json!(k)).collect()),
        Value::String(s) => Ok(s.chars().map(|c| json!(c.to_string())).collect()),
        other => Err(ExecError(format!("'{}' object is not iterable", tname(other)))),
    }
}

/// `_resolve_targets(request, publish_line)`.
async fn resolve_targets(s: &S, req: &RunRequest, publish: &Publisher) -> Result<Vec<Target>, ExecError> {
    let p = &req.params;
    let host_cred_map = p
        .get("_host_credentials")
        .filter(|v| truthy(v))
        .cloned()
        .unwrap_or(json!({}));
    let use_sudo = p.get("use_sudo").is_some_and(truthy);
    let sudo_credential_id = p.get("sudo_credential_id").cloned().unwrap_or(Value::Null);

    let mut targets = vec![];
    let inv = Inventory::new(s);
    let shared_sudo_cred = if truthy(&sudo_credential_id) {
        resolve_cred(&inv, &sudo_credential_id).await?
    } else {
        None
    };
    for hid in &req.target_host_ids {
        let resp = inv
            .get(
                &format!("/api/v1/internal/hosts/{}", crate::approval::seg(hid)),
                &[],
                false,
            )
            .await?;
        if resp.status != 200 {
            continue;
        }
        let host = resp.json()?;
        let cred = resolve_login_cred(&inv, &host_cred_map, req.credential_id.as_deref(), hid).await?;
        let Some(cred) = cred.filter(|c| truthy(c)) else {
            publish
                .line(format!("[host:{hid}] no credential available to connect — skipping host"))
                .await;
            continue;
        };
        let mut sudo_pw = None;
        if use_sudo {
            let sudo_cred = if truthy(&sudo_credential_id) {
                shared_sudo_cred.clone()
            } else {
                Some(cred.clone())
            };
            let ok = match sudo_cred.as_ref().filter(|c| truthy(c)) {
                Some(sc) => dget(sc, "secret_type")? == Some(&json!("password")),
                None => false,
            };
            if !ok {
                publish
                    .line(format!("[host:{hid}] use_sudo needs a password-type credential — skipping host"))
                    .await;
                continue;
            }
            sudo_pw = sudo_password(sudo_cred.as_ref().expect("checked"))?;
        }

        let mut proxy_jump = String::new();
        let mut agent_hops = vec![];
        let zone_id = dget(&host, "zone_id")?.cloned().unwrap_or(Value::Null);
        if truthy(&zone_id) {
            let chain_v = match inv
                .get_raw(
                    &format!("/api/v1/internal/zones/{}/gateway-chain", seg(&zone_id)),
                    &[],
                    false,
                )
                .await
            {
                Err(_) => json!([]), // httpx.HTTPError
                Ok(cr) if cr.status == 200 => {
                    let j = cr.json()?;
                    let base = if truthy(&j) { j } else { json!({}) };
                    dget(&base, "chain")?
                        .filter(|c| truthy(c))
                        .cloned()
                        .unwrap_or(json!([]))
                }
                Ok(_) => json!([]),
            };
            let mut chain = vec![];
            let mut host_ip: Option<String> = None;
            for h in py_iter(&chain_v)? {
                let hop_host = strip_or_empty(dget(&h, "host")?)?.to_lowercase();
                if host_ip.is_none() {
                    host_ip = Some(strip_or_empty(dget(&host, "ip")?)?.to_lowercase());
                }
                if Some(&hop_host) != host_ip.as_ref() {
                    chain.push(h);
                }
            }
            if !chain.is_empty() {
                let mut unusable: Vec<Value> = vec![];
                for hop in &chain {
                    let cid = dget(hop, "credential_id")?.cloned().unwrap_or(Value::Null);
                    let hop_cred = resolve_cred(&inv, &cid).await?;
                    let usable = match hop_cred.as_ref().filter(|c| truthy(c)) {
                        Some(hc) => dget(hc, "secret_type")? == Some(&json!("ssh_key")),
                        None => false,
                    };
                    if !usable {
                        unusable.push(
                            dget(hop, "host")?
                                .filter(|v| truthy(v))
                                .cloned()
                                .unwrap_or(json!("?")),
                        );
                    } else {
                        let hc = hop_cred.expect("checked");
                        let secret = dget(&hc, "secret")?.cloned().unwrap_or(json!({}));
                        agent_hops.push(dget(&secret, "private_key")?.cloned().unwrap_or(json!("")));
                    }
                }
                if !unusable.is_empty() {
                    let mut names = vec![];
                    for (i, u) in unusable.iter().enumerate() {
                        match u {
                            Value::String(s) => names.push(s.clone()),
                            other => {
                                return Err(ExecError(format!(
                                    "sequence item {i}: expected str instance, {} found",
                                    tname(other)
                                )))
                            }
                        }
                    }
                    publish
                        .line(format!(
                            "[host:{hid}] gateway(s) {} have no SSH-key credential — \
                             salt-ssh jumps with the ssh-agent, so this host is skipped rather than \
                             connected to directly",
                            names.join(", ")
                        ))
                        .await;
                    continue;
                }
                proxy_jump = proxy_jump_spec(&chain)?;
            }
        }
        targets.push(Target {
            host,
            cred,
            sudo_pw,
            proxy_jump,
            agent_hops,
        });
    }
    Ok(targets)
}

/// `_run_salt_ssh(targets, publish_line, raw_command=, state_content=)`.
async fn run_salt_ssh(
    targets: Vec<Target>,
    publish: &Publisher,
    raw_command: &str,
    state_content: &str,
    known_hosts: &str,
) -> Result<RunResult, ExecError> {
    if known_hosts.is_empty() {
        tracing::warn!(target: "app.plugins.executors.salt_ssh", "SSH_KNOWN_HOSTS_PATH is not set: salt-ssh runs without host key verification");
    }
    let mut scope = Scope::default();
    let tmp = TmpDir::new()?;
    let tmpdir = tmp.str();
    let basename = tmp
        .path()
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp_ref: &TmpDir = scope.tmp.insert(tmp);
    let states_dir = format!("{tmpdir}/states");
    makedirs(&states_dir)?;
    let thin_dir = format!("/tmp/.seyalrun-salt-{basename}");

    let (agent, sock) = start_ssh_agent(tmp_ref).await?;
    // salt_ssh.py stops its agent with terminate(): the agent's pid, not its group.
    scope.agent = agent.map(|a| Proc {
        child: a.child,
        group: false,
    });

    let mut flat = vec![];
    for t in targets {
        if super::agent::dget(&t.cred, "secret_type")? == Some(&json!("ssh_key")) {
            let secret = dget(&t.cred, "secret")?.cloned().unwrap_or(json!({}));
            let key = dget(&secret, "private_key")?.cloned().unwrap_or(json!(""));
            agent_add_key(&sock, Some(&key)).await?;
        }
        for hop_key in &t.agent_hops {
            agent_add_key(&sock, Some(hop_key)).await?;
        }
        flat.push((t.host, t.cred, t.sudo_pw, t.proxy_jump));
    }

    let (roster, passwords) = build_roster(&flat, &sock, &thin_dir, known_hosts)?;
    for pw in &passwords {
        if let Value::String(p) = pw {
            publish.register(p);
        }
    }

    let roster_path = format!("{tmpdir}/roster");
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&roster_path)
            .map_err(|e| oserror(&e, Some(&roster_path)))?;
        f.write_all(super::pyyaml::safe_dump(&Value::Object(roster.clone()), false).as_bytes())
            .map_err(|e| oserror(&e, None))?;
    }

    let conf_dir = format!("{tmpdir}/conf");
    makedirs(&conf_dir)?;
    write_text(
        &format!("{conf_dir}/master"),
        &super::pyyaml::safe_dump(&master_config(&tmpdir, &states_dir), false),
    )?;

    let mut state_name = "";
    if !state_content.is_empty() {
        state_name = "seyalrun_job";
        write_text(&format!("{states_dir}/{state_name}.sls"), state_content)?;
    }

    let mut keys: Vec<String> = roster.keys().cloned().collect();
    keys.sort();
    let argv = salt_ssh_argv(
        &conf_dir,
        &roster_path,
        &keys,
        raw_command,
        state_name,
        known_hosts.is_empty(),
    );
    publish
        .line(format!(
            "$ salt-ssh -L {} {}",
            keys.join(","),
            if !raw_command.is_empty() {
                format!("-r {}", shlex_quote(raw_command))
            } else {
                format!("state.apply {state_name}")
            }
        ))
        .await;

    let (out_r, so, se) = merged_output()?;
    let mut sp = Spawn::new(argv);
    sp.stdout = so;
    sp.stderr = se;
    sp.env = Some(env_with(&[("SSH_AUTH_SOCK", &sock)]));
    sp.cwd = Some(std::path::Path::new(&tmpdir));
    scope.main = Some(Proc {
        child: sp.spawn()?,
        group: false,
    });
    let out = super::agent::read_all(out_r).await?;
    let st = {
        let main = scope.main.as_mut().expect("main child");
        main.child.wait().await.map_err(|e| oserror(&e, None))?
    };
    scope.main = None;
    let rc = returncode(st);
    let text = String::from_utf8_lossy(&out).into_owned();

    let mut payload = None;
    if let Some(brace) = text.find('{') {
        payload = crate::pyval::loads(text[brace..].as_bytes()).ok();
    }
    let result = match payload {
        None => {
            let chars: Vec<char> = text.chars().collect();
            let tail: String = chars[chars.len().saturating_sub(4000)..].iter().collect();
            let masked = publish.mask(&tail);
            RunResult::new(
                false,
                format!("salt-ssh produced no JSON result:\n{masked}"),
                Some(if rc == 0 { 1 } else { rc }),
            )
        }
        Some(payload) => {
            let (ok, summary) = summarize(&payload, !raw_command.is_empty())?;
            let mut details = Map::new();
            details.insert("targets".into(), json!(roster.len()));
            RunResult {
                ok,
                output: publish.mask(&summary),
                exit_code: Some(if ok {
                    0
                } else if rc == 0 {
                    1
                } else {
                    rc
                }),
                details,
            }
        }
    };
    scope.finish();
    Ok(result)
}

pub struct SaltSshCommandExecutor;

#[async_trait]
impl Executor for SaltSshCommandExecutor {
    fn name(&self) -> &'static str {
        "salt_ssh_command"
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.salt_ssh"
    }
    fn class(&self) -> &'static str {
        "SaltSshCommandExecutor"
    }
    fn summary(&self) -> &'static str {
        "Run a raw shell command on hosts over salt-ssh (no Python needed on target)."
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        if req.target_host_ids.is_empty() {
            return Ok(RunResult::new(false, "no target_host_ids", Some(1)));
        }
        let p = &req.params;
        let v = p
            .get("command")
            .filter(|v| truthy(v))
            .or_else(|| p.get("script_content").filter(|v| truthy(v)))
            .cloned()
            .unwrap_or(json!(""));
        let command = py_strip(&py_str(&v)).to_string();
        if command.is_empty() {
            return Ok(RunResult::new(false, "no command", Some(1)));
        }
        let targets = resolve_targets(s, req, publish).await?;
        if targets.is_empty() {
            return Ok(RunResult::new(false, "could not resolve any target hosts", Some(1)));
        }
        run_salt_ssh(targets, publish, &command, "", &s.cfg.ssh_known_hosts_path).await
    }
}

pub struct SaltSshStateExecutor;

#[async_trait]
impl Executor for SaltSshStateExecutor {
    fn name(&self) -> &'static str {
        "salt_ssh_state"
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.salt_ssh"
    }
    fn class(&self) -> &'static str {
        "SaltSshStateExecutor"
    }
    fn summary(&self) -> &'static str {
        "Apply Salt state (SLS) content to hosts over salt-ssh."
    }
    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        if req.target_host_ids.is_empty() {
            return Ok(RunResult::new(false, "no target_host_ids", Some(1)));
        }
        let v = req
            .params
            .get("script_content")
            .filter(|v| truthy(v))
            .cloned()
            .unwrap_or(json!(""));
        let sls = py_str(&v);
        if py_strip(&sls).is_empty() {
            return Ok(RunResult::new(false, "no SLS content", Some(1)));
        }
        let targets = resolve_targets(s, req, publish).await?;
        if targets.is_empty() {
            return Ok(RunResult::new(false, "could not resolve any target hosts", Some(1)));
        }
        run_salt_ssh(targets, publish, "", &sls, &s.cfg.ssh_known_hosts_path).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// summarize / build_roster / proxy_jump_spec / shlex.quote / argv recorded from the real
    /// Python (rust/parity/automation_exec_b2_builders.py).
    #[test]
    fn builders_match_python() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_builders.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture");
        let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
        let err_or = |r: Result<Value, ExecError>| match r {
            Ok(v) => json!({"ok": v}),
            Err(e) => json!({"error": e.0}),
        };
        for line in data.lines() {
            let rec = crate::pyval::loads(line.as_bytes()).unwrap();
            let kind = rec["kind"].as_str().unwrap().to_string();
            let got = match kind.as_str() {
                "summarize" => err_or(
                    summarize(&rec["payload"], rec["raw"].as_bool().unwrap()).map(|(ok, out)| json!([ok, out])),
                ),
                "proxy_jump" => err_or(proxy_jump_spec(rec["chain"].as_array().unwrap()).map(Value::String)),
                "shlex" => json!({"ok": shlex_quote(rec["s"].as_str().unwrap())}),
                "roster" => {
                    let targets: Vec<(Value, Value, Option<Value>, String)> = rec["targets"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|t| {
                            let sp = if t[2].is_null() { None } else { Some(t[2].clone()) };
                            (t[0].clone(), t[1].clone(), sp, t[3].as_str().unwrap().to_string())
                        })
                        .collect();
                    err_or(build_roster(&targets, "/tmp/tmpabcdefgh/agent.sock", "/tmp/.seyalrun-salt-tmpabcdefgh", "").map(
                        |(r, pw)| json!([super::super::pyyaml::safe_dump(&Value::Object(r), false), pw]),
                    ))
                }
                "master" => json!({"ok": super::super::pyyaml::safe_dump(
                    &master_config("/tmp/tmpabcdefgh", "/tmp/tmpabcdefgh/states"), false)}),
                "argv" => json!({"ok": salt_ssh_argv(
                    "/c", "/r",
                    &rec["keys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect::<Vec<_>>(),
                    rec["raw"].as_str().unwrap(), rec["state"].as_str().unwrap(), true)}),
                _ => continue,
            };
            assert_eq!(got, rec["want"], "{kind}: {}", line);
            *counts.entry(kind).or_default() += 1;
        }
        eprintln!("salt builder fixtures identical: {counts:?}");
        assert!(counts.get("summarize").copied().unwrap_or(0) >= 300);
        assert!(counts.get("roster").copied().unwrap_or(0) >= 100);
    }

    /// SSH_KNOWN_HOSTS_PATH set: strict verification, no `-i` (deliberate difference from Python).
    #[test]
    fn known_hosts_configured_is_strict() {
        let t = vec![(
            json!({"id": "h1", "ip": "10.0.0.1"}),
            json!({"username": "u", "secret_type": "ssh_key", "secret": {"private_key": "k"}}),
            None,
            "jump@gw:22".to_string(),
        )];
        let (r, _) = build_roster(&t, "/s/agent.sock", "/tmp/x", "/etc/ssh/known_hosts").unwrap();
        assert_eq!(
            r["host_h1"]["ssh_options"],
            json!(["StrictHostKeyChecking=yes", "UserKnownHostsFile=/etc/ssh/known_hosts",
                   "IdentityAgent=/s/agent.sock", "ProxyJump=jump@gw:22"])
        );
        let a = salt_ssh_argv("/c", "/r", &["host_h1".into()], "id", "", false);
        assert!(!a.contains(&"-i".to_string()));
        let a = salt_ssh_argv("/c", "/r", &["host_h1".into()], "id", "", true);
        assert!(a.contains(&"-i".to_string()));
        let (r, _) = build_roster(&t, "/s/agent.sock", "/tmp/x", "").unwrap();
        assert_eq!(r["host_h1"]["ssh_options"][0], json!("StrictHostKeyChecking=no"));
    }
}
