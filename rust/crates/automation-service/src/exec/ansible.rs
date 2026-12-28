//! app/plugins/executors/ansible_playbook.py: executor `ansible_playbook` and the shared
//! dispatch `run_ansible_playbook` (also used by POST /test-connection).
//!
//! Per run: a private tempdir with inventory.yml (connection vars only), one ansible-vault
//! encrypted host_vars/<host>/vault.yml per host with a password (vault password generated per
//! run, handed over through an inheritable pipe as /dev/fd/N), SSH keys loaded into a per-run
//! `ssh-agent` (never written to disk), then `ansible-playbook` in its own session with its
//! output streamed line by line. A dropped future (job timeout) SIGTERMs the playbook's
//! process group, waits up to 5 s, SIGKILLs it, stops the agent and removes the tempdir.

use super::agent::{
    agent_add_key, dget, env_with, makedirs, merged_output, oserror, password_pipe, returncode,
    seg, start_ssh_agent, tname, write_text, Inventory, Lines, Proc, Scope, Spawn, TmpDir,
};
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult, BASE_SUMMARY};
use crate::pyval::{dumps_db, py_int, py_str, py_strip, truthy};
use crate::state::S;
use async_trait::async_trait;
use serde_json::{json, Map, Value};
use std::os::fd::AsRawFd;
use std::sync::{Arc, OnceLock};

pub fn register(r: &mut Registry) {
    r.add(Arc::new(AnsiblePlaybookExecutor));
}

/// One target: (host record, credential, sudo password). `None` and JSON null are both
/// Python's None (an absent credential is skipped before this point).
pub type HostTriple = (Value, Option<Value>, Option<Value>);

// ------------------------------------------------------------------ _DiffCollector

fn task_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"^TASK \[(.*)\] \*+\n?\z").expect("task re"))
}
fn result_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    // Python's `\s` (str.isspace) also covers U+001C..U+001F.
    R.get_or_init(|| {
        regex::Regex::new(r"^(changed|ok|failed|fatal|skipping): \[([^\]\s\x1c-\x1f]+)").expect("result re")
    })
}

/// Parses `--check --diff` output into {host: [{"task", "diff"}]} (details["diff_summary"]).
#[derive(Default)]
pub(crate) struct DiffCollector {
    current_task: String,
    buffer: Vec<String>,
    in_diff: bool,
    pub by_host: Map<String, Value>,
}

impl DiffCollector {
    pub fn feed(&mut self, line: &str) {
        if let Some(c) = task_re().captures(line) {
            self.current_task = c[1].to_string();
            self.buffer.clear();
            self.in_diff = false;
            return;
        }
        if line.starts_with("---") && line.contains("before") {
            self.in_diff = true;
            self.buffer = vec![line.to_string()];
            return;
        }
        if self.in_diff {
            if let Some(c) = result_re().captures(line) {
                let host = c[2].to_string();
                let joined = self.buffer.join("\n");
                let diff_text = py_strip(&joined);
                if !diff_text.is_empty() {
                    let e = self
                        .by_host
                        .entry(host)
                        .or_insert_with(|| Value::Array(vec![]));
                    if let Value::Array(a) = e {
                        a.push(json!({"task": self.current_task, "diff": diff_text}));
                    }
                }
                self.buffer.clear();
                self.in_diff = false;
                return;
            }
            self.buffer.push(line.to_string());
        }
    }
}

// ------------------------------------------------------------------ build_inventory

/// `h.get("ip") or h.get("ip_address") or h.get("hostname") or ""`.
pub(crate) fn host_addr(h: &Value) -> Result<Value, ExecError> {
    for k in ["ip", "ip_address", "hostname"] {
        if let Some(v) = dget(h, k)?.filter(|v| truthy(v)) {
            return Ok(v.clone());
        }
    }
    Ok(Value::String(String::new()))
}

/// `int(h.get("port") or h.get("ssh_port") or 22)`, 22 on TypeError/ValueError.
pub(crate) fn host_port(h: &Value) -> Result<Value, ExecError> {
    let mut raw = None;
    for k in ["port", "ssh_port"] {
        if let Some(v) = dget(h, k)?.filter(|v| truthy(v)) {
            raw = Some(v.clone());
            break;
        }
    }
    Ok(match raw {
        None => json!(22),
        Some(v) => match py_int(&v) {
            Ok(i) => serde_json::from_str::<Value>(&i.to_string()).unwrap_or(json!(22)),
            Err(()) => json!(22),
        },
    })
}

/// `f"host_{h.get('id', idx)}"`.
pub(crate) fn host_key(h: &Value, idx: usize) -> Result<String, ExecError> {
    Ok(match dget(h, "id")? {
        Some(v) => format!("host_{}", py_str(v)),
        None => format!("host_{idx}"),
    })
}

/// `x.get(k, default)` on a value that must be a dict.
fn get_or(v: &Value, k: &str, default: Value) -> Result<Value, ExecError> {
    Ok(dget(v, k)?.cloned().unwrap_or(default))
}

/// `cred[k]` (KeyError) on a dict.
fn index(v: &Value, k: &str) -> Result<Value, ExecError> {
    match v {
        Value::Object(m) => m
            .get(k)
            .cloned()
            .ok_or_else(|| ExecError(crate::pyval::py_repr(&Value::String(k.into())))),
        other => Err(ExecError(format!("'{}' object is not subscriptable", tname(other)))),
    }
}

/// `host_key_ssh_args(known_hosts)`: strict checking against the configured known_hosts file,
/// or no checking when none is configured.
pub(crate) fn host_key_ssh_args(known_hosts: &str) -> String {
    if known_hosts.is_empty() {
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null".into()
    } else {
        format!(
            "-o StrictHostKeyChecking=yes -o UserKnownHostsFile={}",
            super::ssh::shlex_quote(known_hosts)
        )
    }
}

static WARNED_NO_HOSTKEY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `_known_hosts_path()`: the configured file, or "" (no verification) with a one-time warning.
pub fn known_hosts_path(s: &S) -> String {
    let p = py_strip(&s.cfg.ssh_known_hosts_path).to_string();
    if p.is_empty() && !WARNED_NO_HOSTKEY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        tracing::warn!(target: "app.plugins.executors.ansible_playbook", "Ansible SSH host-key verification disabled (SSH_KNOWN_HOSTS_PATH unset) — MITM risk");
    }
    p
}

/// `build_inventory(hosts, agent_sock_path, known_hosts)` -> (inventory, vault vars by host key,
/// agent keys).
pub(crate) fn build_inventory(
    hosts: &[HostTriple],
    agent_sock: &str,
    known_hosts: &str,
) -> Result<(Value, Map<String, Value>, Vec<(String, Value)>), ExecError> {
    let mut inv_hosts = Map::new();
    let mut vault_vars = Map::new();
    let mut agent_keys = vec![];
    for (idx, (h, cred, sudo_pw)) in hosts.iter().enumerate() {
        let addr = host_addr(h)?;
        let port = host_port(h)?;
        let key = host_key(h, idx)?;
        let mut hvars = Map::new();
        hvars.insert("ansible_host".into(), addr);
        hvars.insert("ansible_port".into(), port);
        let mut hvault = Map::new();
        if let Some(c) = cred.as_ref().filter(|c| truthy(c)) {
            hvars.insert("ansible_user".into(), get_or(c, "username", json!("root"))?);
            let st = dget(c, "secret_type")?;
            if st == Some(&json!("password")) {
                let secret = index(c, "secret")?;
                hvault.insert("ansible_ssh_pass".into(), get_or(&secret, "password", json!(""))?);
            } else if st == Some(&json!("ssh_key")) {
                let secret = index(c, "secret")?;
                agent_keys.push((key.clone(), get_or(&secret, "private_key", json!(""))?));
                hvars.insert(
                    "ansible_ssh_common_args".into(),
                    json!(format!(
                        "{} -o IdentityAgent={agent_sock}",
                        host_key_ssh_args(known_hosts)
                    )),
                );
            }
        }
        if let Some(pw) = sudo_pw.as_ref().filter(|p| !p.is_null()) {
            hvars.insert("ansible_become".into(), json!(true));
            hvars.insert("ansible_become_method".into(), json!("sudo"));
            hvault.insert("ansible_become_password".into(), pw.clone());
        }
        inv_hosts.insert(key.clone(), Value::Object(hvars));
        if !hvault.is_empty() {
            vault_vars.insert(key, Value::Object(hvault));
        }
    }
    Ok((
        json!({"all": {"children": {"targets": {"hosts": inv_hosts}}}}),
        vault_vars,
        agent_keys,
    ))
}

/// `secrets.token_hex(32)`.
fn token_hex32() -> String {
    use rand::Rng;
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

/// `_write_encrypted_vault_yaml`: plaintext (0600), then `ansible-vault encrypt` in place.
async fn write_encrypted_vault_yaml(path: &str, data: &Value, password: &str, tmp: &TmpDir) -> Result<(), ExecError> {
    write_text(path, &super::pyyaml::safe_dump(data, false))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| oserror(&e, Some(path)))?;
    }
    let read_fd = password_pipe(password)?;
    let ansible_home = tmp.join(".ansible-vault-encrypt");
    let (out_r, so, se) = merged_output()?;
    let mut sp = Spawn::new(vec![
        "ansible-vault".into(),
        "encrypt".into(),
        path.into(),
        "--vault-password-file".into(),
        format!("/dev/fd/{}", read_fd.as_raw_fd()),
    ]);
    sp.stdout = so;
    sp.stderr = se;
    sp.env = Some(env_with(&[
        ("HOME", &tmp.str()),
        ("ANSIBLE_HOME", &ansible_home),
        ("ANSIBLE_LOCAL_TEMP", &format!("{ansible_home}/tmp")),
    ]));
    sp.pass_fd = Some(read_fd.as_raw_fd());
    sp.kill_on_drop = true;
    let spawned = sp.spawn();
    drop(read_fd);
    let mut child = spawned?;
    let out = super::agent::read_all(out_r).await?;
    let st = child.wait().await.map_err(|e| oserror(&e, None))?;
    if returncode(st) != 0 {
        return Err(ExecError(format!(
            "ansible-vault encrypt failed: {}",
            String::from_utf8_lossy(&out)
        )));
    }
    Ok(())
}

/// `run_ansible_playbook(hosts, playbook_content, publish_line, extra_vars, dry_run, forks)`.
/// Err = the exception Python lets escape (vault encryption failure, a missing binary, a
/// non-UTF-8 or over-long output line). Cancel-safe: dropping the future kills everything.
/// `known_hosts` is `known_hosts_path(s)` (Python reads the setting itself).
pub async fn run_ansible_playbook(
    hosts: Vec<HostTriple>,
    playbook: &str,
    publish: &Publisher,
    extra_vars: Option<Map<String, Value>>,
    dry_run: bool,
    forks: Option<Value>,
    s: &S,
) -> Result<RunResult, ExecError> {
    run_inner(&hosts, &Value::String(playbook.into()), publish, extra_vars, dry_run, forks, s).await
}

async fn run_inner(
    hosts: &[HostTriple],
    playbook: &Value,
    publish: &Publisher,
    extra_vars: Option<Map<String, Value>>,
    dry_run: bool,
    forks: Option<Value>,
    s: &S,
) -> Result<RunResult, ExecError> {
    // Extra vars are data: Ansible templates them on the controller, so markup in one would be
    // code chosen by whoever supplied the parameter. Refused before anything is written or started.
    if let Some(ev) = extra_vars.as_ref() {
        let markup = crate::params::markup_keys(ev);
        if !markup.is_empty() {
            let message = format!("extra vars: {}{}", crate::params::MARKUP_REFUSED, markup.join(", "));
            publish.line(format!("[error] {message}")).await;
            return Ok(RunResult::new(false, message, Some(1)));
        }
    }
    let known_hosts = known_hosts_path(s);

    let mut scope = Scope::default();
    let tmp = TmpDir::new()?;
    let tmpdir = tmp.str();
    let tmp_ref: &TmpDir = scope.tmp.insert(tmp);
    let mut needs_agent = false;
    for (_, cred, _) in hosts {
        if let Some(c) = cred.as_ref().filter(|c| truthy(c)) {
            if dget(c, "secret_type")? == Some(&json!("ssh_key")) {
                needs_agent = true;
                break;
            }
        }
    }
    let mut agent_sock = format!("{tmpdir}/agent.sock");
    if needs_agent {
        let (agent, sock) = start_ssh_agent(tmp_ref).await?;
        agent_sock = sock;
        if agent.is_none() {
            publish
                .line("[warn] ssh-agent failed to start — key-based hosts may fail to connect")
                .await;
        }
        scope.agent = agent;
    }

    let (inventory, vault_vars, agent_keys) = build_inventory(hosts, &agent_sock, &known_hosts)?;

    if scope.agent.is_some() {
        for (_k, key) in &agent_keys {
            agent_add_key(&agent_sock, Some(key)).await?;
        }
    }

    let inv_path = format!("{tmpdir}/inventory.yml");
    write_text(&inv_path, &super::pyyaml::safe_dump(&inventory, true))?;

    let vault_password = token_hex32();
    for (host_key, hvault) in &vault_vars {
        let hv_dir = format!("{tmpdir}/host_vars/{host_key}");
        makedirs(&hv_dir)?;
        let tmp_ref = scope.tmp.as_ref().expect("tmpdir");
        write_encrypted_vault_yaml(&format!("{hv_dir}/vault.yml"), hvault, &vault_password, tmp_ref).await?;
    }

    let pb_path = format!("{tmpdir}/playbook.yml");
    match playbook {
        Value::String(p) => write_text(&pb_path, p)?,
        other => {
            // open() succeeded (the file exists, empty) before write() raised.
            write_text(&pb_path, "")?;
            return Err(ExecError(format!(
                "write() argument must be str, not {}",
                tname(other)
            )));
        }
    }

    let mut cmd: Vec<String> = vec![
        "ansible-playbook".into(),
        "-i".into(),
        inv_path,
        pb_path,
        format!("--ssh-common-args={}", host_key_ssh_args(&known_hosts)),
    ];
    let mut read_fd = None;
    if !vault_vars.is_empty() {
        let fd = password_pipe(&vault_password)?;
        cmd.push("--vault-password-file".into());
        cmd.push(format!("/dev/fd/{}", fd.as_raw_fd()));
        read_fd = Some(fd);
    }
    if let Some(ev) = extra_vars.filter(|m| !m.is_empty()) {
        cmd.push("--extra-vars".into());
        cmd.push(dumps_db(&Value::Object(ev)));
    }
    if dry_run {
        cmd.push("--check".into());
        cmd.push("--diff".into());
    }
    if let Some(f) = forks.filter(|f| truthy(f)) {
        cmd.push("--forks".into());
        cmd.push(py_str(&f));
    }

    publish
        .line(format!(
            "[ansible] running playbook against {} host(s)...{}",
            hosts.len(),
            if dry_run { " (DRY RUN — no changes will be applied)" } else { "" }
        ))
        .await;

    let ansible_home = format!("{tmpdir}/.ansible");
    let env = env_with(&[
        ("HOME", &tmpdir),
        ("PYTHONUNBUFFERED", "1"),
        ("ANSIBLE_FORCE_COLOR", "0"),
        ("ANSIBLE_STDOUT_CALLBACK", "default"),
        ("ANSIBLE_HOST_KEY_CHECKING", if known_hosts.is_empty() { "False" } else { "True" }),
        ("ANSIBLE_HOME", &ansible_home),
        ("ANSIBLE_LOCAL_TEMP", &format!("{ansible_home}/tmp")),
        ("ANSIBLE_PERSISTENT_CONTROL_PATH_DIR", &format!("{ansible_home}/pc")),
    ]);
    let (out_r, so, se) = merged_output()?;
    let mut sp = Spawn::new(cmd);
    sp.stdout = so;
    sp.stderr = se;
    sp.cwd = Some(std::path::Path::new(&tmpdir));
    sp.env = Some(env);
    sp.new_session = true;
    sp.pass_fd = read_fd.as_ref().map(|f| f.as_raw_fd());
    let spawned = sp.spawn();
    drop(read_fd); // the child holds its own copy after exec; drop ours either way
    scope.main = Some(Proc {
        child: spawned?,
        group: true,
    });

    let mut diff = if dry_run { Some(DiffCollector::default()) } else { None };
    let mut lines = Lines::new(out_r)?;
    while let Some(raw) = lines.next().await? {
        let text = match std::str::from_utf8(&raw) {
            Ok(t) => t.trim_end_matches(crate::pyval::is_py_space).to_string(),
            Err(_) => return Err(ExecError(super::agent::utf8_error(&raw).unwrap_or_default())),
        };
        publish.line(&text).await;
        if let Some(d) = diff.as_mut() {
            d.feed(&text);
        }
    }
    let st = {
        let main = scope.main.as_mut().expect("main child");
        main.child.wait().await.map_err(|e| oserror(&e, None))?
    };
    scope.main = None;
    scope.finish();
    let rc = returncode(st);
    let mut details = Map::new();
    if let Some(d) = diff.filter(|d| !d.by_host.is_empty()) {
        details.insert("diff_summary".into(), Value::Object(d.by_host));
    }
    Ok(RunResult {
        ok: rc == 0,
        output: String::new(),
        exit_code: Some(rc),
        details,
    })
}

// ------------------------------------------------------------------ credential resolution

/// `_resolve_cred`: None for a falsy id or a non-200 answer.
pub(crate) async fn resolve_cred(inv: &Inventory<'_>, cid: &Value) -> Result<Option<Value>, ExecError> {
    if !truthy(cid) {
        return Ok(None);
    }
    let r = inv
        .get(&format!("/api/v1/internal/credentials/{}/secret", seg(cid)), &[], true)
        .await?;
    Ok(if r.status == 200 { Some(r.json()?) } else { None })
}

/// `rr.json()[0]["id"]`.
fn first_id(v: &Value) -> Result<Value, ExecError> {
    let first = match v {
        Value::Array(a) => a[0].clone(),
        Value::Object(_) => return Err(ExecError("0".into())),
        Value::String(s) => Value::String(s.chars().next().map(String::from).unwrap_or_default()),
        other => {
            return Err(ExecError(format!("'{}' object is not subscriptable", tname(other))))
        }
    };
    match &first {
        Value::Object(m) => m.get("id").cloned().ok_or_else(|| ExecError("'id'".into())),
        Value::Array(_) => Err(ExecError("list indices must be integers or slices, not str".into())),
        Value::String(_) => Err(ExecError("string indices must be integers, not 'str'".into())),
        other => Err(ExecError(format!("'{}' object is not subscriptable", tname(other)))),
    }
}

/// `_resolve_login_cred`: per-host map -> shared credential_id -> the host's first credential.
pub(crate) async fn resolve_login_cred(
    inv: &Inventory<'_>,
    host_cred_map: &Value,
    credential_id: Option<&str>,
    hid: &str,
) -> Result<Option<Value>, ExecError> {
    let per_host = dget(host_cred_map, hid)?.cloned();
    let shared = credential_id.map(|c| Value::String(c.into())).unwrap_or(Value::Null);
    let mut cid = match per_host.filter(|v| truthy(v)) {
        Some(v) => v,
        None => shared,
    };
    if !truthy(&cid) {
        let rr = inv
            .get("/api/v1/credentials", &[("host_id", hid.to_string())], true)
            .await?;
        if rr.status == 200 {
            let j = rr.json()?;
            if truthy(&j) {
                cid = first_id(&j)?;
            }
        }
    }
    resolve_cred(inv, &cid).await
}

/// `sudo_cred.get("secret", {}).get("password", "")` (JSON null = None).
pub(crate) fn sudo_password(sudo_cred: &Value) -> Result<Option<Value>, ExecError> {
    let secret = get_or(sudo_cred, "secret", json!({}))?;
    let pw = get_or(&secret, "password", json!(""))?;
    Ok(if pw.is_null() { None } else { Some(pw) })
}

// ------------------------------------------------------------------ the executor

pub struct AnsiblePlaybookExecutor;

#[async_trait]
impl Executor for AnsiblePlaybookExecutor {
    fn name(&self) -> &'static str {
        "ansible_playbook"
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.ansible_playbook"
    }
    fn class(&self) -> &'static str {
        "AnsiblePlaybookExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }

    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        if req.target_host_ids.is_empty() {
            return Ok(RunResult::new(false, "no target_host_ids", Some(1)));
        }
        let p = &req.params;
        let host_cred_map = p
            .get("_host_credentials")
            .filter(|v| truthy(v))
            .cloned()
            .unwrap_or(json!({}));
        let use_sudo = p.get("use_sudo").is_some_and(truthy);
        let sudo_credential_id = p.get("sudo_credential_id").cloned().unwrap_or(Value::Null);

        let mut hosts: Vec<HostTriple> = vec![];
        {
            let inv = Inventory::new(s);
            let shared_sudo_cred = if truthy(&sudo_credential_id) {
                resolve_cred(&inv, &sudo_credential_id).await?
            } else {
                None
            };
            // Every secret value of the credentials is masked out of the run's output: a
            // playbook can print ansible_ssh_pass / ansible_become_password with one debug task.
            if let Some(sec) = shared_sudo_cred.as_ref().and_then(|c| c.get("secret")) {
                publish.register_secret_dict(sec);
            }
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
                let cred = resolve_login_cred(&inv, &host_cred_map, req.credential_id.as_deref(), hid).await?;
                if let Some(sec) = cred.as_ref().and_then(|c| c.get("secret")) {
                    publish.register_secret_dict(sec);
                }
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
                            .line(format!(
                                "[host:{hid}] use_sudo requires a password-type credential \
                                 — set sudo_credential_id to a password credential, skipping host"
                            ))
                            .await;
                        continue;
                    }
                    sudo_pw = sudo_password(sudo_cred.as_ref().expect("checked"))?;
                }
                hosts.push((resp.json()?, Some(cred), sudo_pw));
            }
        }

        if hosts.is_empty() {
            return Ok(RunResult::new(false, "could not resolve any target hosts", Some(1)));
        }

        let playbook = p.get("script_content").cloned().unwrap_or(json!(""));
        if !truthy(&playbook) {
            publish.line("[error] no playbook content").await;
            return Ok(RunResult::new(false, "no playbook content", Some(1)));
        }
        let extra_vars: Map<String, Value> = p
            .iter()
            .filter(|(k, _)| k.as_str() != "script_content" && k.as_str() != "run_local" && !k.starts_with('_'))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let dry_run = p.get("_dry_run").is_some_and(truthy);
        let forks = p.get("_forks").cloned();
        // Ansible's own connection variables reach the play only when runner.rs passed them
        // for this launch (params::RESERVED_OK_PARAM): the last check before anything starts.
        let unapproved = crate::params::unapproved_reserved_vars(&extra_vars, p.get(crate::params::RESERVED_OK_PARAM));
        if !unapproved.is_empty() {
            let message = crate::params::reserved_refusal(&unapproved);
            publish.line(format!("[error] {message}")).await;
            return Ok(RunResult::new(false, message, Some(1)));
        }
        run_inner(&hosts, &playbook, publish, Some(extra_vars), dry_run, forks, s).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// build_inventory + yaml.safe_dump recorded from the real Python
    /// (rust/parity/automation_exec_b2_builders.py).
    #[test]
    fn build_inventory_matches_python() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_builders.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture");
        let mut n = 0;
        for line in data.lines() {
            let rec = crate::pyval::loads(line.as_bytes()).unwrap();
            if rec["kind"] != "inventory" {
                continue;
            }
            let hosts: Vec<HostTriple> = rec["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    let opt = |v: &Value| if v.is_null() { None } else { Some(v.clone()) };
                    (t[0].clone(), opt(&t[1]), opt(&t[2]))
                })
                .collect();
            let known = rec.get("known_hosts").and_then(|v| v.as_str()).unwrap_or("");
            let got = build_inventory(&hosts, "/tmp/tmpabcdefgh/agent.sock", known);
            match (&rec["error"], got) {
                (Value::String(e), Err(g)) => assert_eq!(&g.0, e),
                (Value::Null, Ok((inv, vault, keys))) => {
                    assert_eq!(super::super::pyyaml::safe_dump(&inv, true), rec["inventory_yaml"].as_str().unwrap());
                    let vy: Map<String, Value> = vault
                        .iter()
                        .map(|(k, v)| (k.clone(), json!(super::super::pyyaml::safe_dump(v, false))))
                        .collect();
                    assert_eq!(Value::Object(vy), rec["vault_yaml"]);
                    let ks: Vec<Value> = keys.into_iter().map(|(k, v)| json!([k, v])).collect();
                    assert_eq!(Value::Array(ks), rec["agent_keys"]);
                }
                (want, got) => panic!("mismatch: want {want:?} got {:?}", got.map(|_| ()).map_err(|e| e.0)),
            }
            n += 1;
        }
        assert!(n >= 200, "{n}");
        eprintln!("build_inventory fixtures: {n} identical");
    }

    #[test]
    fn host_key_args_match_python() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_builders.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture");
        let (mut n, mut strict_inv) = (0, 0);
        for line in data.lines() {
            let rec = crate::pyval::loads(line.as_bytes()).unwrap();
            if rec["kind"] == "host_key_args" {
                assert_eq!(json!(host_key_ssh_args(rec["known_hosts"].as_str().unwrap())), rec["want"]);
                n += 1;
            }
            if rec["kind"] == "inventory" && rec.get("known_hosts").is_some() {
                strict_inv += 1;
            }
        }
        assert!(n >= 6 && strict_inv >= 60, "{n} {strict_inv}");
        assert_eq!(host_key_ssh_args(""), "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null");
        assert_eq!(
            host_key_ssh_args("/a b/kh"),
            "-o StrictHostKeyChecking=yes -o UserKnownHostsFile='/a b/kh'"
        );
        // The per-host value replaces the command-line one, so it carries the check too.
        let hosts: Vec<HostTriple> = vec![(
            json!({"id": "h1", "ip": "10.0.0.1"}),
            Some(json!({"username": "ops", "secret_type": "ssh_key", "secret": {"private_key": "k"}})),
            None,
        )];
        let (inv, _, _) = build_inventory(&hosts, "/t/agent.sock", "/kh").unwrap();
        assert_eq!(
            inv["all"]["children"]["targets"]["hosts"]["host_h1"]["ansible_ssh_common_args"],
            "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/kh -o IdentityAgent=/t/agent.sock"
        );
    }

    #[test]
    fn diff_collector_matches_python() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/automation_exec_b2_builders.jsonl");
        let data = std::fs::read_to_string(path).expect("fixture");
        let mut n = 0;
        for line in data.lines() {
            let rec = crate::pyval::loads(line.as_bytes()).unwrap();
            if rec["kind"] != "diff" {
                continue;
            }
            let mut d = DiffCollector::default();
            for l in rec["lines"].as_array().unwrap() {
                d.feed(l.as_str().unwrap());
            }
            assert_eq!(Value::Object(d.by_host), rec["by_host"]);
            n += 1;
        }
        assert!(n >= 50, "{n}");
    }
}
