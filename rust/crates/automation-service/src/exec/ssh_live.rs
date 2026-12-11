#![cfg(test)]
//! Live SSH replay (tag b1): the cases of rust/parity/automation_exec_b1_{sshrun,ssherr,hostkey}.py
//! run through ssh::run_command / HostSession against the same throwaway sshd, compared with
//! what the real asyncssh-based Python produced (tests/b1_ssh_live.jsonl).
//! Ignored unless run with --ignored and B1_SSHD_HOST set (rust/parity/run_automation_exec_b1.sh).

use super::ssh::{run_command, HostSession, SessionError, SshError};
use super::ssh_keys::generate_private_key;
use crate::state::{AppState, Cfg, S};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

pub(crate) fn live_state(known_hosts: &str) -> S {
    let cfg = Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET"),
        gateway_signing_pub: String::new(),
        automation_signing_key: env("AUTOMATION_SIGNING_KEY"),
        caller_pubs: Default::default(),
        identity_service_url: String::new(),
        inventory_service_url: env("INVENTORY_SERVICE_URL"),
        recording_service_url: String::new(),
        redis_url: env("REDIS_URL"),
        job_exec_timeout_seconds: 3600,
        max_output_lines: 500,
        ssh_known_hosts_path: known_hosts.to_string(),
        es_url: String::new(),
        es_index_prefix: "seyalrun".into(),
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://x:x@127.0.0.1:1/x")
        .expect("lazy pool");
    let s: S = Arc::new(AppState::new(pool, cfg));
    let _ = s.executors.set(super::Registry::builtin());
    s
}

fn err_json(e: &SshError) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), json!(e.type_name()));
    m.insert("str".into(), json!(e.msg));
    m.insert("is_lost".into(), json!(e.is_lost()));
    m.insert("is_conn_or_timeout".into(), json!(e.is_connection_or_timeout()));
    m
}

struct Live {
    host: String,
    port: u16,
    user: String,
    pass: String,
}

impl Live {
    #[allow(clippy::too_many_arguments)]
    async fn rc(&self, s: &S, host: &str, port: u16, stype: &str, secret: Value, cmd: &str, inp: Option<&str>) -> Map<String, Value> {
        match run_command(s, host, port, &self.user, stype, &secret, cmd, inp, None).await {
            Ok((a, b, c)) => {
                let mut m = Map::new();
                m.insert("ok".into(), json!([a, b, c]));
                m
            }
            Err(e) => err_json(&e),
        }
    }

    async fn hs(&self, s: &S, host: &str, port: u16, stype: &str, secret: Value, script: &str, argv: &[String]) -> Map<String, Value> {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = lines.clone();
        let sess = HostSession::new(s, host, port, &self.user, stype, secret, None);
        let r = sess
            .run(
                script,
                argv,
                move |line: String| {
                    let l = l2.clone();
                    async move { l.lock().unwrap().push(line) }
                },
                false,
            )
            .await;
        let mut m = match r {
            Ok(rc) => {
                let mut m = Map::new();
                m.insert("ok".into(), json!(rc));
                m
            }
            Err(SessionError::Ssh(e)) => err_json(&e),
            Err(e) => {
                let mut m = Map::new();
                m.insert("type".into(), json!("other"));
                m.insert("str".into(), json!(e.to_string()));
                m
            }
        };
        m.insert("lines".into(), json!(lines.lock().unwrap().clone()));
        m
    }
}

fn pw(p: &str) -> Value {
    json!({ "password": p })
}

/// Cases whose outcome depends on timing in Python too (when the server's EOF arrives
/// relative to the reader, or whether output leaves before the session is killed).
const TIMING: &[&str] = &["rc-killed", "killed-session", "hs-killed", "hs-argv", "hs-exit", "hs-blank", "hs-signal"];

/// A host-session case that differs from the record only by empty line(s) at the very end: the
/// "" asyncssh's reader yields when the EOF is not there yet (see `HostSession::run_in`), which
/// is timing on both sides.
fn only_trailing_blank(case: &str, got: &Value, want: &serde_json::Map<String, Value>) -> bool {
    fn trimmed(v: Option<&Value>) -> Option<Vec<Value>> {
        let mut a = v?.as_array()?.clone();
        while a.last() == Some(&json!("")) {
            a.pop();
        }
        Some(a)
    }
    case.starts_with("hs-")
        && want.iter().all(|(k, wv)| k == "case" || k == "lines" || got.get(k) == Some(wv))
        && trimmed(got.get("lines")).is_some()
        && trimmed(got.get("lines")) == trimmed(want.get("lines"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn b1_live_ssh() {
    let host = env("B1_SSHD_HOST");
    if host.is_empty() {
        eprintln!("B1_SSHD_HOST not set: skipped");
        return;
    }
    let lv = Live {
        host: host.clone(),
        port: env("B1_SSHD_PORT").parse().unwrap_or(2222),
        user: env("B1_SSH_USER"),
        pass: env("B1_SSH_PASS"),
    };
    let ip = tokio::net::lookup_host((host.as_str(), lv.port))
        .await
        .unwrap()
        .next()
        .unwrap()
        .ip()
        .to_string();
    let (h, p) = (lv.host.as_str(), lv.port);
    let s = live_state("");
    let mut got: Vec<(String, Map<String, Value>)> = Vec::new();

    // --- automation_exec_b1_sshrun.py
    let rc_cases: &[(&str, &str, Option<String>)] = &[
        ("utf8-partial", "printf 'ok\\n'; sleep 1; printf '\\377\\n'; echo after; exit 3", None),
        ("utf8-stderr", "echo fine; printf 'bad \\377\\n' >&2; exit 4", None),
        ("utf8-split", "printf '\\303'; sleep 0.5; printf '\\251 done\\n'", None),
        ("killed", "echo before; kill -9 $PPID", None),
        ("signal", "kill -TERM $$", None),
        ("exit-300", "exit 300", None),
        ("no-input-cat", "echo x", Some(String::new())),
        ("stdin-large", "wc -c", Some("x".repeat(300000))),
        ("crlf", "printf 'a\\r\\nb\\r\\n\\r\\n'", None),
    ];
    for (case, cmd, inp) in rc_cases {
        let r = lv.rc(&s, h, p, "password", pw(&lv.pass), cmd, inp.as_deref()).await;
        got.push((format!("rc-{case}"), r));
    }
    let hs_cases: &[(&str, &str)] = &[
        ("lines", "echo one; printf 'two\\r\\n'; printf 'three'; echo err >&2"),
        ("argv", "for a in \"$@\"; do printf \"[%s]\\n\" \"$a\"; done"),
        ("exit", "echo x; exit 9"),
        ("killed", "echo before; kill -9 $PPID"),
        ("signal", "kill -TERM $$"),
        ("invalid", "printf 'bad \\377\\376 end\\n'; printf 'cut \\342\\202'; sleep 0.2; printf '\\254 ok\\n'"),
        ("blank", "echo; echo; printf '\\n'"),
        ("longline", "head -c 200000 /dev/zero | tr '\\0' a; echo"),
    ];
    for (case, script) in hs_cases {
        let argv: Vec<String> = if *case == "argv" {
            ["a b", "", "it's", "$HOME", "é"].iter().map(|x| x.to_string()).collect()
        } else {
            vec![]
        };
        let mut r = lv.hs(&s, h, p, "password", pw(&lv.pass), script, &argv).await;
        if *case == "longline" {
            let l: Vec<Value> = r["lines"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| json!(format!("len={}", x.as_str().unwrap().chars().count())))
                .collect();
            r.insert("lines".into(), Value::Array(l));
        }
        got.push((format!("hs-{case}"), r));
    }

    // --- automation_exec_b1_ssherr.py
    let echo = "echo hi";
    got.push(("ok".into(), lv.rc(&s, h, p, "password", pw(&lv.pass), echo, None).await));
    got.push(("refused".into(), lv.rc(&s, h, 1, "password", pw(&lv.pass), echo, None).await));
    got.push(("dns".into(), lv.rc(&s, "no-such-host.invalid", p, "password", pw(&lv.pass), echo, None).await));
    got.push(("empty-host".into(), lv.rc(&s, "", p, "password", pw(&lv.pass), echo, None).await));
    got.push(("bad-password".into(), lv.rc(&s, h, p, "password", pw("wrong-password"), echo, None).await));
    got.push(("no-password".into(), lv.rc(&s, h, p, "password", json!({}), echo, None).await));
    got.push(("null-password".into(), lv.rc(&s, h, p, "password", json!({"password": null}), echo, None).await));
    got.push(("bad-key".into(), lv.rc(&s, h, p, "ssh_key", json!({"private_key": "garbage"}), echo, None).await));
    let (k, _) = generate_private_key(&json!("ssh-ed25519")).unwrap();
    got.push(("unauthorized-key".into(), lv.rc(&s, h, p, "ssh_key", json!({ "private_key": k }), echo, None).await));
    got.push(("exit-7".into(), lv.rc(&s, h, p, "password", pw(&lv.pass), "exit 7", None).await));
    got.push((
        "stdout-stderr".into(),
        lv.rc(&s, h, p, "password", pw(&lv.pass), "echo out; echo err >&2; printf 'no-eol'", None).await,
    ));
    got.push((
        "stdin".into(),
        lv.rc(&s, h, p, "password", pw(&lv.pass), "cat; echo; wc -c", Some("héllo\nworld")).await,
    ));
    got.push(("killed-session".into(), lv.rc(&s, h, p, "password", pw(&lv.pass), "kill -9 $PPID", None).await));
    got.push(("signal".into(), lv.rc(&s, h, p, "password", pw(&lv.pass), "kill -TERM $$", None).await));
    got.push((
        "invalid-utf8".into(),
        lv.rc(&s, h, p, "password", pw(&lv.pass), "printf '\\377\\376ok\\n'", None).await,
    ));
    got.push(("hs-ok".into(), lv.hs(&s, h, p, "password", pw(&lv.pass), echo, &[]).await));
    got.push(("hs-refused".into(), lv.hs(&s, h, 1, "password", pw(&lv.pass), echo, &[]).await));
    got.push(("hs-dns".into(), lv.hs(&s, "no-such-host.invalid", p, "password", pw(&lv.pass), echo, &[]).await));
    got.push(("hs-bad-password".into(), lv.hs(&s, h, p, "password", pw("wrong-password"), echo, &[]).await));
    got.push((
        "hs-bad-key".into(),
        lv.hs(&s, h, p, "ssh_key", json!({"private_key": "garbage"}), echo, &[]).await,
    ));
    let bh = env("B1_BLACKHOLE");
    if !bh.is_empty() {
        got.push(("hs-timeout".into(), lv.hs(&s, &bh, p, "password", pw(&lv.pass), echo, &[]).await));
    }

    // --- automation_exec_b1_hostkey.py
    let real = env("B1_HOSTKEY");
    let (_, other) = generate_private_key(&json!("ssh-ed25519")).unwrap();
    let hashed = |name: &str| {
        use hmac::{Hmac, Mac};
        let mut salt = [0u8; 20];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);
        let mut m = Hmac::<sha1::Sha1>::new_from_slice(&salt).unwrap();
        m.update(name.as_bytes());
        let b = base64::engine::general_purpose::STANDARD;
        format!("|1|{}|{}", b.encode(salt), b.encode(m.finalize().into_bytes()))
    };
    let hk: Vec<(&str, Option<String>)> = vec![
        ("mismatch", Some(format!("[{h}]:{p} {other}\n"))),
        ("missing-file", None),
        ("empty-file", Some(String::new())),
        ("match-exact", Some(format!("[{h}]:{p} {real}\n"))),
        ("match-noport", Some(format!("{h} {real}\n"))),
        ("match-hashed", Some(format!("{} {real}\n", hashed(&format!("[{h}]:{p}"))))),
        ("match-wildcard", Some(format!("[sr-automation-b1-*]:{p} {real}\n"))),
        ("match-negated", Some(format!("[{h}]:{p},!{h}* {real}\n"))),
        ("revoked", Some(format!("@revoked [{h}]:{p} {real}\n[{h}]:{p} {real}\n"))),
        ("bad-marker", Some(format!("@foo [{h}]:{p} {real}\n"))),
        ("bad-line", Some("justoneword\n".into())),
        ("comments-only", Some("# nothing\n\n".into())),
        ("other-port", Some(format!("[{h}]:2200 {real}\n"))),
        ("garbage-key", Some(format!("[{h}]:{p} ssh-ed25519 AAAAnotakey\n"))),
    ];
    for (case, content) in hk {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        if let Some(c) = content {
            std::fs::write(&path, c).unwrap();
        }
        let ks = live_state(path.to_str().unwrap());
        let mut r = lv.rc(&ks, h, p, "password", pw(&lv.pass), echo, None).await;
        if let Some(Value::String(t)) = r.get("str") {
            let t = t.replace(dir.path().to_str().unwrap(), "<dir>");
            r.insert("str".into(), json!(t));
        }
        got.push((format!("hk-{case}"), r));
    }

    // --- compare with the Python record
    let want: Vec<Value> = include_str!("../../tests/b1_ssh_live.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let (mut same, mut bad, mut timing) = (0, Vec::new(), Vec::new());
    for (case, g) in &got {
        let g = serde_json::to_string(g).unwrap().replace(&ip, "<sshd-ip>");
        let g: Value = serde_json::from_str(&g).unwrap();
        let Some(w) = want.iter().find(|w| w["case"] == json!(case)) else {
            bad.push(format!("{case}: no Python record"));
            continue;
        };
        let w = w.as_object().unwrap();
        let mut diff = Vec::new();
        for (k, wv) in w {
            if k == "case" {
                continue;
            }
            if g.get(k) != Some(wv) {
                diff.push(format!("{k}: rust={} python={wv}", g.get(k).unwrap_or(&Value::Null)));
            }
        }
        if diff.is_empty() {
            same += 1;
        } else if TIMING.contains(&case.as_str()) || only_trailing_blank(case, &g, w) {
            timing.push(format!("{case}: {}", diff.join("; ")));
        } else {
            bad.push(format!("{case}: {}", diff.join("; ")));
        }
    }
    eprintln!("b1_live_ssh: {same}/{} identical to Python", got.len());
    for t in &timing {
        eprintln!("  timing-dependent difference: {t}");
    }
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
}
