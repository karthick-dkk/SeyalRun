//! The host-console tools the Python image ran as `python -m app.<tool>`; the Rust image is distroless,
//! so they are subcommands of the service binary (same arguments, output, exit codes and rows):
//!
//!   identity-service modulesctl list | on <module> --reason TEXT | off <module> --reason TEXT   (app/modulesctl.py)
//!   identity-service hash-password        password on stdin, Argon2id hash on stdout             (app.security.hash_password)
//!   identity-service audit-verify         re-computes the whole audit chain; exit 1 when broken   (libs.audithash.verify_chain)

use crate::{audit, pyval, security, store, util, x_settings as x, S};
use chrono::{DateTime, Timelike, Utc};
use serde_json::{json, Value};
use sqlx::Row;

const USAGE: &str = "usage: identity-service modulesctl list | on <module> --reason TEXT | off <module> --reason TEXT";

fn module_keys() -> String {
    sr_modules::MODULES.iter().map(|m| m.key).collect::<Vec<_>>().join(", ")
}

/// `parse(argv)`: (command, module key, reason), or what is wrong.
fn parse(argv: &[String]) -> Result<(String, String, String), String> {
    if argv.is_empty() || argv[0] == "list" {
        return Ok(("list".into(), String::new(), String::new()));
    }
    let cmd = argv[0].as_str();
    if cmd != "on" && cmd != "off" {
        return Err(USAGE.into());
    }
    if argv.len() < 2 {
        return Err(format!("which module? one of: {}", module_keys()));
    }
    let key = argv[1].as_str();
    if sr_modules::by_key(key).is_none() {
        return Err(format!("unknown module {}; one of: {}", pyval::py_repr(&json!(key)), module_keys()));
    }
    let mut reason = "";
    let rest = &argv[2..];
    for (i, a) in rest.iter().enumerate() {
        if let Some(v) = a.strip_prefix("--reason=") {
            reason = v;
        } else if a == "--reason" && i + 1 < rest.len() {
            reason = &rest[i + 1];
        }
    }
    let reason = pyval::py_strip(reason);
    if reason.chars().count() < 3 {
        return Err("a reason is required: --reason \"why\"".into());
    }
    Ok((cmd.into(), key.into(), reason.into()))
}

/// `table(state)`.
fn table(state: &Value) -> Result<String, String> {
    let rows = sr_modules::describe(state)?;
    let text = |r: &Value, k: &str| r[k].as_str().unwrap_or("").to_string();
    let width = rows.iter().map(|r| text(r, "key").chars().count()).max().unwrap_or(0);
    let mut lines = Vec::with_capacity(rows.len());
    for r in &rows {
        let on = r["enabled"] == true;
        let who = if pyval::truthy(&r["changed_at"]) {
            format!("  ({} since {} by {})", if on { "on" } else { "off" }, pyval::py_str(&r["changed_at"]), pyval::py_str(&r["changed_by"]))
        } else {
            String::new()
        };
        lines.push(format!("  {:<width$}  {}  {}{who}", text(r, "key"), if on { "on " } else { "OFF" }, text(r, "label")));
    }
    Ok(lines.join("\n"))
}

async fn modulesctl_run(s: &S, cmd: &str, key: &str, reason: &str) -> Result<String, String> {
    let fail = |what: &str| format!("modulesctl: {what}");
    let state = store::setting_value(s, "modules").await.map_err(|_| fail("database error reading the module switches"))?;
    if cmd == "list" {
        return table(&state);
    }
    let enabled = cmd == "on";
    let module = sr_modules::by_key(key).expect("checked by parse");
    let was = sr_modules::is_enabled(&state, key)?;
    let at = util::isoformat(Utc::now().with_nanosecond(0).expect("whole second"));
    let new_state = sr_modules::set_enabled(&state, key, enabled, &json!("host-console"), &json!(at), &json!(reason))?;
    // the switch and its audit entry land together, as log_action's commit does in Python
    let r: crate::fapi::Res<()> = async {
        let mut tx = s.db.begin().await?;
        x::upsert_tx(&mut tx, "modules", &new_state).await?;
        audit::log_action_tx(
            &mut tx,
            &audit::Entry {
                user_id: None,
                username: "host-console",
                action: if enabled { "module.enable" } else { "module.disable" },
                resource_type: "module",
                resource_id: key,
                details: Some(json!({"reason": reason, "was_enabled": was, "label": module.label})),
                ip_address: "127.0.0.1",
                result: Some("success"),
                ..Default::default()
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    r.map_err(|_| fail("database error; the switch was not changed"))?;
    Ok(format!("{}: {}. Takes effect within about 30 seconds.", module.label, if enabled { "on" } else { "off" }))
}

pub async fn modulesctl(s: &S, argv: &[String]) -> i32 {
    let (cmd, key, reason) = match parse(argv) {
        Ok(p) => p,
        Err(m) => {
            eprintln!("{m}");
            return 2;
        }
    };
    match modulesctl_run(s, &cmd, &key, &reason).await {
        Ok(out) => {
            println!("{out}");
            0
        }
        Err(m) => {
            eprintln!("{m}");
            1
        }
    }
}

/// `print(hash_password(sys.stdin.read()))`: the password is everything on stdin, untrimmed, never argv.
pub fn hash_password() -> i32 {
    use std::io::Read;
    let mut pw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut pw) {
        eprintln!("hash-password: cannot read the password from stdin: {e}");
        return 1;
    }
    println!("{}", security::hash_password_sync(&pw));
    0
}

/// The chain check of ops/rebaseline-identity-db.sh: every chained row, its payload rebuilt as the writer
/// built it, through verify_chain. Prints `rows=N verify_chain={...}`; exit 0 only when the chain verifies.
pub async fn audit_verify(s: &S) -> i32 {
    let chain: Result<Vec<Value>, sqlx::Error> = async {
        let rows = sqlx::query(
            "SELECT seq, prev_hash, entry_hash, user_id, username, action, resource_type, resource_id, details, ip_address, created_at, session_id, result \
             FROM za_audit_logs WHERE seq IS NOT NULL ORDER BY seq ASC",
        )
        .fetch_all(&s.db)
        .await?;
        let mut chain = Vec::with_capacity(rows.len());
        for r in &rows {
            let uid: Option<String> = r.try_get("user_id")?;
            let username: String = r.try_get("username")?;
            let action: String = r.try_get("action")?;
            let rt: String = r.try_get("resource_type")?;
            let rid: String = r.try_get("resource_id")?;
            let ip: String = r.try_get("ip_address")?;
            let sid: Option<String> = r.try_get("session_id")?;
            let res: Option<String> = r.try_get("result")?;
            let details: Option<Value> = r.try_get("details")?;
            let created: DateTime<Utc> = r.try_get("created_at")?;
            let payload = audit::audit_payload(
                &audit::Entry {
                    user_id: uid.as_deref(),
                    username: &username,
                    action: &action,
                    resource_type: &rt,
                    resource_id: &rid,
                    details,
                    ip_address: &ip,
                    session_id: sid.as_deref(),
                    result: res.as_deref(),
                },
                created,
            );
            chain.push(json!({
                "seq": r.try_get::<Option<i64>, _>("seq")?,
                "prev_hash": r.try_get::<Option<String>, _>("prev_hash")?,
                "entry_hash": r.try_get::<Option<String>, _>("entry_hash")?,
                "payload": payload,
            }));
        }
        Ok(chain)
    }
    .await;
    let chain = match chain {
        Ok(c) => c,
        Err(e) => {
            eprintln!("audit-verify: database error: {e}");
            return 1;
        }
    };
    match sr_audithash::verify_chain(&chain) {
        Ok(v) => {
            println!("rows={} verify_chain={}", chain.len(), pyval::py_repr(&v));
            if v["ok"] == true { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("audit-verify: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_matches_modulesctl_py() {
        assert_eq!(parse(&a(&[])).unwrap().0, "list");
        assert_eq!(parse(&a(&["list", "extra"])).unwrap().0, "list");
        assert_eq!(parse(&a(&["bogus"])).unwrap_err(), USAGE);
        assert!(parse(&a(&["on"])).unwrap_err().starts_with("which module? one of: "));
        assert!(parse(&a(&["on", "nope", "--reason", "abc"])).unwrap_err().starts_with("unknown module 'nope'; one of: "));
        let k = sr_modules::MODULES[0].key;
        assert_eq!(parse(&a(&["off", k])).unwrap_err(), "a reason is required: --reason \"why\"");
        assert_eq!(parse(&a(&["off", k, "--reason"])).unwrap_err(), "a reason is required: --reason \"why\"");
        assert_eq!(parse(&a(&["off", k, "--reason", " ab "])).unwrap_err(), "a reason is required: --reason \"why\"");
        assert_eq!(parse(&a(&["off", k, "--reason", " audit window "])).unwrap(), ("off".into(), k.into(), "audit window".into()));
        assert_eq!(parse(&a(&["on", k, "--reason=x=y z"])).unwrap().2, "x=y z");
        // the last one given wins, as the Python loop leaves it
        assert_eq!(parse(&a(&["on", k, "--reason", "first", "--reason=second"])).unwrap().2, "second");
    }

    #[test]
    fn table_lines() {
        let k = sr_modules::MODULES[0].key;
        let st = sr_modules::set_enabled(&json!({}), k, false, &json!("host-console"), &json!("2026-01-02T03:04:05+00:00"), &json!("why")).unwrap();
        let t = table(&st).unwrap();
        let first = t.lines().find(|l| l.trim_start().starts_with(k)).unwrap();
        assert!(first.contains("  OFF  "), "{first}");
        assert!(first.ends_with("  (off since 2026-01-02T03:04:05+00:00 by host-console)"), "{first}");
        assert_eq!(t.lines().count(), sr_modules::MODULES.len());
        assert!(table(&json!({})).unwrap().lines().all(|l| l.contains("  on   ")));
    }
}
