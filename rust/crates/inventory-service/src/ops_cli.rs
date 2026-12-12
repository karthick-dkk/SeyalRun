//! The two operator scripts that ran as Python inside the inventory image (the Rust image is distroless):
//!
//!   inventory-service seed-demo          ops/seed_demo.py       (ops/seed-demo.sh)
//!   inventory-service rotate-vault-key   ops/rotate_vault_key.py (ops/rotate-vault-key.sh)
//!
//! Same environment, same rows written, same lines printed, same exit status.

use crate::{cli, env, state::AppState, vault::Vault};
use serde_json::json;
use sr_vaultkeys::{ENV_PROVIDER, LOCATIONS};
use std::collections::BTreeMap;

// ------------------------------------------------------------------ seed-demo

const DEMO_PREFIX: &str = "demo-";
const DEMO_MARKER: &str = "SEYALRUN DEMO DATA - NOT REAL";

const HOSTS: [(&str, &str, &str); 6] = [
    ("demo-web-01", "203.0.113.11", "linux"),
    ("demo-web-02", "203.0.113.12", "linux"),
    ("demo-db-primary", "203.0.113.21", "linux"),
    ("demo-db-replica", "203.0.113.22", "linux"),
    ("demo-payments-api", "203.0.113.31", "linux"),
    ("demo-bastion", "203.0.113.41", "linux"),
];

/// (action, user, resource type, result): a plausible day, so the timeline reads like something real.
const STORY: [(&str, &str, &str, &str); 10] = [
    ("login", "alice", "authentication", "success"),
    ("session.create", "alice", "ssh_session", "success"),
    ("credential.secret_issued", "alice", "credential", "success"),
    ("session.end", "alice", "ssh_session", "closed"),
    ("login_failed", "mallory", "authentication", "failure"),
    ("login_denied_ip", "mallory", "authentication", "failure"),
    ("credential.viewed", "bob", "credential", "success"),
    ("job.start", "bob", "job_run", "started"),
    ("job.finish", "bob", "job_run", "success"),
    ("auth.elevate", "alice", "authentication", "success"),
];

/// `datetime.isoformat()` of an aware UTC time (microseconds only when non-zero).
fn isoformat(t: chrono::DateTime<chrono::Utc>) -> String {
    let us = t.timestamp_subsec_micros();
    let base = t.format("%Y-%m-%dT%H:%M:%S");
    if us == 0 { format!("{base}+00:00") } else { format!("{base}.{us:06}+00:00") }
}

pub async fn seed_demo() -> i32 {
    let cfg = crate::load_cfg();
    let vault = match Vault::new(&cfg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_lazy_with(crate::db_options());
    let s = AppState::new(db, cfg, vault, String::new());
    match seed_demo_run(&s).await {
        Ok(code) => code,
        Err(m) => {
            eprintln!("[X] {m}");
            1
        }
    }
}

async fn seed_demo_run(s: &AppState) -> Result<i32, String> {
    let dberr = |e: sqlx::Error| format!("database error: {e}");
    // Refuse to seed a system that already holds real data.
    if std::env::var("SEYALRUN_DEMO_FORCE").as_deref() == Ok("1") {
        println!("[!] SEYALRUN_DEMO_FORCE=1 \u{2014} skipping the real-data guard.");
    } else {
        let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM za_hosts WHERE left(name, 5) <> $1").bind(DEMO_PREFIX).fetch_one(&s.db).await.map_err(dberr)?;
        let creds: i64 = sqlx::query_scalar("SELECT count(*) FROM za_credentials WHERE left(name, 5) <> $1").bind(DEMO_PREFIX).fetch_one(&s.db).await.map_err(dberr)?;
        if hosts > 0 || creds > 0 {
            eprintln!(
                "[X] Refusing to seed: found {hosts} non-demo host(s) and {creds} non-demo credential(s).\n    This looks like a real deployment. Set SEYALRUN_DEMO_FORCE=1 only if you are certain."
            );
            return Ok(2);
        }
    }
    // Idempotent: wipe prior demo rows so re-running is safe and repeatable.
    let mut tx = s.db.begin().await.map_err(dberr)?;
    sqlx::query("DELETE FROM za_credentials WHERE name LIKE $1").bind(format!("{DEMO_PREFIX}%")).execute(&mut *tx).await.map_err(dberr)?;
    sqlx::query("DELETE FROM za_hosts WHERE name LIKE $1").bind(format!("{DEMO_PREFIX}%")).execute(&mut *tx).await.map_err(dberr)?;
    tx.commit().await.map_err(dberr)?;

    // json.dumps({"password": ...})
    let secret = format!("{{\"password\": \"{DEMO_MARKER} - not a real password\"}}");
    let (ct, wrapped) = s.vault.encrypt_envelope(&secret, None).await.map_err(|e| format!("the vault cannot encrypt: {e:?}"))?;
    let mut tx = s.db.begin().await.map_err(dberr)?;
    sqlx::query(
        "INSERT INTO za_credentials (id, name, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account) \
         VALUES ($1,'demo-root-credential','root','password',$2,$3,'host',false,false,false)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&ct)
    .bind(&wrapped)
    .execute(&mut *tx)
    .await
    .map_err(dberr)?;
    for (name, ip, os_type) in HOSTS {
        sqlx::query(
            "INSERT INTO za_hosts (id, name, ip, port, os_type, host_type, gateway_order, enabled, is_production) VALUES ($1,$2,$3,22,$4,'server',0,true,false)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(name)
        .bind(ip)
        .bind(os_type)
        .execute(&mut *tx)
        .await
        .map_err(dberr)?;
    }
    tx.commit().await.map_err(dberr)?;
    println!("[*] Seeded {} hosts and 1 credential (all '{DEMO_PREFIX}' prefixed).", HOSTS.len());

    // Chain-writes go through identity-service so /audit/verify is genuinely valid.
    let now = chrono::Utc::now();
    let url = format!("{}/api/v1/internal/audit", s.cfg.identity_service_url);
    let mut written = 0;
    for (i, (action, user, resource, result)) in STORY.iter().enumerate() {
        let entry = json!({
            "user_id": null,
            "username": user,
            "action": action,
            "resource_type": resource,
            "resource_id": format!("demo-{i}"),
            "details": {"demo": true, "note": DEMO_MARKER,
                        "occurred_at": isoformat(now - chrono::Duration::minutes((STORY.len() - i) as i64))},
            "ip_address": "203.0.113.200",
            "session_id": null,
            "result": result,
        });
        let resp = s
            .http
            .post(&url)
            .header("X-Service-Token", s.token("identity-service"))
            .header("Content-Type", "application/json")
            .timeout(std::time::Duration::from_secs(15))
            .body(entry.to_string())
            .send()
            .await
            .map_err(|e| format!("cannot reach identity-service at {url}: {e}"))?;
        // urllib raises for an error status; the script stops there
        if resp.status().as_u16() >= 400 {
            return Err(format!("identity-service answered HTTP {} for a demo audit entry", resp.status().as_u16()));
        }
        written += 1;
    }
    println!("[*] Wrote {written}/{} hash-chained audit entries.", STORY.len());
    println!("[OK] Demo data ready. Verify the chain: GET /api/v1/audit/verify");
    Ok(0)
}

// ------------------------------------------------------------------ rotate-vault-key

fn opens(value: &str, key: &[u8]) -> bool {
    sr_secrets::decrypt_secret(value, key).is_ok()
}

/// `_plan_row`: "skip" | "done" | "single" | "env"; Err when the value opens under neither key.
fn plan_row(secret: Option<&str>, dek: Option<&str>, old_key: &[u8], new_key: &[u8]) -> Result<&'static str, String> {
    let shape = sr_vaultkeys::shape(secret, dek).map_err(|e| format!("ValueError: {e}"))?;
    let kind = match shape.as_str() {
        "single" => "single",
        ENV_PROVIDER => ENV_PROVIDER,
        _ => return Ok("skip"), // nothing stored, or another provider's row
    };
    let value = if kind == "single" { secret } else { dek }.unwrap_or("");
    if opens(value, new_key) {
        return Ok("done");
    }
    if opens(value, old_key) {
        return Ok(kind);
    }
    Err("RotationError: opens under neither the old nor the new key".into())
}

type Todo = (String, &'static str, Option<String>, Option<String>);

async fn rotate(e: &[(&'static str, sqlx::PgPool); 2], old_key: &[u8], new_key: &[u8], dry_run: bool) -> Result<usize, String> {
    let dberr = |x: sqlx::Error| format!("database error: {x}");
    let mut plans: Vec<Vec<Todo>> = Vec::new();
    let mut moved = 0;
    // 1. Plan and pre-flight everything, in both databases, before any write.
    for l in LOCATIONS.iter() {
        let label = format!("{}.{}.{}", l.db, l.table, l.secret_col);
        let rs = cli::rows(cli::pool(e, l.db), l).await?;
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut todo = Vec::new();
        for (pk, secret, dek) in &rs {
            let kind = plan_row(secret.as_deref(), dek.as_deref(), old_key, new_key).map_err(|m| match m.strip_prefix("RotationError: ") {
                Some(why) => format!("RotationError: {label} row {pk}: {why}; nothing was written"),
                None => m,
            })?;
            *counts.entry(kind).or_default() += 1;
            if kind == "single" || kind == ENV_PROVIDER {
                todo.push((pk.clone(), kind, secret.clone(), dek.clone()));
            }
        }
        moved += todo.len();
        plans.push(todo);
        if rs.is_empty() {
            println!("[*] {label}: no rows");
        } else {
            println!("[*] {label}: {}", counts.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", "));
        }
    }
    if dry_run {
        println!("[*] DRY_RUN set: no changes written.");
        return Ok(moved);
    }
    // 2. Write, one transaction per database.
    let crypt = |v: &str| -> Result<String, String> {
        let plain = sr_secrets::decrypt_secret(v, old_key).map_err(|x| x.to_string())?;
        sr_secrets::encrypt_secret(&plain, new_key).map_err(|x| x.to_string())
    };
    for db in ["inventory", "identity"] {
        let mut tx = cli::pool(e, db).begin().await.map_err(dberr)?;
        for (i, l) in LOCATIONS.iter().enumerate() {
            if l.db != db {
                continue;
            }
            for (pk, kind, secret, dek) in &plans[i] {
                // env: the DEK stays the same; only its wrapping moves to the new key
                let (col, value) = if *kind == "single" { (l.secret_col, crypt(secret.as_deref().unwrap_or(""))?) } else { (l.dek_col, crypt(dek.as_deref().unwrap_or(""))?) };
                sqlx::query(&format!("UPDATE {} SET {col} = $1 WHERE {}::text = $2", l.table, l.pk)).bind(value).bind(pk).execute(&mut *tx).await.map_err(dberr)?;
            }
        }
        tx.commit().await.map_err(dberr)?;
    }
    // 3. Read everything back.
    for l in LOCATIONS.iter() {
        for (pk, secret, dek) in cli::rows(cli::pool(e, l.db), l).await? {
            let kind = plan_row(secret.as_deref(), dek.as_deref(), old_key, new_key)?;
            if kind != "skip" && kind != "done" {
                return Err(format!("RotationError: {}.{}.{} row {pk} is not under the new key", l.db, l.table, l.secret_col));
            }
        }
    }
    println!("[*] Post-verification OK: every .env-key secret opens under the new key.");
    Ok(moved)
}

pub async fn rotate_vault_key() -> i32 {
    let need = |k: &str| std::env::var(k).map_err(|_| format!("KeyError: '{k}'"));
    let run = async {
        if need("DB_ENGINE")? != "postgres" {
            return Err("this build supports DB_ENGINE=postgres only.".to_string());
        }
        let e = cli::engines().map_err(|m| format!("KeyError: {m}"))?;
        let old_key = sr_secrets::derive_key(&need("OLD_ZA_VAULT_PASSWORD")?, &need("OLD_ZA_VAULT_SALT")?).map_err(|x| x.to_string())?;
        let new_key = sr_secrets::derive_key(&need("ZA_VAULT_PASSWORD")?, &need("ZA_VAULT_SALT")?).map_err(|x| x.to_string())?;
        let dry_run = matches!(env("DRY_RUN", "").to_lowercase().as_str(), "1" | "true" | "yes");
        let moved = rotate(&e, &old_key, &new_key, dry_run).await?;
        if !dry_run {
            println!("[OK] Rotation complete across {} secret column(s): {moved} value(s) moved.", LOCATIONS.len());
        }
        Ok(())
    };
    match run.await {
        Ok(()) => 0,
        Err(m) => {
            eprintln!("{m}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_row_shapes() {
        let old = sr_secrets::derive_key("old-password", "00112233445566778899aabbccddeeff").unwrap();
        let new = sr_secrets::derive_key("new-password", "ffeeddccbbaa99887766554433221100").unwrap();
        let under_old = sr_secrets::encrypt_secret("v", &old).unwrap();
        let under_new = sr_secrets::encrypt_secret("v", &new).unwrap();
        assert_eq!(plan_row(None, None, &old, &new).unwrap(), "skip");
        assert_eq!(plan_row(Some(""), Some(&under_old), &old, &new).unwrap(), "skip");
        assert_eq!(plan_row(Some(&under_old), None, &old, &new).unwrap(), "single");
        assert_eq!(plan_row(Some(&under_new), Some(""), &old, &new).unwrap(), "done");
        // envelope: only the wrapped DEK is looked at; the ciphertext is under the DEK
        assert_eq!(plan_row(Some("ciphertext"), Some(&under_old), &old, &new).unwrap(), "env");
        assert_eq!(plan_row(Some("ciphertext"), Some(&under_new), &old, &new).unwrap(), "done");
        assert_eq!(plan_row(Some("ciphertext"), Some("kp1:sealed:abc"), &old, &new).unwrap(), "skip");
        assert_eq!(plan_row(Some("ciphertext"), Some("kp1:vault_transit:abc"), &old, &new).unwrap(), "skip");
        let other = sr_secrets::derive_key("third-password", "0123456789abcdef0123456789abcdef").unwrap();
        let under_other = sr_secrets::encrypt_secret("v", &other).unwrap();
        assert_eq!(plan_row(Some(&under_other), None, &old, &new).unwrap_err(), "RotationError: opens under neither the old nor the new key");
        assert!(plan_row(Some("c"), Some("kp1:bad"), &old, &new).unwrap_err().starts_with("ValueError: "));
    }

    #[test]
    fn isoformat_like_python() {
        use chrono::TimeZone;
        let t = chrono::Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(isoformat(t), "2026-01-02T03:04:05+00:00");
        assert_eq!(isoformat(t + chrono::Duration::microseconds(42)), "2026-01-02T03:04:05.000042+00:00");
    }
}
