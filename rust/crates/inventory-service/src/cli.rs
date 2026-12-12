//! The host-console tools (`python -m app.vaultctl`, `python -m app.vault_rewrap`) as subcommands:
//! `inventory-service vaultctl status|init|unseal|seal` and `inventory-service vault-rewrap [flags]`.
//! Both talk to the running service over loopback with the local token file, as the Python tools do.
//! (`seed-demo` and `rotate-vault-key` are in ops_cli.rs.)

use crate::env;
use serde_json::{json, Value};
use sqlx::{postgres::PgConnectOptions, postgres::PgSslMode, PgPool, Row};
use sr_vaultkeys::{RewrapCrypto, VaultError, LOCATIONS};
use std::io::{BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

fn base_port() -> String {
    env("PORT", "8102")
}

fn local_token() -> Option<String> {
    std::fs::read_to_string(env("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token")).ok().map(|s| s.trim().to_string())
}

struct Answer {
    code: u16,
    vault_state: Option<String>,
    body: Value,
    text: String,
}

/// One blocking HTTP/1.1 exchange with the service on loopback (plain HTTP only).
fn call(method: &str, path: &str, body: Option<&Value>) -> Result<Answer, String> {
    let addr = format!("127.0.0.1:{}", base_port());
    let mut s = std::net::TcpStream::connect_timeout(&addr.parse().map_err(|_| "bad PORT".to_string())?, std::time::Duration::from_secs(30))
        .map_err(|e| format!("cannot reach inventory-service on {addr}: {e}"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).ok();
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} /internal/vault{path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\n");
    if let Some(t) = local_token() {
        req.push_str(&format!("X-Vault-Local-Token: {t}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| format!("inventory-service did not answer on {addr}: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_text) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let vault_state = head.lines().find_map(|l| l.to_lowercase().strip_prefix("x-vault-state:").map(|v| v.trim().to_string()));
    let parsed: Value = serde_json::from_str(if body_text.trim().is_empty() { "{}" } else { body_text }).unwrap_or_else(|_| json!({"detail": head.lines().next().unwrap_or("")}));
    Ok(Answer { code, vault_state, body: parsed, text: body_text.to_string() })
}

fn call_or_exit(method: &str, path: &str, body: Option<&Value>) -> Answer {
    call(method, path, body).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2)
    })
}

fn detail(b: &Value) -> String {
    match b.get("detail").unwrap_or(b) {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

fn print_status(s: &Value) {
    let st = |v: &Value| v.as_str().unwrap_or("None").to_string();
    let mut line = format!("key provider: {}   vault: {}", st(&s["provider"]), st(&s["state"]));
    if s["provider"] == "sealed" && s["state"] == "sealed" {
        line += &format!("   shares entered: {} of {}", s["shares_entered"].as_i64().unwrap_or(0), s["threshold"].as_i64().map_or("?".to_string(), |t| t.to_string()));
    }
    println!("{line}");
    let sv = &s["sealed_vault"];
    if s["provider"] != "sealed" && (sv["state"] == "sealed" || sv["state"] == "unsealed") {
        let extra = if sv["state"] == "sealed" {
            format!(" ({} of {} shares entered)", sv["shares_entered"].as_i64().unwrap_or(0), sv["threshold"].as_i64().map_or("?".to_string(), |t| t.to_string()))
        } else {
            String::new()
        };
        println!("sealed vault (not the active provider): {}{extra}", st(&sv["state"]));
    }
}

/// Terminal echo off for the life of the guard (`getpass`). The image is distroless: there is no `stty` to call.
struct NoEcho(Option<libc::termios>);

impl NoEcho {
    fn new() -> Self {
        // SAFETY: tcgetattr/tcsetattr on fd 0 with a termios this function owns; both only read or write that struct.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return NoEcho(None);
            }
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(0, libc::TCSAFLUSH, &t) != 0 {
                return NoEcho(None);
            }
            NoEcho(Some(saved))
        }
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        if let Some(t) = self.0 {
            // SAFETY: restores the settings read in `new`.
            unsafe {
                libc::tcsetattr(0, libc::TCSAFLUSH, &t);
            }
        }
    }
}

fn read_share(prompt: &str) -> String {
    if std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        let mut l = String::new();
        {
            let _hidden = NoEcho::new();
            let _ = std::io::stdin().lock().read_line(&mut l);
        }
        eprintln!();
        return l.trim().to_string();
    }
    let mut l = String::new();
    let _ = std::io::stdin().lock().read_line(&mut l);
    l.trim().to_string()
}

fn cmd_unseal() -> i32 {
    let a = call_or_exit("GET", "/status", None);
    if a.code != 200 {
        eprintln!("{}", detail(&a.body));
        return 1;
    }
    let mut st = a.body;
    let pick = |st: &Value| if st.get("sealed_vault").is_some_and(|v| !v.is_null()) { st["sealed_vault"].clone() } else { st.clone() };
    let mut sv = pick(&st);
    if sv["state"] == "uninitialised" {
        if st["provider"] != "sealed" {
            println!("key provider is {} and no sealed vault exists: there is nothing to unseal.", crate::pyval::py_repr(&st["provider"]));
            return 0;
        }
        eprintln!("the vault has not been initialised. Run: seyalrunctl vault init");
        return 1;
    }
    let tty = std::io::stdin().is_terminal();
    while sv["state"] != "unsealed" {
        let entered = sv["shares_entered"].as_i64().unwrap_or(0);
        let need = sv["threshold"].as_i64().unwrap_or(0);
        let share = read_share(&format!("Recovery share {} of {need} (hidden, empty to stop): ", entered + 1));
        if share.is_empty() {
            println!("stopped. {entered} of {need} shares entered; they are kept for 15 minutes.");
            return 3;
        }
        let r = call_or_exit("POST", "/unseal", Some(&json!({"share": share})));
        if r.code == 400 {
            eprintln!("  not accepted: {}", detail(&r.body));
            if !tty {
                return 1;
            }
            continue;
        }
        if r.code == 403 {
            eprintln!("  {} The shares entered were discarded; start again.", detail(&r.body));
            if !tty {
                return 1;
            }
            st = call_or_exit("GET", "/status", None).body;
            sv = pick(&st);
            continue;
        }
        if r.code != 200 {
            eprintln!("{}", detail(&r.body));
            return 1;
        }
        sv = pick(&r.body);
    }
    println!("vault unsealed.");
    0
}

fn vaultctl(args: &[String]) -> i32 {
    match args.first().map(String::as_str).unwrap_or("status") {
        "status" => {
            let a = call_or_exit("GET", "/status", None);
            if a.code != 200 {
                eprintln!("{}", detail(&a.body));
                return 1;
            }
            print_status(&a.body);
            if a.body["ready"] == true { 0 } else { 3 }
        }
        "unseal" => cmd_unseal(),
        "init" => {
            let (mut shares, mut threshold) = (5i64, 3i64);
            for a in &args[1..] {
                if let Some(v) = a.strip_prefix("--shares=") {
                    shares = v.parse().unwrap_or_else(|_| {
                        eprintln!("invalid literal for int() with base 10: {v:?}");
                        std::process::exit(1)
                    });
                } else if let Some(v) = a.strip_prefix("--threshold=") {
                    threshold = v.parse().unwrap_or_else(|_| {
                        eprintln!("invalid literal for int() with base 10: {v:?}");
                        std::process::exit(1)
                    });
                } else {
                    eprintln!("unknown option {} (use --shares=N --threshold=K)", crate::pyval::py_repr(&json!(a)));
                    return 2;
                }
            }
            let a = call_or_exit("POST", "/init", Some(&json!({"shares": shares, "threshold": threshold})));
            if a.code != 200 {
                eprintln!("{}", detail(&a.body));
                return 1;
            }
            println!("\nVault initialised. {shares} recovery shares; any {threshold} of them open the vault.\n");
            for (i, s) in a.body["shares"].as_array().cloned().unwrap_or_default().iter().enumerate() {
                println!("  share {}:  {}", i + 1, s.as_str().unwrap_or(""));
            }
            println!(
                "\nThese are shown ONCE and are stored nowhere. Give each share to a different\nperson. If fewer than {threshold} can be produced, every secret in the vault is lost\nfor good; nobody, including the vendor, can recover it.\n\nThe vault is sealed. Enter {threshold} of the shares now to open it and to prove\nthey were recorded correctly:\n"
            );
            cmd_unseal()
        }
        "seal" => {
            let a = call_or_exit("POST", "/seal", None);
            if a.code != 200 {
                eprintln!("{}", detail(&a.body));
                return 1;
            }
            print_status(&a.body);
            0
        }
        _ => {
            eprintln!("usage: inventory-service vaultctl status|init [--shares=N --threshold=K]|unseal|seal");
            2
        }
    }
}

// ------------------------------------------------------------------ vault-rewrap

struct Crypto {
    key: Zeroizing<Vec<u8>>,
}

fn vault_http(path: &str, body: &Value) -> Result<Value, VaultError> {
    let a = call("POST", path, Some(body)).map_err(|e| VaultError::Value(format!("cannot reach inventory-service's vault on localhost: {e}")))?;
    if a.code == 200 {
        return Ok(a.body);
    }
    if a.code == 503 && a.vault_state.as_deref() == Some("sealed") {
        return Err(VaultError::Sealed("the vault is sealed. Run `seyalrunctl unseal`, then run this again.".into()));
    }
    if a.code == 503 && a.vault_state.as_deref() == Some("unavailable") {
        return Err(VaultError::KeyServiceUnavailable("the key service (Vault) is unreachable. Nothing more was changed; run this again later.".into()));
    }
    let head: String = a.text.chars().take(300).collect();
    Err(VaultError::Value(format!("the vault answered {}: {head}", a.code)))
}

impl RewrapCrypto for Crypto {
    fn env_key(&self) -> &[u8] {
        &self.key
    }
    fn rewrap(&self, wrapped_dek: &str, provider: &str) -> Result<String, VaultError> {
        let b = vault_http("/rewrap", &json!({"wrapped_dek": wrapped_dek, "to": provider}))?;
        Ok(b["wrapped_dek"].as_str().unwrap_or("").to_string())
    }
    fn check(&self, ciphertext: &str, wrapped_dek: &str, purpose: Option<&str>) -> Result<bool, VaultError> {
        let b = vault_http("/check", &json!({"ciphertext": ciphertext, "wrapped_dek": wrapped_dek, "purpose": purpose}))?;
        Ok(b["ok"] == true)
    }
    fn new_dek(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut d = Zeroizing::new(vec![0u8; 32]);
        getrandom::getrandom(&mut d).map_err(|_| VaultError::Value("random source failed".into()))?;
        Ok(d)
    }
}

fn label(l: &sr_vaultkeys::Location, pk: &str) -> String {
    format!("{}.{}.{} {}", l.db, l.table, l.secret_col, pk)
}

type Row3 = (String, Option<String>, Option<String>);

pub(crate) async fn rows(p: &PgPool, l: &sr_vaultkeys::Location) -> Result<Vec<Row3>, String> {
    let q = format!("SELECT {}::text AS pk, {} AS s, {} AS d FROM {}", l.pk, l.secret_col, l.dek_col, l.table);
    let rs = sqlx::query(&q).fetch_all(p).await.map_err(|e| e.to_string())?;
    rs.iter().map(|r| Ok((r.try_get("pk").map_err(|e: sqlx::Error| e.to_string())?, r.try_get("s").map_err(|e: sqlx::Error| e.to_string())?, r.try_get("d").map_err(|e: sqlx::Error| e.to_string())?))).collect()
}

async fn swap(p: &PgPool, l: &sr_vaultkeys::Location, pk: &str, old: (&str, Option<&str>), new: (&str, Option<&str>)) -> Result<bool, String> {
    let where_dek = if old.1.is_none() { format!("{} IS NULL", l.dek_col) } else { format!("{} = $5", l.dek_col) };
    let q = format!("UPDATE {} SET {} = $1, {} = $2 WHERE {}::text = $3 AND {} = $4 AND {where_dek}", l.table, l.secret_col, l.dek_col, l.pk, l.secret_col);
    let mut qq = sqlx::query(&q).bind(new.0).bind(new.1).bind(pk).bind(old.0);
    if let Some(d) = old.1 {
        qq = qq.bind(d);
    }
    Ok(qq.execute(p).await.map_err(|e| e.to_string())?.rows_affected() == 1)
}

fn pg(name: &str) -> Result<PgPool, String> {
    let req = |k: &str| std::env::var(k).map_err(|_| format!("'{k}'"));
    let ssl = match env("DB_SSLMODE", "require").as_str() {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => PgSslMode::Require,
    };
    let o = PgConnectOptions::new().host(&req("DB_HOST")?).port(req("DB_PORT")?.parse().map_err(|_| "bad DB_PORT".to_string())?).username(&req("DB_USER")?).password(&req("DB_PASSWORD")?).database(name).ssl_mode(ssl);
    Ok(sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_lazy_with(o))
}

pub(crate) fn engines() -> Result<[(&'static str, PgPool); 2], String> {
    Ok([
        ("inventory", pg(&env("INVENTORY_DB_NAME", "seyalrun_inventory"))?),
        ("identity", pg(&env("IDENTITY_DB_NAME", "seyalrun_identity"))?),
    ])
}

pub(crate) fn pool<'a>(e: &'a [(&'static str, PgPool); 2], db: &str) -> &'a PgPool {
    &e.iter().find(|(n, _)| *n == db).expect("known db").1
}

fn vk<T>(r: Result<T, VaultError>) -> Result<T, String> {
    r.map_err(|x| x.to_string())
}

async fn rewrap_run(e: &[(&'static str, PgPool); 2], target: &str, c: &Crypto, dry: bool, verify_only: bool) -> Result<(bool, bool), String> {
    let (mut unreadable, mut left_behind): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let mut todo = 0;
    for l in LOCATIONS.iter() {
        let rs = rows(pool(e, l.db), l).await?;
        let mut shapes: std::collections::BTreeMap<String, usize> = Default::default();
        let mut pending = 0;
        for (_, s, d) in &rs {
            *shapes.entry(vk(sr_vaultkeys::shape(s.as_deref(), d.as_deref()))?).or_default() += 1;
            if !vk(sr_vaultkeys::at_target(l, s.as_deref(), d.as_deref(), target))? {
                pending += 1;
            }
        }
        todo += pending;
        let held = rs.len() - shapes.get("empty").copied().unwrap_or(0);
        let detail: Vec<String> = shapes.iter().filter(|(k, _)| *k != "empty").map(|(k, n)| format!("{n} {k}")).collect();
        println!("  {}.{}.{}: {held} secret(s) [{}], {pending} to move", l.db, l.table, l.secret_col, if detail.is_empty() { "none".into() } else { detail.join(", ") });
        for (pk, s, d) in &rs {
            if !vk(sr_vaultkeys::opens(l, s.as_deref(), d.as_deref(), c))? {
                unreadable.push(label(l, pk));
            }
        }
    }
    if !unreadable.is_empty() {
        println!("[!!] {} secret(s) cannot be read under their current key. Nothing was changed.", unreadable.len());
        for i in unreadable.iter().take(50) {
            println!("       {i}");
        }
        return Ok((false, dry));
    }
    println!("[*] every stored secret opens under its current key; {todo} to move to {}", crate::pyval::py_repr(&json!(target)));
    if dry {
        return Ok((true, true));
    }
    let mut converted = 0;
    if !verify_only {
        for attempt in 1..=3 {
            let (mut moved, mut skipped) = (0, 0);
            for l in LOCATIONS.iter() {
                for (pk, s, d) in rows(pool(e, l.db), l).await? {
                    if vk(sr_vaultkeys::at_target(l, s.as_deref(), d.as_deref(), target))? {
                        continue;
                    }
                    let (ns, nd) = vk(sr_vaultkeys::convert(l, s.as_deref().unwrap_or(""), d.as_deref(), target, c))?;
                    if !vk(sr_vaultkeys::opens(l, Some(&ns), nd.as_deref(), c))? {
                        unreadable.push(label(l, &pk));
                        continue;
                    }
                    if swap(pool(e, l.db), l, &pk, (s.as_deref().unwrap_or(""), d.as_deref()), (&ns, nd.as_deref())).await? {
                        moved += 1;
                    } else {
                        skipped += 1;
                    }
                }
            }
            converted += moved;
            if !unreadable.is_empty() {
                println!("[!!] a converted secret failed its read-back before it was stored; stopped.");
                return Ok((false, false));
            }
            if skipped == 0 {
                break;
            }
            println!("[*] pass {attempt}: {skipped} row(s) changed while the job ran; going round again");
        }
    }
    let (mut total, mut verified) = (0, 0);
    for l in LOCATIONS.iter() {
        for (pk, s, d) in rows(pool(e, l.db), l).await? {
            if vk(sr_vaultkeys::shape(s.as_deref(), d.as_deref()))? == "empty" {
                continue;
            }
            total += 1;
            if !vk(sr_vaultkeys::at_target(l, s.as_deref(), d.as_deref(), target))? {
                left_behind.push(label(l, &pk));
            } else if !vk(sr_vaultkeys::opens(l, s.as_deref(), d.as_deref(), c))? {
                unreadable.push(label(l, &pk));
            } else {
                verified += 1;
            }
        }
    }
    println!("[*] {converted} moved; {verified} of {total} verified under {}", crate::pyval::py_repr(&json!(target)));
    for i in left_behind.iter().chain(unreadable.iter()).take(50) {
        println!("       NOT VERIFIED: {i}");
    }
    Ok((unreadable.is_empty() && left_behind.is_empty() && verified == total, false))
}

async fn forget_sealed(e: &[(&'static str, PgPool); 2], active: &str) -> Result<bool, String> {
    if active == "sealed" {
        println!("[!!] the sealed vault is the active key provider; it cannot be forgotten.");
        return Ok(false);
    }
    let mut held = vec![];
    for l in LOCATIONS.iter() {
        for (pk, s, d) in rows(pool(e, l.db), l).await? {
            if sr_vaultkeys::shape(s.as_deref(), d.as_deref()).map_err(|x| x.to_string())? == "sealed" {
                held.push(label(l, &pk));
            }
        }
    }
    if !held.is_empty() {
        println!("[!!] {} secret(s) are still under the sealed vault. Re-wrap first. Nothing was changed.", held.len());
        for i in held.iter().take(50) {
            println!("       {i}");
        }
        return Ok(false);
    }
    sqlx::query("DELETE FROM za_vault_meta WHERE provider = 'sealed'").execute(pool(e, "inventory")).await.map_err(|x| x.to_string())?;
    println!("[OK] the sealed vault's key is forgotten. Its recovery shares are now worthless; destroy them.");
    Ok(true)
}

async fn vault_rewrap(args: &[String]) -> i32 {
    let known = ["--dry-run", "--verify-only", "--confirm-backup", "--forget-sealed-key"];
    let mut unknown: Vec<&String> = args.iter().filter(|a| !known.contains(&a.as_str())).collect();
    unknown.sort();
    unknown.dedup();
    if !unknown.is_empty() {
        eprintln!("unknown option(s): {}", unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "));
        return 2;
    }
    let has = |f: &str| args.iter().any(|a| a == f);
    let e = match engines() {
        Ok(e) => e,
        Err(m) => {
            eprintln!("KeyError: {m}");
            return 1;
        }
    };
    let active = env("KMS_PROVIDER", "env");
    if has("--forget-sealed-key") {
        return match forget_sealed(&e, &active).await {
            Ok(true) => {
                let _ = call("POST", "/seal", Some(&json!({})));
                0
            }
            Ok(false) => 1,
            Err(m) => {
                eprintln!("{m}");
                1
            }
        };
    }
    let (dry, verify_only) = (has("--dry-run"), has("--verify-only"));
    if !(dry || verify_only || has("--confirm-backup")) {
        eprintln!("This rewrites how every stored secret is protected. Back up the identity and\ninventory databases first, then run again with --confirm-backup.\n(--dry-run shows what would move; --verify-only checks without changing anything.)");
        return 2;
    }
    let key = match sr_secrets::derive_key(&env("ZA_VAULT_PASSWORD", ""), &env("ZA_VAULT_SALT", "")) {
        Ok(k) => k,
        Err(m) => {
            eprintln!("{m}");
            return 1;
        }
    };
    let crypto = Crypto { key: Zeroizing::new(key.to_vec()) };
    println!("[*] key provider (KMS_PROVIDER): {active}");
    match rewrap_run(&e, &active, &crypto, dry, verify_only).await {
        Err(m) => {
            eprintln!("[!!] stopped: {m}");
            1
        }
        Ok((ok, _)) if dry => if ok { 0 } else { 1 },
        Ok((true, _)) => {
            println!("[OK] every stored secret is under {} and was read back.", crate::pyval::py_repr(&json!(active)));
            0
        }
        Ok(_) => {
            eprintln!("[!!] NOT complete. Keep the old key and the backup; fix the rows listed above and run again.");
            1
        }
    }
}

pub async fn run(which: &str, args: &[String]) -> i32 {
    if which == "vaultctl" {
        // blocking sockets: keep them off the async workers
        let a = args.to_vec();
        return tokio::task::spawn_blocking(move || vaultctl(&a)).await.unwrap_or(1);
    }
    vault_rewrap(args).await
}
