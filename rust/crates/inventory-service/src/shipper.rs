//! app/log_shipper.py: tails the shared log volume and ships new lines to the configured backends.

use crate::backends;
use crate::log_backend::{decrypted, LogCfg};
use crate::pyval::{self, truthy};
use crate::state::AppState;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::{collections::BTreeSet, io::Read, io::Seek, sync::Arc, time::Duration};

const MAX_LINES_PER_FILE: usize = 1000;
const CATEGORIES: [&str; 4] = ["app", "command", "audit", "recording"];

fn classify(entry: &Value) -> &'static str {
    match entry.get("logger") {
        Some(Value::String(s)) if s == "seyalrun.audit" => "audit",
        Some(Value::String(s)) if s == "seyalrun.command" => "command",
        _ => "app",
    }
}

/// `list(x or [])` of a routing value, as the names it holds.
fn names_of(v: &Value) -> Result<Vec<String>, String> {
    if !truthy(v) {
        return Ok(vec![]);
    }
    match v {
        Value::Array(a) => a.iter().map(|e| e.as_str().map(String::from).ok_or_else(|| "unhashable routing entry".to_string())).collect(),
        Value::String(s) => Ok(s.chars().map(|c| c.to_string()).collect()),
        Value::Object(m) => Ok(m.keys().cloned().collect()),
        _ => Err("routing value is not iterable".into()),
    }
}

fn effective_routing(backend: &str, routing: &Value) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    if truthy(routing) {
        let Value::Object(m) = routing else { return Err("routing is not a mapping".into()) };
        return CATEGORIES.iter().map(|c| Ok((*c, names_of(m.get(*c).unwrap_or(&Value::Null))?))).collect();
    }
    let legacy: Vec<String> = match backend {
        "local" => vec!["local"],
        "elasticsearch" => vec!["elasticsearch"],
        "s3" => vec!["s3"],
        "es+s3" => vec!["elasticsearch", "s3"],
        _ => vec!["local"],
    }
    .into_iter()
    .map(String::from)
    .collect();
    Ok(CATEGORIES.iter().map(|c| (*c, legacy.clone())).collect())
}

fn int_of(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).ok_or_else(|| "bad offset".into()),
        Value::Bool(b) => Ok(*b as i64),
        Value::String(s) => pyval::int_from_str(s).map(|i| i as i64).ok_or_else(|| "bad offset".into()),
        _ => Err("bad offset".into()),
    }
}

/// Python's text-mode read of the bytes from `offset`: invalid UTF-8 dropped, newlines translated.
fn decode_lossy_ignore(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or(""));
                let skip = e.error_len().unwrap_or(bad.len());
                rest = &bad[skip.min(bad.len())..];
                if rest.is_empty() {
                    break;
                }
            }
        }
    }
    out.replace("\r\n", "\n").replace('\r', "\n")
}

fn dir() -> String {
    std::env::var("LOG_SHIP_DIR").unwrap_or_else(|_| "/var/log/seyalrun".into())
}

async fn config(s: &AppState) -> Result<Option<(String, Map<String, Value>)>, String> {
    let rows = sqlx::query("SELECT id, backend, es_url, es_api_key, es_api_key_dek, es_index_prefix, es_verify_ssl, s3_bucket, s3_region, s3_access_key_id, s3_secret_access_key, s3_secret_access_key_dek, s3_endpoint_url, routing::text AS routing, retention::text AS retention, updated_at FROM za_log_backend_config")
        .fetch_all(&s.db)
        .await
        .map_err(|e| e.to_string())?;
    if rows.len() > 1 {
        return Err("Multiple rows were found when one or none was required".into());
    }
    let Some(r) = rows.first() else { return Ok(None) };
    let cfg = LogCfg::from_row(r).map_err(|e| e.to_string())?;
    let mut dec = decrypted(s, &cfg).await.map_err(|_| "vault is sealed".to_string())?;
    dec.remove("retention");
    Ok(Some((cfg.backend.clone(), dec)))
}

pub async fn ship_once(s: &AppState) -> Result<usize, String> {
    if !s.module_enabled("log_shipping").await {
        return Ok(0);
    }
    let Some((backend_name, cfg)) = config(s).await? else { return Ok(0) };
    let routing = effective_routing(&backend_name, cfg.get("routing").unwrap_or(&Value::Null))?;
    let used: Vec<String> = routing.iter().flat_map(|(_, t)| t.iter().cloned()).filter(|b| b != "local").collect::<BTreeSet<_>>().into_iter().collect();
    if used.is_empty() {
        return Ok(0);
    }
    let cats_for = |t: &str| -> Vec<&'static str> { routing.iter().filter(|(_, ts)| ts.iter().any(|x| x == t)).map(|(c, _)| *c).collect() };
    let dir = dir();
    let state_file = format!("{dir}/.ship-state.json");
    let mut state: Map<String, Value> = match std::fs::read(&state_file).ok().and_then(|b| pyval::loads(&b).ok()) {
        Some(Value::Object(m)) => m,
        Some(_) => return Err("state file is not a mapping".into()),
        None => Map::new(),
    };
    let mut shipped = 0usize;
    let mut names: Vec<String> = std::fs::read_dir(&dir).map_err(|e| e.to_string())?.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for fname in names {
        if !fname.ends_with(".jsonl") {
            continue;
        }
        let path = format!("{dir}/{fname}");
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        let size = meta.len() as i64;
        // per-target offsets, migrating the legacy single-integer form
        let raw = state.get(&fname).cloned().unwrap_or_else(|| json!({}));
        let mut offsets: Vec<(String, i64)> = vec![];
        for t in &used {
            let off = match &raw {
                Value::Object(m) => m.get(t).map_or(Ok(0), int_of)?,
                v @ (Value::Number(_) | Value::Bool(_)) => int_of(v)?,
                _ => return Err("bad offsets entry".into()),
            };
            offsets.push((t.clone(), off));
        }
        for (target, off) in offsets.iter_mut() {
            let wanted = cats_for(target);
            let known = target == "elasticsearch" || target == "s3";
            if !known || wanted.is_empty() {
                continue;
            }
            let mut offset = *off;
            if offset > size {
                offset = 0;
            }
            if offset >= size {
                continue;
            }
            let mut f = std::fs::File::open(&path).map_err(|e| e.to_string())?;
            f.seek(std::io::SeekFrom::Start(offset as u64)).map_err(|e| e.to_string())?;
            let mut bytes = Vec::new();
            (&mut f).take(64 * 1024 * 1024).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            let text = decode_lossy_ignore(&bytes);
            let (mut batch, mut new_offset, mut lines) = (Vec::<Value>::new(), offset, 0usize);
            for line in text.split_inclusive('\n') {
                if !line.ends_with('\n') {
                    break;
                }
                new_offset += line.len() as i64;
                let st = pyval::py_strip(line);
                if !st.is_empty() {
                    if let Ok(e) = pyval::loads(st.as_bytes()) {
                        if wanted.contains(&classify(&e)) {
                            batch.push(e);
                        }
                    }
                }
                lines += 1;
                if lines >= MAX_LINES_PER_FILE {
                    break;
                }
            }
            let res = if target == "elasticsearch" { backends::es_write(&cfg, &batch).await } else { backends::s3_write(&s.http, &cfg, &batch).await };
            match res {
                Ok(()) => {
                    shipped += batch.len();
                    *off = new_offset;
                }
                Err(ex) => tracing::warn!(target: "app.log_shipper", "log-shipper: {fname} -> {target} failed ({} entries): {ex} — will retry", batch.len()),
            }
        }
        let m: Map<String, Value> = offsets.into_iter().map(|(t, o)| (t, json!(o))).collect();
        state.insert(fname, Value::Object(m));
    }
    let tmp = format!("{state_file}.tmp");
    let saved = std::fs::write(&tmp, pyval::dumps_db(&Value::Object(state))).and_then(|_| std::fs::rename(&tmp, &state_file));
    if let Err(e) = saved {
        tracing::warn!(target: "app.log_shipper", "log-shipper: could not persist offsets: {e}");
    }
    if shipped > 0 {
        tracing::info!(target: "app.log_shipper", "log-shipper: shipped {shipped} entries");
    }
    Ok(shipped)
}

pub async fn run(s: Arc<AppState>) {
    let interval = s.cfg.log_ship_interval_seconds;
    tracing::info!(target: "app.log_shipper", "log-shipper started (interval {interval}s)");
    loop {
        if let Err(e) = ship_once(&s).await {
            tracing::warn!(target: "app.log_shipper", "log-shipper tick error: {e}");
        }
        tokio::time::sleep(Duration::from_secs_f64(interval)).await;
    }
}
