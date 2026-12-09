//! Zabbix webhook + execute receivers (app/api/webhook.py). Both are reached straight from
//! the edge, past api-gateway, so the HMAC is their only authentication.

use crate::fapi::{header_str, http, json_response, Fail, Res};
use crate::models::{self, Binding};
use crate::pyval::{self, py_int, py_str, py_strip, truthy};
use crate::state::{err_name, S};
use crate::Ctx;
use axum::response::Response;
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::time::Duration;
use subtle::ConstantTimeEq;

const ZBX_MSG_LIMIT: usize = 1900;
const MAX_POSTBACK_CHUNKS: usize = 25;

fn sign(secret: &str, body: &[u8]) -> String {
    // HMAC accepts keys of any length, so new_from_slice cannot fail.
    let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

/// Constant-time equality of two ASCII strings; non-ASCII input is the TypeError
/// `hmac.compare_digest(str, str)` raises in Python (an unhandled 500).
pub fn digest_eq(a: &str, b: &str) -> Res<bool> {
    if !a.is_ascii() || !b.is_ascii() {
        return Err(Fail::Unhandled);
    }
    Ok(a.as_bytes().ct_eq(b.as_bytes()).into())
}

/// HMAC + optional IP allowlist + per-source rate limit + replay protection.
/// Returns the client IP. Shared by both entry points so they enforce identical auth.
pub async fn authenticate(c: &Ctx, raw: &[u8]) -> Res<String> {
    let s = &c.s;
    let secret = &s.cfg.zabbix_webhook_hmac_secret;
    if secret.is_empty() {
        tracing::error!(target: "app.api.webhook", "webhook rejected: ZABBIX_WEBHOOK_HMAC_SECRET is not configured");
        return http(503, "webhook authentication not configured");
    }
    let sig = header_str(&c.headers, "x-seyalrun-signature").unwrap_or_default();
    let expected = sign(secret, raw);
    if !digest_eq(&sig, &expected)? {
        return http(401, "invalid HMAC signature");
    }

    let client_ip = match header_str(&c.headers, "x-real-ip").filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => c.peer.clone().unwrap_or_default(),
    };

    let allow: Vec<&str> = s
        .cfg
        .zabbix_webhook_ip_allowlist
        .split(',')
        .map(py_strip)
        .filter(|x| !x.is_empty())
        .collect();
    if !allow.is_empty() && !allow.contains(&client_ip.as_str()) {
        tracing::warn!(target: "app.api.webhook", ip = client_ip.as_str(), "webhook rejected: source IP not allowlisted");
        return http(403, "source not allowed");
    }

    // Python's client connects on the first command, so a refused source never needs Redis.
    let mut redis = s.redis.get().await?;
    let minute = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0))
        / 60;
    let rl_key = format!("zbx:rl:{client_ip}:{minute}");
    let count: i64 = redis::cmd("INCR")
        .arg(&rl_key)
        .query_async(&mut redis)
        .await
        .map_err(|_| Fail::Unhandled)?;
    if count == 1 {
        let _: i64 = redis::cmd("EXPIRE")
            .arg(&rl_key)
            .arg(60)
            .query_async(&mut redis)
            .await
            .map_err(|_| Fail::Unhandled)?;
    }
    if count > s.cfg.webhook_rate_limit_per_minute {
        return http(429, "rate limit exceeded");
    }

    // Replay protection: an identical signed body seen within the window is rejected.
    let fresh: Option<String> = redis::cmd("SET")
        .arg(format!("zbx:replay:{sig}"))
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(s.cfg.webhook_replay_window_seconds)
        .query_async(&mut redis)
        .await
        .map_err(|_| Fail::Unhandled)?;
    if fresh.is_none() {
        return http(401, "replay detected");
    }
    Ok(client_ip)
}

fn parse_event(raw: &[u8]) -> Res<Value> {
    pyval::loads(raw).or_else(|_| http(400, "invalid JSON"))
}

pub struct Event {
    pub event_id: String,
    pub severity: i128,
    pub triggerid: String,
    pub hostname: String,
    pub host_groups: Value,
    pub payload: Map<String, Value>,
}

/// The `payload.get(...)` lines both routes start with. A payload that is not an object, or
/// a severity `int()` cannot read, is an unhandled error (500) in Python.
fn event_fields(payload: &Value) -> Res<Event> {
    let Value::Object(p) = payload else {
        return Err(Fail::Unhandled);
    };
    let event_id = p.get("eventid").map_or(String::new(), py_str);
    let severity = match p.get("severity") {
        None => 0,
        Some(v) => py_int(v).map_err(|_| Fail::Unhandled)?,
    };
    let triggerid = p.get("triggerid").map_or(String::new(), py_str);
    let hostname = p.get("hostname").map_or(String::new(), py_str);
    let host_groups = p.get("host_groups").cloned().unwrap_or_else(|| json!([]));
    Ok(Event {
        event_id,
        severity,
        triggerid,
        hostname,
        host_groups,
        payload: p.clone(),
    })
}

/// Pre-bound allowlist: an event runs a playbook only when an admin bound this trigger id /
/// host group at or above this severity.
pub fn match_bindings(
    bindings: Vec<Binding>,
    severity: i128,
    triggerid: &str,
    host_groups: &Value,
) -> Res<Vec<Binding>> {
    let mut matched = Vec::new();
    for b in bindings {
        if severity < b.severity_min as i128 {
            continue;
        }
        if let Some(t) = b.zabbix_triggerid.as_deref().filter(|t| !t.is_empty()) {
            if t != triggerid {
                continue;
            }
        }
        if let Some(g) = b.zabbix_host_group.as_deref().filter(|g| !g.is_empty()) {
            // Python `g not in host_groups`: element equality for a list, substring for a str,
            // key lookup for a dict, TypeError for anything else.
            let present = match host_groups {
                Value::Array(a) => a.iter().any(|x| x.as_str() == Some(g)),
                Value::String(s) => s.contains(g),
                Value::Object(m) => m.contains_key(g),
                _ => return Err(Fail::Unhandled),
            };
            if !present {
                continue;
            }
        }
        matched.push(b);
    }
    Ok(matched)
}

async fn load_enabled(s: &S) -> Res<Vec<Binding>> {
    models::enabled_bindings(&s.db).await.map_err(|e| {
        tracing::error!(target: "app.api.webhook", "binding query failed: {e}");
        Fail::Unhandled
    })
}

async fn require_module(s: &S) -> Res<()> {
    if !s.module_enabled("zabbix").await {
        return http(404, "Zabbix integration is switched off.");
    }
    Ok(())
}

/// Best-effort human name of a job template, so the Problem shows WHICH playbook ran.
async fn resolve_template_name(s: &S, template_id: &str) -> Value {
    if template_id.is_empty() {
        return json!("");
    }
    let mut req = s
        .http
        .get(format!(
            "{}/api/v1/job-templates/{template_id}",
            s.cfg.automation_service_url
        ))
        .header("X-Service-Token", s.token("automation-service"))
        .timeout(Duration::from_secs(6));
    if let Some((k, v)) = s.read_header("automation-service") {
        req = req.header(k, v);
    }
    if let Ok(resp) = req.send().await {
        if resp.status() == 200 {
            if let Ok(b) = resp.bytes().await {
                if let Ok(Value::Object(m)) = pyval::loads(&b) {
                    return m.get("name").cloned().unwrap_or_else(|| json!(""));
                }
            }
        }
    }
    json!("")
}

/// `<binding name> · <template name>`: what actually executed, for the post-back.
pub async fn playbook_label(s: &S, b: &Binding) -> String {
    let t = resolve_template_name(s, &b.job_template_id).await;
    if truthy(&t) {
        format!("{} · {}", b.name, py_str(&t))
    } else {
        b.name.clone()
    }
}

async fn resolve_affected_host_ids(s: &S, hostname: &str) -> Vec<Value> {
    if hostname.is_empty() {
        return vec![];
    }
    let mut req = s
        .http
        .get(format!("{}/api/v1/hosts", s.cfg.inventory_service_url))
        .query(&[("name", hostname)])
        .header("X-Service-Token", s.token("inventory-service"))
        .timeout(Duration::from_secs(10));
    if let Some((k, v)) = s.read_header("inventory-service") {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(resp) if resp.status() == 200 => {
            let Ok(b) = resp.bytes().await else {
                return vec![];
            };
            let Ok(Value::Array(hosts)) = pyval::loads(&b) else {
                tracing::warn!(target: "app.api.webhook", "host lookup failed for {hostname}: unexpected answer");
                return vec![];
            };
            let mut ids = Vec::new();
            for h in &hosts {
                let Value::Object(h) = h else { return vec![] };
                let is = |k: &str| h.get(k).and_then(|v| v.as_str()) == Some(hostname);
                if is("name") || is("hostname") {
                    match h.get("id") {
                        Some(id) => ids.push(id.clone()),
                        None => return vec![],
                    }
                }
            }
            ids
        }
        Ok(_) => vec![],
        Err(e) => {
            tracing::warn!(target: "app.api.webhook", "host lookup failed for {hostname}: {}", err_name(&e));
            vec![]
        }
    }
}

/// POST /api/v1/internal/job-runs on automation-service. Ok(None): the dispatch failed
/// (logged); Ok(Some(v)): the run id the answer carried.
pub async fn dispatch_run(
    s: &S,
    b: &Binding,
    target_host_ids: Vec<Value>,
    triggered_by: &str,
    extra: Map<String, Value>,
) -> Res<Option<Value>> {
    let mut run_params = b.extra_vars_map()?;
    for (k, v) in extra {
        run_params.insert(k, v);
    }
    let body = json!({
        "job_template_id": b.job_template_id,
        "triggered_by": triggered_by,
        "params": Value::Object(run_params),
        "target_host_ids": target_host_ids,
        // The binding's author/editor may not approve the run it starts (F-2).
        "accountable_user_ids": b.accountable_ids(),
    });
    let mut req = s
        .http
        .post(format!(
            "{}/api/v1/internal/job-runs",
            s.cfg.automation_service_url
        ))
        .header("X-Service-Token", s.token("automation-service"))
        .header("Content-Type", "application/json")
        .body(pyval::dumps_db(&body))
        .timeout(Duration::from_secs(30));
    if let Some((k, v)) = s.caller_header() {
        req = req.header(k, v);
    }
    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let bytes = resp.bytes().await.unwrap_or_default();
            if code != 200 && code != 202 {
                tracing::warn!(target: "app.api.webhook", "automation dispatch failed: HTTP {code}");
                return Ok(None);
            }
            match pyval::loads(&bytes) {
                Ok(Value::Object(m)) => Ok(Some(m.get("run_id").cloned().unwrap_or(Value::Null))),
                _ => {
                    tracing::warn!(target: "app.api.webhook", "automation dispatch error: unreadable answer");
                    Ok(None)
                }
            }
        }
        Err(e) => {
            tracing::warn!(target: "app.api.webhook", "automation dispatch error: {}", err_name(&e));
            Ok(None)
        }
    }
}

// ---- auto webhook -------------------------------------------------------

pub async fn zabbix_webhook(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let s = &c.s;
    require_module(s).await?;
    authenticate(c, raw).await?;
    let payload = parse_event(raw)?;
    let ev = event_fields(&payload)?;

    // Redis-backed dedup: Zabbix may re-send on problem updates.
    if !ev.event_id.is_empty() {
        let mut redis = s.redis.get().await?;
        let key = format!("zbx:dedup:{}", ev.event_id);
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut redis)
            .await
            .map_err(|_| Fail::Unhandled)?;
        if exists > 0 {
            return Ok(json_response(
                202,
                &json!({"status": "duplicate", "matched_bindings": 0}),
            ));
        }
        let _: () = redis::cmd("SETEX")
            .arg(&key)
            .arg(300)
            .arg("1")
            .query_async(&mut redis)
            .await
            .map_err(|_| Fail::Unhandled)?;
    }

    let bindings = match_bindings(
        load_enabled(s).await?,
        ev.severity,
        &ev.triggerid,
        &ev.host_groups,
    )?;
    let n = bindings.len();
    for b in bindings {
        let (s2, payload, hostname) = (s.clone(), ev.payload.clone(), ev.hostname.clone());
        tokio::spawn(async move {
            dispatch_binding(&s2, b, payload, hostname).await;
        });
    }
    Ok(json_response(
        202,
        &json!({"status": "accepted", "matched_bindings": n}),
    ))
}

async fn dispatch_binding(s: &S, b: Binding, payload: Map<String, Value>, hostname: String) {
    let mut targets = vec![];
    if b.target_scope == "affected_host" {
        targets = resolve_affected_host_ids(s, &hostname).await;
    }
    let event_id = payload.get("eventid").map_or("unknown".to_string(), py_str);
    let run_id = match dispatch_run(
        s,
        &b,
        targets,
        &format!("zabbix_event:{event_id}"),
        Map::new(),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => {
            tracing::error!(target: "app.api.webhook", "dispatch aborted");
            return;
        }
    };
    if b.post_result_to_zabbix && event_id != "unknown" {
        if let Some(run_id) = run_id.filter(truthy) {
            let playbook = playbook_label(s, &b).await;
            let s2 = s.clone();
            tokio::spawn(async move {
                post_result_to_zabbix(&s2, run_id, event_id, "▶ SeyalRun automation", &playbook)
                    .await;
            });
        }
    }
}

// ---- on-demand execute --------------------------------------------------

pub async fn zabbix_execute(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let s = &c.s;
    require_module(s).await?;
    authenticate(c, raw).await?;
    let payload = parse_event(raw)?;
    let ev = event_fields(&payload)?;
    let selector = py_strip(&ev.payload.get("binding").map_or(String::new(), py_str)).to_string();
    if ev.event_id.is_empty() {
        return http(400, "eventid required");
    }

    // Debounce accidental double-clicks (short), but allow deliberate re-runs later.
    let mut redis = s.redis.get().await?;
    let fresh: Option<String> = redis::cmd("SET")
        .arg(format!(
            "zbx:exec:{}:{}:{}",
            ev.event_id, ev.triggerid, selector
        ))
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(10)
        .query_async(&mut redis)
        .await
        .map_err(|_| Fail::Unhandled)?;
    if fresh.is_none() {
        return Ok(json_response(
            202,
            &json!({"status": "in_progress", "detail": "an execution for this problem just started"}),
        ));
    }

    let enabled = load_enabled(s).await?;
    let bindings = if !selector.is_empty() {
        // Explicit playbook chosen in Zabbix. Still pre-bound: it must be an enabled binding.
        let b: Vec<Binding> = enabled
            .into_iter()
            .filter(|b| b.id == selector || b.name == selector)
            .collect();
        if b.is_empty() {
            return http(
                404,
                format!("no_binding: '{selector}' is not an enabled trigger binding"),
            );
        }
        b
    } else {
        let b = match_bindings(enabled, ev.severity, &ev.triggerid, &ev.host_groups)?;
        if b.is_empty() {
            return http(
                404,
                "no_binding: no enabled trigger binding matches this problem",
            );
        }
        b
    };

    let targets = resolve_affected_host_ids(s, &ev.hostname).await;
    let mut run_ids: Vec<Value> = vec![];
    for b in &bindings {
        let run_id = dispatch_run(
            s,
            b,
            targets.clone(),
            &format!("zabbix_manual:{}", ev.event_id),
            Map::new(),
        )
        .await?;
        if let Some(run_id) = run_id.filter(truthy) {
            run_ids.push(run_id.clone());
            // Always post output back for an on-demand run: that is the whole point.
            let playbook = playbook_label(s, b).await;
            let (s2, eid) = (s.clone(), ev.event_id.clone());
            tokio::spawn(async move {
                post_result_to_zabbix(&s2, run_id, eid, "▶ Manual remediation", &playbook).await;
            });
        }
    }
    if run_ids.is_empty() {
        return http(502, "dispatch failed for all matched bindings");
    }
    Ok(json_response(
        202,
        &json!({
            "status": "started", "runs": run_ids.len(), "run_ids": run_ids,
            "playbooks": bindings.iter().map(|b| b.name.clone()).collect::<Vec<_>>(),
        }),
    ))
}

// ---- full-output post-back ----------------------------------------------

/// Pack output lines into chunks of at most ZBX_MSG_LIMIT characters, capped at 25 chunks.
pub fn chunk_output(lines: &[String]) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut buf_len = 0usize;
    for ln in lines {
        let mut ln: Vec<char> = ln.chars().collect();
        // A single very long line is hard-split.
        while ln.len() > ZBX_MSG_LIMIT {
            if !buf.is_empty() {
                chunks.push(std::mem::take(&mut buf));
                buf_len = 0;
            }
            chunks.push(ln[..ZBX_MSG_LIMIT].iter().collect());
            ln = ln[ZBX_MSG_LIMIT..].to_vec();
        }
        let l: String = ln.iter().collect();
        if buf_len + ln.len() + 1 > ZBX_MSG_LIMIT {
            chunks.push(std::mem::take(&mut buf));
            buf = l;
            buf_len = ln.len();
        } else if buf.is_empty() {
            buf = l;
            buf_len = ln.len();
        } else {
            buf = format!("{buf}\n{l}");
            buf_len += 1 + ln.len();
        }
        if chunks.len() >= MAX_POSTBACK_CHUNKS {
            break;
        }
    }
    if !buf.is_empty() && chunks.len() < MAX_POSTBACK_CHUNKS {
        chunks.push(buf);
    }
    chunks
}

async fn zbx_acknowledge(
    s: &S,
    base: &str,
    token: &str,
    event_id: &str,
    message: &str,
) -> Result<u16, reqwest::Error> {
    let msg: String = message.chars().take(2048).collect();
    let body = json!({"jsonrpc": "2.0", "method": "event.acknowledge",
        "params": {"eventids": [event_id], "action": 4, "message": msg}, "id": 1});
    let resp = s
        .http
        .post(format!("{}/api_jsonrpc.php", base.trim_end_matches('/')))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(pyval::dumps_db(&body))
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    Ok(resp.status().as_u16())
}

/// Wait for the run to finish, then write its COMPLETE output onto the Zabbix Problem as a
/// sequence of acknowledge messages (chunked to fit Zabbix's limit).
pub async fn post_result_to_zabbix(
    s: &S,
    run_id: Value,
    event_id: String,
    header: &str,
    playbook: &str,
) {
    let (url, token) = match s.zabbix_creds().await {
        Ok(c) => c,
        Err(_) => {
            tracing::warn!(target: "app.api.webhook", "zabbix post-back aborted: integration settings unreadable");
            return;
        }
    };
    if url.is_empty() || token.is_empty() {
        tracing::info!(target: "app.api.webhook", "zabbix post-back skipped: API URL/token not configured");
        return;
    }

    let rid = py_str(&run_id);
    let mut run = Value::Null;
    let mut finished = false;
    for _ in 0..std::cmp::max(1, s.cfg.job_exec_timeout_seconds / 2) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut req = s
            .http
            .get(format!(
                "{}/api/v1/internal/job-runs/{rid}",
                s.cfg.automation_service_url
            ))
            .header("X-Service-Token", s.token("automation-service"))
            .timeout(Duration::from_secs(10));
        if let Some((k, v)) = s.caller_header() {
            req = req.header(k, v);
        }
        if let Ok(resp) = req.send().await {
            if resp.status() == 200 {
                if let Ok(b) = resp.bytes().await {
                    if let Ok(v) = pyval::loads(&b) {
                        run = v;
                        let st = run.get("status").and_then(|x| x.as_str()).unwrap_or("");
                        if ["success", "failed", "error", "cancelled"].contains(&st) {
                            finished = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    if !finished && !truthy(&run) {
        run = json!({"status": "timeout"});
    }
    let Value::Object(run) = run else {
        tracing::warn!(target: "app.api.webhook", "zabbix post-back aborted: unexpected run document");
        return;
    };

    let status_text = run.get("status").map_or("unknown".to_string(), py_str);
    let exit_part = match run.get("exit_code") {
        None | Some(Value::Null) => String::new(),
        Some(v) => format!(" (exit {})", py_str(v)),
    };
    let output_val = run
        .get("output_lines")
        .cloned()
        .filter(truthy)
        .unwrap_or_else(|| json!([]));
    let lines: Vec<String> = match &output_val {
        Value::Array(a) => a.iter().map(py_str).collect(),
        Value::String(t) => t.chars().map(|c| c.to_string()).collect(),
        Value::Object(m) => m.keys().cloned().collect(),
        _ => {
            tracing::warn!(target: "app.api.webhook", "zabbix post-back aborted: output is not a list");
            return;
        }
    };
    let out_len = match &output_val {
        Value::String(t) => t.chars().count(),
        _ => lines.len(),
    };
    let chunks = chunk_output(&lines);
    let total = chunks.len();

    let result: Result<(), reqwest::Error> = async {
        let pb = if playbook.is_empty() {
            String::new()
        } else {
            format!("playbook: {playbook}\n")
        };
        let head = format!(
            "{header}\n{pb}run {rid}\nstatus: {status_text}{exit_part}\noutput: {out_len} line(s){}",
            if total <= MAX_POSTBACK_CHUNKS { "" } else { " — truncated" }
        );
        let code = zbx_acknowledge(s, &url, &token, &event_id, &head).await?;
        if code >= 400 {
            tracing::warn!(target: "app.api.webhook", "zabbix post-back header failed: HTTP {code}");
        }
        for (i, chunk) in chunks.iter().enumerate() {
            zbx_acknowledge(s, &url, &token, &event_id, &format!("[{}/{total}]\n{chunk}", i + 1)).await?;
            tokio::time::sleep(Duration::from_millis(300)).await; // be gentle with the Zabbix API
        }
        if out_len > 0 && total >= MAX_POSTBACK_CHUNKS {
            zbx_acknowledge(
                s,
                &url,
                &token,
                &event_id,
                &format!("… output truncated. Full log: SeyalRun job run {rid}"),
            )
            .await?;
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            tracing::info!(target: "app.api.webhook", run_id = rid.as_str(), chunks = total as u64, status = status_text.as_str(), "zabbix post-back complete")
        }
        Err(e) => {
            tracing::warn!(target: "app.api.webhook", "zabbix result posting failed: {}", err_name(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_known_vector() {
        // RFC 4231 test case 2
        assert_eq!(
            sign("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn digest_eq_rules() {
        assert_eq!(digest_eq("abc", "abc").ok(), Some(true));
        assert_eq!(digest_eq("abc", "abd").ok(), Some(false));
        assert_eq!(digest_eq("abc", "abcd").ok(), Some(false));
        assert!(digest_eq("é", "abc").is_err());
    }

    #[test]
    fn chunking_matches_python() {
        let lines: Vec<String> = vec!["a".into(), "b".into(), "x".repeat(1901), "c".into()];
        let ch = chunk_output(&lines);
        assert_eq!(ch[0], "a\nb");
        assert_eq!(ch[1].chars().count(), 1900);
        assert_eq!(ch[2], "x\nc");
        assert_eq!(ch.len(), 3);
        let many: Vec<String> = (0..200).map(|_| "y".repeat(1000)).collect();
        assert_eq!(chunk_output(&many).len(), 25);
    }

    fn b(trig: Option<&str>, group: Option<&str>, sev: i32) -> Binding {
        Binding {
            id: "i".into(),
            name: "n".into(),
            job_template_id: "t".into(),
            zabbix_triggerid: trig.map(String::from),
            zabbix_trigger_name: None,
            zabbix_host_group: group.map(String::from),
            severity_min: sev,
            target_scope: "affected_host".into(),
            post_result_to_zabbix: true,
            extra_vars: json!({}),
            enabled: true,
            created_by: None,
            editor_ids: None,
            created_at: None,
        }
    }

    #[test]
    fn binding_match_rules() {
        let bs = vec![
            b(None, None, 0),
            b(Some("7"), None, 3),
            b(None, Some("g"), 0),
        ];
        let m = |sev, t: &str, g: Value| match_bindings(bs.clone(), sev, t, &g).map(|v| v.len());
        assert_eq!(m(0, "1", json!([])).ok(), Some(1));
        assert_eq!(m(4, "7", json!(["g"])).ok(), Some(3));
        assert_eq!(m(2, "7", json!("xgx")).ok(), Some(2)); // substring in a str, as Python
        assert!(m(0, "1", json!(5)).is_err()); // TypeError -> 500
    }
}
