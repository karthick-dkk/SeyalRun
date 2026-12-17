//! Background metric collectors (collectors.py). Each returns a JSON object;
//! timestamps are epoch seconds, numbers are numbers.

use crate::state::App;
use crate::util::{self, round_to};
use serde_json::{json, Map, Value};
use sr_rbaccore::truthy;
use std::time::{Duration, Instant};

pub const CACHE_KEY_PREFIX: &str = "seyalrun:metrics:";
pub type CResult = Result<Value, String>;

fn now() -> i64 {
    util::now_secs()
}

/// GET from an internal service URL as the gateway's system identity. None on any error.
async fn svc_get(app: &App, service_url: &str, path: &str) -> Option<Value> {
    let audience = service_url
        .split(':')
        .nth(1)?
        .trim_start_matches('/')
        .to_string();
    let mut h = axum::http::HeaderMap::new();
    h.insert("x-service-token", app.mint(&audience)?.parse().ok()?);
    h.insert("x-user-id", "__system__".parse().ok()?);
    h.insert("x-user-role", "admin".parse().ok()?);
    // The real role too: services decide what a caller may READ from it (a non-admin sees only
    // its own job runs), and these are the gateway's own dashboard counts.
    h.insert("x-user-real-role", "admin".parse().ok()?);
    let signed_path = format!("/api/v1{}", path.split('?').next().unwrap_or(""));
    crate::proxy::add_gateway_identity(app, &audience, &mut h, "GET", &signed_path).ok()?;
    let r = app
        .http
        .get(format!("{service_url}/api/v1{path}"))
        .headers(h)
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .ok()?;
    if r.status().as_u16() == 200 {
        r.json::<Value>().await.ok()
    } else {
        None
    }
}

/// ISO datetime -> epoch seconds; 0 on failure (Python `fromisoformat`, naive = UTC).
pub fn ts_of(v: Option<&Value>) -> i64 {
    let Some(Value::String(s)) = v else { return 0 };
    if s.is_empty() {
        return 0;
    }
    let s = s.replace('Z', "+00:00");
    let s2 = s.replacen(' ', "T", 1);
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(&s2) {
        return d.timestamp();
    }
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
        if let Ok(d) = chrono::NaiveDateTime::parse_from_str(&s2, f) {
            return d.and_utc().timestamp();
        }
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(&s2, "%Y-%m-%d") {
        return d
            .and_hms_opt(0, 0, 0)
            .map(|d| d.and_utc().timestamp())
            .unwrap_or(0);
    }
    0
}

// ---- system ---------------------------------------------------------------

fn cpu_times() -> (i64, i64) {
    let go = || -> Option<(i64, i64)> {
        let s = std::fs::read_to_string("/proc/stat").ok()?;
        let line = s.lines().next()?;
        let vals: Vec<i64> = line
            .split_whitespace()
            .skip(1)
            .map(|x| x.parse::<i64>())
            .collect::<Result<_, _>>()
            .ok()?;
        Some((*vals.get(3)?, vals.iter().sum()))
    };
    go().unwrap_or((0, 1))
}

pub async fn collect_system() -> CResult {
    let mut r = Map::new();
    r.insert("timestamp".into(), json!(now()));
    let up = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|x| x.parse::<f64>().ok())
        })
        .map(|f| f as i64)
        .unwrap_or(-1);
    r.insert("uptime_seconds".into(), json!(up));

    let mem = (|| -> Option<Vec<(String, Value)>> {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut m = std::collections::HashMap::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() >= 2 {
                m.insert(
                    p[0].trim_end_matches(':').to_string(),
                    p[1].parse::<i64>().ok()?,
                );
            }
        }
        let total = *m.get("MemTotal").unwrap_or(&0);
        let avail = *m.get("MemAvailable").unwrap_or(&0);
        let used = total - avail;
        let rnd = |x: f64| x.round_ties_even() as i64;
        Some(vec![
            ("memory_total_mb".into(), json!(rnd(total as f64 / 1024.0))),
            ("memory_used_mb".into(), json!(rnd(used as f64 / 1024.0))),
            ("memory_free_mb".into(), json!(rnd(avail as f64 / 1024.0))),
            (
                "memory_used_pct".into(),
                if total != 0 {
                    json!(round_to(used as f64 / total as f64 * 100.0, 1))
                } else {
                    json!(0)
                },
            ),
        ])
    })();
    match mem {
        Some(v) => v.into_iter().for_each(|(k, v)| {
            r.insert(k, v);
        }),
        None => {
            for k in [
                "memory_total_mb",
                "memory_used_mb",
                "memory_free_mb",
                "memory_used_pct",
            ] {
                r.insert(k.into(), json!(-1));
            }
        }
    }

    let (idle0, total0) = cpu_times();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (idle1, total1) = cpu_times();
    let d_idle = (idle1 - idle0) as f64;
    let d_total = (total1 - total0).max(1) as f64;
    r.insert(
        "cpu_used_pct".into(),
        json!(round_to((1.0 - d_idle / d_total) * 100.0, 1)),
    );

    let disk = {
        // SAFETY: statvfs fills a zeroed struct for a NUL-terminated path.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut st) };
        (rc == 0).then(|| {
            let total = st.f_blocks as f64 * st.f_frsize as f64;
            let free = st.f_bfree as f64 * st.f_frsize as f64;
            (total, free, total - free)
        })
    };
    match disk {
        Some((total, free, used)) => {
            let gb = 1024f64.powi(3);
            r.insert("disk_total_gb".into(), json!(round_to(total / gb, 1)));
            r.insert("disk_used_gb".into(), json!(round_to(used / gb, 1)));
            r.insert("disk_free_gb".into(), json!(round_to(free / gb, 1)));
            r.insert(
                "disk_used_pct".into(),
                json!(round_to(used / total.max(1.0) * 100.0, 1)),
            );
        }
        None => {
            for k in [
                "disk_total_gb",
                "disk_used_gb",
                "disk_free_gb",
                "disk_used_pct",
            ] {
                r.insert(k.into(), json!(-1));
            }
        }
    }
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count() as i64)
        .unwrap_or(-1);
    r.insert("open_fds".into(), json!(fds));
    Ok(Value::Object(r))
}

// ---- application counters -------------------------------------------------

pub async fn collect_app(app: &App) -> CResult {
    let ts = now();
    let users = svc_get(app, &app.cfg.identity_url, "/users").await;
    let sessions = svc_get(app, &app.cfg.terminal_url, "/ssh/sessions").await;

    let (mut total, mut active_24h, mut disabled) = (-1i64, -1i64, -1i64);
    if let Some(Value::Array(u)) = &users {
        total = u.len() as i64;
        let cutoff = ts - 86400;
        active_24h = u
            .iter()
            .filter(|x| {
                matches!(x.get("last_login_at"), Some(Value::String(_)))
                    && ts_of(x.get("last_login_at")) > cutoff
            })
            .count() as i64;
        disabled = u
            .iter()
            .filter(|x| !x.get("is_active").is_none_or(truthy))
            .count() as i64;
    }
    let empty = vec![];
    let all = match &sessions {
        Some(Value::Array(a)) => a,
        _ => &empty,
    };
    let status = |s: &Value, want: &str| s.get("status").and_then(Value::as_str) == Some(want);
    Ok(json!({
        "timestamp": ts,
        "users_total": total,
        "users_active_24h": active_24h,
        "users_disabled": disabled,
        "sessions_active": all.iter().filter(|s| status(s, "active")).count(),
        "sessions_pending": all.iter().filter(|s| status(s, "pending")).count(),
        "sessions_idle_over_5m": all.iter().filter(|s| status(s, "active") && ts_of(s.get("started_at")) < ts - 300).count(),
        "executions_running": -1,
        "executions_queued": -1,
    }))
}

pub async fn collect_playbooks(app: &App) -> CResult {
    let ts = now();
    let Some(Value::Array(t)) = svc_get(app, &app.cfg.automation_url, "/job-templates").await
    else {
        return Ok(json!({"timestamp": ts, "available": false}));
    };
    let at = |x: &Value| {
        x.get("action_type")
            .and_then(Value::as_str)
            .map(String::from)
    };
    let ansible: Vec<&Value> = t
        .iter()
        .filter(|x| at(x).as_deref() == Some("ansible_playbook"))
        .collect();
    let scripts = t
        .iter()
        .filter(|x| at(x).as_deref() == Some("bash_script"))
        .count();
    let mut by: Map<String, Value> = Map::new();
    for x in &t {
        let k = at(x).unwrap_or_else(|| "unknown".into());
        let n = by.get(&k).and_then(Value::as_i64).unwrap_or(0) + 1;
        by.insert(k, json!(n));
    }
    Ok(json!({
        "timestamp": ts,
        "playbooks_total": ansible.len(),
        "playbooks_enabled": ansible.iter().filter(|x| x.get("enabled").is_some_and(truthy)).count(),
        "playbooks_quick_action": ansible.iter().filter(|x| x.get("quick_action").is_some_and(truthy)).count(),
        "scripts_total": scripts,
        "templates_total": t.len(),
        "by_action_type": by,
    }))
}

pub async fn collect_webhooks(app: &App) -> CResult {
    let ts = now();
    let Some(Value::Array(b)) =
        svc_get(app, &app.cfg.zabbix_integration_url, "/trigger-bindings").await
    else {
        return Ok(json!({"timestamp": ts, "available": false, "data": []}));
    };
    let g = |x: &Value, k: &str, d: Value| x.get(k).cloned().unwrap_or(d);
    let data: Vec<Value> = b
        .iter()
        .map(|x| {
            json!({
                "{#INTEGRATION}": g(x, "name", json!("")),
                "integration_id": g(x, "id", json!("")),
                "enabled": g(x, "enabled", json!(true)),
                "calls_total": g(x, "calls_total", json!(0)),
                "calls_success_1h": g(x, "calls_success_1h", json!(0)),
                "calls_failed_1h": g(x, "calls_failed_1h", json!(0)),
                "signature_failures_24h": g(x, "signature_failures_24h", json!(0)),
                "replay_rejects_24h": g(x, "replay_rejects_24h", json!(0)),
                "last_call_ts": ts_of(x.get("last_call_at")),
                "secret_age_days": g(x, "secret_age_days", json!(0)),
            })
        })
        .collect();
    Ok(json!({"timestamp": ts, "total": data.len(), "data": data}))
}

pub async fn collect_executions(app: &App) -> CResult {
    let ts = now();
    let Some(Value::Array(runs)) = svc_get(app, &app.cfg.automation_url, "/job-runs").await else {
        return Ok(json!({"timestamp": ts, "available": false}));
    };
    let st = |r: &Value| {
        r.get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let started = |r: &Value| ts_of(r.get("started_at"));
    let running = runs.iter().filter(|r| st(r) == "running").count();
    let queued = runs
        .iter()
        .filter(|r| matches!(st(r).as_str(), "pending" | "queued"))
        .count();
    let window =
        |secs: i64| -> Vec<&Value> { runs.iter().filter(|r| started(r) > ts - secs).collect() };
    let counts = |l: &[&Value]| {
        json!({
            "success": l.iter().filter(|r| st(r) == "success").count(),
            "failed": l.iter().filter(|r| matches!(st(r).as_str(), "failed" | "error")).count(),
            "total": l.len(),
        })
    };
    let (w5, w1, w24) = (window(300), window(3600), window(86400));
    let durations: Vec<i64> = runs
        .iter()
        .filter(|r| {
            r.get("started_at").is_some_and(truthy) && r.get("ended_at").is_some_and(truthy)
        })
        .map(|r| ts_of(r.get("ended_at")) - ts_of(r.get("started_at")))
        .filter(|d| *d > 0)
        .collect();
    let c1 = counts(&w1);
    let failed_rate = round_to(
        c1["failed"].as_f64().unwrap_or(0.0) / c1["total"].as_f64().unwrap_or(0.0).max(1.0) * 100.0,
        1,
    );
    Ok(json!({
        "timestamp": ts,
        "executions_running": running,
        "executions_queued": queued,
        "window_5m": counts(&w5),
        "window_1h": c1,
        "window_24h": counts(&w24),
        "avg_duration_seconds": if durations.is_empty() { json!(0) } else { json!(round_to(durations.iter().sum::<i64>() as f64 / durations.len() as f64, 1)) },
        "failed_rate_1h_pct": failed_rate,
    }))
}

const KNOWN_HK_JOBS: [&str; 5] = [
    "kill_inactive_sessions",
    "expire_stale_tokens",
    "purge_old_recordings",
    "purge_audit_logs",
    "rotate_zabbix_cache",
];

pub async fn collect_housekeeping(app: &App) -> CResult {
    let ts = now();
    let mut data = Vec::new();
    for job in KNOWN_HK_JOBS {
        let raw = app
            .redis_get(&format!("seyalrun:hk:{job}"))
            .await
            .map_err(|_| "redis unavailable".to_string())?;
        let entry: Value = raw
            .filter(|r| !r.is_empty())
            .and_then(|r| serde_json::from_str(&r).ok())
            .unwrap_or_else(|| json!({}));
        let g = |k: &str, d: Value| entry.get(k).cloned().unwrap_or(d);
        data.push(json!({
            "{#JOB}": job,
            "enabled": g("enabled", json!(true)),
            "last_run_ts": g("last_run_ts", json!(0)),
            "last_status": g("last_status", json!("unknown")),
            "last_duration_ms": g("last_duration_ms", json!(0)),
            "last_affected": g("last_affected", json!(0)),
            "consecutive_failures": g("consecutive_failures", json!(0)),
        }));
    }
    Ok(json!({"timestamp": ts, "data": data}))
}

pub async fn collect_integrations(app: &App) -> CResult {
    let ts = now();
    let c = &app.cfg;
    let targets = [
        ("identity-service", &c.identity_url, "internal"),
        ("inventory-service", &c.inventory_url, "internal"),
        ("terminal-service", &c.terminal_url, "internal"),
        ("automation-service", &c.automation_url, "optional"),
        ("zabbix-integration", &c.zabbix_integration_url, "optional"),
    ];
    let mut data = Vec::new();
    for (name, url, kind) in targets {
        let t0 = Instant::now();
        let r = app
            .http
            .get(format!("{url}/health"))
            .timeout(Duration::from_secs(3))
            .send()
            .await;
        let (reachable, latency) = match r {
            Ok(r) => (
                r.status().as_u16() == 200,
                (t0.elapsed().as_secs_f64() * 1000.0).round_ties_even() as i64,
            ),
            Err(_) => (false, -1),
        };
        data.push(json!({
            "{#INTEGRATION_NAME}": name, "type": kind, "reachable": reachable,
            "latency_ms": latency, "last_check_ts": ts,
        }));
    }
    Ok(json!({"timestamp": ts, "data": data}))
}

pub async fn collect_queue(app: &App) -> CResult {
    let ts = now();
    let mut data = Vec::new();
    for q in [
        "celery",
        "seyalrun.jobs",
        "seyalrun.housekeeping",
        "seyalrun.webhooks",
    ] {
        let depth = app.redis.query::<i64>(redis::cmd("LLEN").arg(q)).await;
        if let Ok(d) = depth {
            data.push(json!({"{#QUEUE}": q, "pending": d, "active": 0, "failed": 0}));
        }
    }
    Ok(json!({"timestamp": ts, "data": data}))
}

pub async fn collect_audit(app: &App) -> CResult {
    let ts = now();
    let Some(Value::Array(logs)) =
        svc_get(app, &app.cfg.identity_url, "/audit/logs?limit=500").await
    else {
        return Ok(json!({"timestamp": ts, "available": false}));
    };
    let when = |e: &Value| {
        let v = e
            .get("created_at")
            .filter(|v| truthy(v))
            .or_else(|| e.get("timestamp"));
        ts_of(v)
    };
    let action = |e: &Value| {
        e.get("action")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string()
    };
    let l1: Vec<&Value> = logs.iter().filter(|e| when(e) > ts - 3600).collect();
    let l24: Vec<&Value> = logs.iter().filter(|e| when(e) > ts - 86400).collect();
    let by = |l: &[&Value]| {
        let mut m: Map<String, Value> = Map::new();
        for e in l {
            let k = action(e);
            let n = m.get(&k).and_then(Value::as_i64).unwrap_or(0) + 1;
            m.insert(k, json!(n));
        }
        Value::Object(m)
    };
    let errs = |l: &[&Value]| {
        l.iter()
            .filter(|e| {
                let a = e
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase();
                a.contains("fail") || a.contains("error")
            })
            .count()
    };
    Ok(json!({
        "timestamp": ts,
        "events_1h": l1.len(),
        "events_24h": l24.len(),
        "by_action_1h": by(&l1),
        "by_action_24h": by(&l24),
        "error_events_1h": errs(&l1),
        "error_events_24h": errs(&l24),
    }))
}

pub const SECTIONS: [&str; 9] = [
    "system",
    "app",
    "playbooks",
    "webhooks",
    "executions",
    "housekeeping",
    "integrations",
    "queue",
    "audit",
];

pub async fn collect_all(app: &App) -> Value {
    let (a, b, c, d, e, f, g, h, i) = tokio::join!(
        collect_system(),
        collect_app(app),
        collect_playbooks(app),
        collect_webhooks(app),
        collect_executions(app),
        collect_housekeeping(app),
        collect_integrations(app),
        collect_queue(app),
        collect_audit(app),
    );
    let mut bundle = Map::new();
    bundle.insert("timestamp".into(), json!(now()));
    for (k, r) in SECTIONS.iter().zip([a, b, c, d, e, f, g, h, i]) {
        bundle.insert(
            (*k).to_string(),
            match r {
                Ok(v) => v,
                Err(m) => json!({"error": m}),
            },
        );
    }
    Value::Object(bundle)
}

/// Runs forever: refreshes every metric cache so endpoints hit the cache.
pub async fn background_metric_refresh(app: std::sync::Arc<App>) {
    let interval = Duration::from_secs(app.cfg.metrics_refresh_interval_seconds);
    tracing::info!(
        "metric background refresh started (interval={}s)",
        interval.as_secs()
    );
    loop {
        tokio::time::sleep(interval).await;
        let bundle = collect_all(&app).await;
        let mut ok = app
            .redis_setex(&format!("{CACHE_KEY_PREFIX}all"), 60, &bundle.to_string())
            .await
            .is_ok();
        for s in SECTIONS {
            if let Some(v) = bundle.get(s) {
                ok &= app
                    .redis_setex(&format!("{CACHE_KEY_PREFIX}{s}"), 60, &v.to_string())
                    .await
                    .is_ok();
            }
        }
        if !ok {
            tracing::warn!("metric refresh error: redis write failed");
        }
    }
}
