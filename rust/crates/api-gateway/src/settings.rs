//! Live-reloaded platform settings, MCP settings and module switches
//! (platform_settings.py). Every accessor falls back to the static environment
//! value; MCP settings fail CLOSED when they have never been loaded.

use crate::state::App;
use crate::util::py_int;
use serde_json::Value;
use std::time::{Duration, Instant};

const CACHE: Duration = Duration::from_secs(5);

pub async fn refresh(app: &App) {
    let Some(token) = app.mint("identity-service") else {
        return;
    };
    let get = |path: &str| {
        app.http
            .get(format!(
                "{}/api/v1/internal/settings/{path}",
                app.cfg.identity_url
            ))
            .header("X-Service-Token", token.clone())
            .timeout(Duration::from_secs(4))
            .send()
    };
    match get("platform").await {
        Ok(r) if r.status().as_u16() == 200 => {
            if let Ok(v) = r.json::<Value>().await {
                if let Ok(mut g) = app.platform.write() {
                    *g = if v.is_object() {
                        v
                    } else {
                        Value::Object(Default::default())
                    };
                }
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("platform settings refresh failed: {e}"),
    }
    match get("zabbix-module").await {
        Ok(r) if r.status().as_u16() == 200 => {
            if let Ok(v) = r.json::<Value>().await {
                if let Ok(mut g) = app.zabbix_module.write() {
                    *g = if v.is_object() {
                        v
                    } else {
                        Value::Object(Default::default())
                    };
                }
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("zabbix-module settings refresh failed: {e}"),
    }
}

/// `int(_platform.get(key) or default)`
fn platform_int(app: &App, key: &str, default: i64) -> i64 {
    let g = app.platform.read();
    let Ok(g) = g else { return default };
    match g.get(key) {
        Some(v) if sr_rbaccore::truthy(v) => py_int(v).unwrap_or(default),
        _ => default,
    }
}

pub fn rate_limit_requests(app: &App) -> i64 {
    platform_int(app, "rate_limit_requests", app.cfg.rate_limit_requests)
}
pub fn rate_limit_window_seconds(app: &App) -> i64 {
    platform_int(
        app,
        "rate_limit_window_seconds",
        app.cfg.rate_limit_window_seconds,
    )
}
pub fn session_idle_minutes(app: &App) -> i64 {
    platform_int(app, "session_idle_minutes", app.cfg.session_idle_minutes)
}
pub fn session_absolute_hours(app: &App) -> i64 {
    platform_int(
        app,
        "session_absolute_hours",
        app.cfg.session_absolute_hours,
    )
}
pub fn default_timezone(app: &App) -> String {
    let g = app.platform.read();
    match g.ok().and_then(|g| g.get("default_timezone").cloned()) {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => "Asia/Kolkata".to_string(),
    }
}
pub fn zabbix_module_enabled(app: &App) -> bool {
    app.zabbix_module
        .read()
        .ok()
        .and_then(|g| g.get("enabled").map(sr_rbaccore::truthy))
        .unwrap_or(false)
}
pub fn zabbix_module_trusted_ips(app: &App) -> Vec<String> {
    app.zabbix_module
        .read()
        .ok()
        .map(|g| crate::util::str_list(g.get("trusted_ips")))
        .unwrap_or_default()
}
pub fn zabbix_module_elevated_rate_limit(app: &App) -> i64 {
    let default = app.cfg.rate_limit_requests * 10;
    let g = app.zabbix_module.read();
    let Ok(g) = g else { return default };
    match g.get("elevated_rate_limit") {
        Some(v) if sr_rbaccore::truthy(v) => py_int(v).unwrap_or(default),
        _ => default,
    }
}

// ---- module switches ---------------------------------------------------------

async fn fetch_modules(app: &App, cache: &mut crate::state::ModCache) {
    let Some(token) = app.mint("identity-service") else {
        return;
    };
    let r = app
        .http
        .get(format!("{}/api/v1/internal/modules", app.cfg.identity_url))
        .header("X-Service-Token", token)
        .timeout(Duration::from_secs(3))
        .send()
        .await;
    match r {
        Ok(r) if r.status().as_u16() == 200 => match r.json::<Value>().await {
            Ok(v) => {
                let disabled = match v.get("disabled") {
                    Some(Value::Array(a)) => Value::Array(a.clone()),
                    _ => Value::Array(vec![]),
                };
                cache.value = serde_json::json!({ "disabled": disabled });
            }
            Err(e) => tracing::warn!("module state refresh failed, keeping last known: {e}"),
        },
        Ok(r) => tracing::warn!(
            "module state refresh: identity-service returned {}",
            r.status().as_u16()
        ),
        Err(e) => tracing::warn!("module state refresh failed, keeping last known: {e}"),
    }
}

/// Last known state; empty (every module on) until identity-service has answered once.
pub async fn modules_state(app: &App) -> Value {
    let mut g = app.modules.lock().await;
    let fresh = g.at.is_some_and(|t| t.elapsed() < CACHE);
    if !fresh {
        fetch_modules(app, &mut g).await;
        g.at = Some(Instant::now());
    }
    g.value.clone()
}

pub async fn invalidate_modules(app: &App) {
    app.modules.lock().await.at = None;
}

/// The 404 body for a call into a module that is off, else None.
/// Err = Python would raise (a malformed state document): the caller answers 500.
pub async fn module_refusal(app: &App, path: &str) -> Result<Option<Value>, ()> {
    if sr_modules::module_for(path).is_none() {
        return Ok(None);
    }
    let state = modules_state(app).await;
    sr_modules::refusal(&state, path).map_err(|_| ())
}

// ---- MCP settings ------------------------------------------------------------

async fn fetch_mcp(app: &App, cache: &mut crate::state::McpCache) {
    let Some(token) = app.mint("identity-service") else {
        return;
    };
    let r = app
        .http
        .get(format!(
            "{}/api/v1/internal/settings/mcp",
            app.cfg.identity_url
        ))
        .header("X-Service-Token", token)
        .timeout(Duration::from_secs(3))
        .send()
        .await;
    match r {
        Ok(r) if r.status().as_u16() == 200 => match r.json::<Value>().await {
            Ok(v) => cache.value = Some(sr_mcpsettings::normalize(&v)),
            Err(e) => tracing::warn!("mcp settings refresh failed, keeping last known: {e}"),
        },
        Ok(r) => tracing::warn!(
            "mcp settings refresh: identity-service returned {}",
            r.status().as_u16()
        ),
        Err(e) => tracing::warn!("mcp settings refresh failed, keeping last known: {e}"),
    }
}

/// Current MCP settings, or None when they have never been loaded (callers fail
/// closed). The mcp module being switched off forces `enabled` to false on EVERY
/// call (the Python fast path skipped that overlay for up to 5 s: fixed here).
pub async fn mcp_settings(app: &App) -> Option<Value> {
    let mut value = {
        let mut g = app.mcp.lock().await;
        let fresh = g.at.is_some_and(|t| t.elapsed() < CACHE) && g.value.is_some();
        if !fresh {
            fetch_mcp(app, &mut g).await;
            g.at = Some(Instant::now());
        }
        g.value.clone()?
    };
    let state = modules_state(app).await;
    // A malformed state document fails closed: MCP off.
    let on = sr_modules::is_enabled(&state, "mcp").unwrap_or(false);
    if !on {
        if let Some(o) = value.as_object_mut() {
            o.insert("enabled".into(), Value::Bool(false));
        }
    }
    Some(value)
}

pub async fn invalidate_mcp_settings(app: &App) {
    app.mcp.lock().await.at = None;
}
