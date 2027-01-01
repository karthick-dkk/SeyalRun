//! The gateway's own endpoints and the catch-all (main.py).

use crate::auth::{self, AuthErr, SESSION_COOKIE_NAME, SESSION_PREFIX, USER_SESSION_PREFIX};
use crate::proxy::{self, ProxyIn};
use crate::state::{App, Identity};
use crate::util::{self, header_first, json_response, Fail};
use crate::{mcp, rbac, settings};
use axum::{
    http::{header, HeaderMap, HeaderValue, Method},
    response::Response,
};
use bytes::Bytes;
use serde_json::{json, Map, Value};
use std::{sync::Arc, time::Duration};

pub struct Ctx {
    pub app: Arc<App>,
    pub method: Method,
    pub headers: HeaderMap,
    pub query: Vec<(String, String)>,
    pub peer_ip: String,
}

impl Ctx {
    fn authorization(&self) -> Option<String> {
        header_first(&self.headers, "authorization")
    }
    pub async fn identity(&self) -> Result<Identity, Fail> {
        auth::resolve_identity(&self.app, self.authorization().as_deref())
            .await
            .map_err(AuthErr::into_fail)
    }
}

/// Maps a decision/failure that Python raises as HTTPException.
fn rbac_err<T>(r: Result<T, ()>) -> Result<T, Fail> {
    r.map_err(|_| Fail::Internal)
}

// ---- rate limiting -------------------------------------------------------------

/// Redis sliding window per key. True = within the limit; fails OPEN when Redis
/// is unreachable (as Python does).
pub async fn check_rate_limit(app: &App, key: &str, limit: i64, window: i64) -> bool {
    let now = util::now_f64();
    let rk = format!("ratelimit:{key}");
    let mut pipe = redis::pipe();
    pipe.atomic()
        .cmd("ZREMRANGEBYSCORE")
        .arg(&rk)
        .arg(0)
        .arg(now - window as f64)
        .ignore()
        .cmd("ZADD")
        .arg(&rk)
        .arg(now)
        .arg(format!("{now:.6}"))
        .ignore()
        .cmd("ZCARD")
        .arg(&rk)
        .cmd("EXPIRE")
        .arg(&rk)
        .arg(window)
        .ignore();
    match app.redis.query_pipe::<(i64,)>(&pipe).await {
        Ok((count,)) => count <= limit,
        Err(()) => {
            tracing::warn!("rate limiter: redis unavailable, failing open");
            true
        }
    }
}

// ---- MCP ----------------------------------------------------------------------

fn spawn_audit(app: Arc<App>, entry: Value) {
    tokio::spawn(async move {
        let Some(tok) = app.mint("identity-service") else {
            return;
        };
        let r = app
            .http
            .post(format!("{}/api/v1/internal/audit", app.cfg.identity_url))
            .header("X-Service-Token", tok)
            .header("content-type", "application/json")
            .body(entry.to_string())
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .and_then(|r| r.error_for_status());
        if let Err(e) = r {
            tracing::error!(
                action = entry["action"].as_str().unwrap_or(""),
                tool = entry["resource_id"].as_str().unwrap_or(""),
                "MCP tool-call audit forward failed: {}",
                e.without_url()
            );
        }
    });
}

/// One audit row per MCP tool call (PAT callers only), written off the request path.
fn audit_mcp_call(
    ctx: &Ctx,
    id: Option<&Identity>,
    tool: Option<&str>,
    path: &str,
    status: u16,
    reason: Option<&str>,
) {
    let (Some(tool), Some(id)) = (tool, id) else {
        return;
    };
    if !id.is_pat {
        return;
    }
    let entry = mcp::audit_entry(
        id,
        tool,
        ctx.method.as_str(),
        path,
        status,
        reason,
        &ctx.peer_ip,
    );
    spawn_audit(ctx.app.clone(), entry);
}

/// MCP-tagged PAT request: MCP switches + per-token rate limit.
async fn enforce_mcp_call(ctx: &Ctx, id: &Identity, tool: Option<&str>) -> Result<(), Fail> {
    if tool.is_none() || !id.is_pat {
        return Ok(());
    }
    let s = settings::mcp_settings(&ctx.app).await;
    let norm =
        mcp::check_switches(ctx.method.as_str(), s.as_ref()).map_err(|(c, m)| Fail::http(c, m))?;
    let cpm = norm["calls_per_minute"].as_i64().unwrap_or(60);
    if !check_rate_limit(&ctx.app, &mcp::rate_key(id), cpm, mcp::RATE_WINDOW_SECONDS).await {
        return Err(Fail::http(
            429,
            format!("MCP rate limit exceeded: {cpm} calls per minute per token"),
        ));
    }
    Ok(())
}

// ---- simple endpoints -----------------------------------------------------------

pub async fn health_checks(app: &App) -> serde_json::Map<String, Value> {
    let mut checks = Map::new();
    let c = &app.cfg;
    for (name, url) in [
        ("identity_service", &c.identity_url),
        ("inventory_service", &c.inventory_url),
        ("terminal_service", &c.terminal_url),
        ("recording_service", &c.recording_url),
    ] {
        let ok = match app
            .http
            .get(format!("{url}/health"))
            .timeout(Duration::from_secs(3))
            .send()
            .await
        {
            Ok(r) => r.status().as_u16() == 200,
            Err(_) => false,
        };
        checks.insert(name.into(), json!(ok));
    }
    checks.insert("redis".into(), json!(app.redis_ping().await.is_ok()));
    let mut out = Map::new();
    let all = checks.values().all(|v| v == &Value::Bool(true));
    out.insert("status".into(), json!(if all { "ok" } else { "degraded" }));
    out.insert("service".into(), json!(app.cfg.service_name));
    out.extend(checks);
    out
}

pub async fn health(app: &App) -> Response {
    json_response(200, &Value::Object(health_checks(app).await))
}
pub async fn health_v1(app: &App) -> Response {
    let r = health_checks(app).await;
    json_response(200, &json!({"status": r["status"]}))
}

pub fn metrics(app: &App) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let uptime = util::round_to(util::now_f64() - app.started_wall, 2);
    json_response(
        200,
        &json!({
            "requests_total": app.requests.load(Relaxed),
            "errors_total": app.errors.load(Relaxed),
            "uptime_seconds": uptime,
            "upstreams": app.obs_snapshot(),
        }),
    )
}

pub async fn mcp_policy(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    state_gates(&id, "mcp/policy")?;
    let Some(current) = settings::mcp_settings(&ctx.app).await else {
        return Err(Fail::http(503, "MCP settings are temporarily unavailable"));
    };
    let state = settings::modules_state(&ctx.app).await;
    let disabled = sr_modules::disabled_keys(&state).map_err(|_| Fail::Internal)?;
    let mut sorted = disabled;
    sorted.sort();
    let mut out = sr_mcpsettings::public_policy(&current);
    if let Some(o) = out.as_object_mut() {
        o.insert("disabled_modules".into(), json!(sorted));
    }
    Ok(json_response(200, &out))
}

pub async fn auth_nav(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    let roles = id.effective_roles();
    let mut perms = rbac_err(rbac::nav_permissions(&ctx.app, &roles))?;
    let state = settings::modules_state(&ctx.app).await;
    let flags = sr_modules::nav_flags(&state).map_err(|_| Fail::Internal)?;
    if let Value::Object(f) = flags {
        perms.extend(f);
    }
    Ok(json_response(200, &Value::Object(perms)))
}

pub async fn auth_prefs(ctx: &Ctx) -> Result<Response, Fail> {
    ctx.identity().await?;
    Ok(json_response(
        200,
        &json!({"timezone": settings::default_timezone(&ctx.app)}),
    ))
}

pub async fn auth_session(ctx: &Ctx) -> Result<Response, Fail> {
    let authorization = ctx.authorization();
    let cookie_token = util::cookie_value(&ctx.headers, SESSION_COOKIE_NAME);
    let id = auth::resolve_identity_from_bearer_or_cookie(
        &ctx.app,
        authorization.as_deref(),
        cookie_token.as_deref(),
    )
    .await
    .map_err(AuthErr::into_fail)?;
    // The MCP `whoami` tool lands here: same switches, limit and audit row.
    let tool = mcp::tool_from_headers(&ctx.headers);
    if let Err(f) = enforce_mcp_call(ctx, &id, tool.as_deref()).await {
        if let Fail::Http { status, detail, .. } = &f {
            audit_mcp_call(
                ctx,
                Some(&id),
                tool.as_deref(),
                "auth/session",
                *status,
                Some(detail),
            );
        }
        return Err(f);
    }
    audit_mcp_call(ctx, Some(&id), tool.as_deref(), "auth/session", 200, None);
    let roles = id.effective_roles();
    let mut out = json!({
        "id": id.user_id,
        "username": id.username,
        "role_name": id.role,
        "roles": roles,
        "scopes": id.scopes,
        "is_pat": id.is_pat,
        "must_change_password": id.pwc,
        "mfa_pending": id.mfa_pending,
        "mfa_setup_required": id.mfa_setup_required,
        "kiosk": id.kiosk_host_id.as_deref().is_some_and(|k| !k.is_empty()),
        "kiosk_host_id": id.kiosk_host_id,
    });
    if authorization.as_deref().is_none_or(str::is_empty) {
        if let Some(c) = cookie_token.filter(|c| !c.is_empty()) {
            out["access_token"] = json!(c);
        }
    }
    Ok(json_response(200, &out))
}

/// `Set-Cookie` that clears the bootstrap cookie (Starlette `delete_cookie`; its
/// `expires=0` renders as the current time).
fn delete_cookie() -> HeaderValue {
    let when = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
    HeaderValue::from_str(&format!(
        "sr_session=\"\"; expires={when}; Max-Age=0; Path=/; SameSite=lax"
    ))
    .unwrap_or_else(|_| {
        HeaderValue::from_static("sr_session=\"\"; Max-Age=0; Path=/; SameSite=lax")
    })
}

/// A 204 as FastAPI sends it: no body, but the route's JSON content type.
fn no_content() -> Response {
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = axum::http::StatusCode::NO_CONTENT;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

pub async fn auth_logout(ctx: &Ctx) -> Result<Response, Fail> {
    let app = &ctx.app;
    let authorization = ctx.authorization().unwrap_or_default();
    if let Some(rest) = authorization.strip_prefix("Bearer ") {
        let token = util::py_strip(rest);
        if !token.is_empty() && !token.starts_with("sr_") {
            let raw = app
                .redis_get(&format!("{SESSION_PREFIX}{token}"))
                .await
                .map_err(|_| Fail::Internal)?;
            if let Some(raw) = raw.filter(|r| !r.is_empty()) {
                let user_id = serde_json::from_str::<Value>(&raw)
                    .ok()
                    .and_then(|v| v.get("user_id").cloned())
                    .and_then(|v| v.as_str().map(String::from))
                    .filter(|u| !u.is_empty());
                if let Some(uid) = user_id {
                    let pk = format!("{USER_SESSION_PREFIX}{uid}");
                    let cur = app.redis_get(&pk).await.map_err(|_| Fail::Internal)?;
                    // only if it still points at the session being logged out
                    if cur.as_deref() == Some(token) {
                        app.redis_del(&pk).await.map_err(|_| Fail::Internal)?;
                    }
                }
            }
            app.redis_del(&format!("{SESSION_PREFIX}{token}"))
                .await
                .map_err(|_| Fail::Internal)?;
        }
    }
    let mut r = no_content();
    r.headers_mut().append(header::SET_COOKIE, delete_cookie());
    Ok(r)
}

pub async fn auth_touch(ctx: &Ctx) -> Result<Response, Fail> {
    ctx.identity().await?;
    Ok(no_content())
}

async fn integration_settings(app: &App) -> (String, String, String) {
    let (mut console, mut api, mut token) = (String::new(), String::new(), String::new());
    if let Some(tok) = app.mint("identity-service") {
        let mut req = app
            .http
            .get(format!(
                "{}/api/v1/internal/settings/integration",
                app.cfg.identity_url
            ))
            .header("X-Service-Token", tok)
            .timeout(Duration::from_secs(4));
        if let Ok(Some((k, v))) = sr_servicetoken::reader::read_header(
            "api-gateway",
            "identity-service",
            &app.cfg.gateway_signing_key,
            None,
        ) {
            req = req.header(k, v);
        }
        let r = req.send().await;
        if let Ok(r) = r {
            if r.status().as_u16() == 200 {
                if let Ok(d) = r.json::<Value>().await {
                    let g = |k: &str| {
                        d.get(k)
                            .and_then(Value::as_str)
                            .map(|s| util::py_strip(s).to_string())
                            .unwrap_or_default()
                    };
                    console = g("zabbix_console_url");
                    api = g("zabbix_api_url");
                    token = g("zabbix_api_token");
                }
            }
        }
    }
    let pick = |db: String, env: &str| {
        if db.is_empty() {
            util::py_strip(env).to_string()
        } else {
            db
        }
    };
    (
        pick(console, &app.cfg.zabbix_console_url),
        pick(api, &app.cfg.zabbix_api_url),
        token,
    )
}

pub async fn integration_info(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    state_gates(&id, "integration/info")?;
    let (mut console, api_url, api_token) = integration_settings(&ctx.app).await;
    if !console.starts_with("http") {
        console.clear();
    }
    let url = if !console.is_empty() {
        &console
    } else {
        &api_url
    };
    let url = url.trim_end_matches('/').to_string();
    let (mut reachable, mut version) = (false, String::new());
    let mut token_valid: Option<bool> = None;
    if !api_url.is_empty() {
        let api = format!("{}/api_jsonrpc.php", api_url.trim_end_matches('/'));
        let probe = async {
            let c = &ctx.app.http;
            let r = c
                .post(&api)
                .timeout(Duration::from_secs(4))
                .json(&json!({"jsonrpc": "2.0", "method": "apiinfo.version", "params": {}, "id": 1}))
                .send()
                .await
                .ok()?;
            let v: Value = r.json().await.ok()?;
            let ver = match v.get("result") {
                Some(Value::String(s)) => s.clone(),
                Some(other) if sr_rbaccore::truthy(&v) => other.to_string(),
                _ => String::new(),
            };
            let mut tv = None;
            if !ver.is_empty() && !api_token.is_empty() {
                let r2 = c
                    .post(&api)
                    .timeout(Duration::from_secs(4))
                    .header("Authorization", format!("Bearer {api_token}"))
                    .json(&json!({"jsonrpc": "2.0", "method": "host.get", "params": {"countOutput": true}, "id": 1}))
                    .send()
                    .await
                    .ok()?;
                let v2: Value = r2.json().await.ok()?;
                tv = Some(v2.get("error").is_none());
            }
            Some((ver, tv))
        }
        .await;
        if let Some((ver, tv)) = probe {
            reachable = !ver.is_empty();
            version = ver;
            token_valid = tv;
        }
    }
    Ok(json_response(
        200,
        &json!({
            "zabbix_url": url, "api_url": api_url, "configured": !api_url.is_empty(),
            "reachable": reachable, "version": version,
            "token_configured": !api_token.is_empty(), "token_valid": token_valid,
        }),
    ))
}

const AXES: [(&str, &str, bool, &str); 8] = [
    ("idp", "Identity providers", true, ""),
    ("executors", "Automation executors", true, ""),
    ("triggers", "Trigger sources", true, ""),
    ("brokers", "Session brokers", true, ""),
    ("command_filters", "Command-filter matchers", true, ""),
    ("scanners", "Vulnerability scanners", true, ""),
    ("credentials", "Credential kinds", false,
     "Disabling a credential kind would orphan every stored credential of that kind."),
    ("kms", "Key providers", false,
     "The key provider unwraps the vault key — disabling it makes every stored credential unreadable."),
];

pub async fn integrations_plugins(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    state_gates(&id, "integrations/plugins")?;
    let roles = id.effective_roles();
    if !rbac_err(rbac::is_authorized(&ctx.app, &roles, "GET", "integrations"))? {
        return Err(Fail::http(403, "forbidden: superadmin only"));
    }
    let app = &ctx.app;
    let mut plugins: Vec<Value> = Vec::new();
    let mut unreachable: Vec<&str> = Vec::new();
    let c = &app.cfg;
    for (base, audience) in [
        (&c.identity_url, "identity-service"),
        (&c.inventory_url, "inventory-service"),
        (&c.terminal_url, "terminal-service"),
        (&c.automation_url, "automation-service"),
        (&c.zabbix_integration_url, "zabbix-integration-service"),
        (&c.posture_url, "posture-service"),
    ] {
        if base.is_empty() {
            unreachable.push(audience);
            continue;
        }
        let r = async {
            let tok = app.mint(audience)?;
            let r = app
                .http
                .get(format!("{base}/api/v1/internal/plugins"))
                .header("X-Service-Token", tok)
                .timeout(Duration::from_secs(4))
                .send()
                .await
                .ok()?;
            if r.status().as_u16() != 200 {
                return None;
            }
            r.json::<Value>().await.ok()
        }
        .await;
        match r {
            Some(v) => {
                if let Some(Value::Array(a)) = v.get("plugins").filter(|p| sr_rbaccore::truthy(p)) {
                    plugins.extend(a.iter().cloned());
                }
            }
            None => unreachable.push(audience),
        }
    }
    let mut disabled = Value::Object(Map::new());
    if let Some(tok) = app.mint("identity-service") {
        if let Ok(r) = app
            .http
            .get(format!(
                "{}/api/v1/internal/integration-state",
                c.identity_url
            ))
            .header("X-Service-Token", tok)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            if r.status().as_u16() == 200 {
                if let Ok(b) = r.json::<Value>().await {
                    if let Some(d) = b.get("disabled").filter(|d| sr_rbaccore::truthy(d)) {
                        disabled = d.clone();
                    }
                }
            }
        }
    }
    for p in plugins.iter_mut() {
        let name = p
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Fail::Internal)?
            .to_string();
        let axis = p
            .get("axis")
            .and_then(Value::as_str)
            .ok_or(Fail::Internal)?
            .to_string();
        let off = util::str_list(disabled.get(&axis));
        if let Some(o) = p.as_object_mut() {
            o.insert("enabled".into(), json!(!off.contains(&name)));
        }
    }
    let axes: Map<String, Value> = AXES
        .iter()
        .map(|(k, label, tog, why)| {
            (
                (*k).to_string(),
                json!({"label": label, "togglable": tog, "locked_reason": why}),
            )
        })
        .collect();
    Ok(json_response(
        200,
        &json!({"plugins": plugins, "axes": axes, "unreachable": unreachable}),
    ))
}

pub async fn admin_attest(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    state_gates(&id, "admin/attest")?;
    if !id.effective_roles().iter().any(|r| r == "superadmin") {
        return Err(Fail::http(403, "superadmin required"));
    }
    let app = &ctx.app;
    let mut checks: Vec<Value> = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"check": name, "pass": ok, "detail": detail}));
    };
    add(
        "tls_in_use",
        header_first(&ctx.headers, "x-forwarded-proto").as_deref() == Some("https"),
        "edge-proxy terminates TLS".into(),
    );
    add(
        "gateway_secrets_set",
        !app.cfg.service_jwt_secret.is_empty(),
        "SERVICE_JWT_SECRET configured".into(),
    );
    match app
        .http
        .get(format!("{}/api/v1/metrics/dashboard", app.cfg.metrics_url))
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        Ok(r) => {
            let s = r.status().as_u16();
            add(
                "metrics_token_enforced",
                s == 401,
                format!("dashboard without service token -> {s} (want 401)"),
            );
        }
        Err(e) => add(
            "metrics_token_enforced",
            false,
            format!("probe failed: {}", e.without_url()),
        ),
    }
    match app
        .http
        .post(format!(
            "{}/api/v1/webhook/zabbix",
            app.cfg.zabbix_integration_url
        ))
        .body("{}")
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        Ok(r) => {
            let s = r.status().as_u16();
            add(
                "webhook_hmac_enforced",
                s == 401 || s == 403,
                format!("unsigned webhook -> {s} (want 401)"),
            );
        }
        Err(e) => add(
            "webhook_hmac_enforced",
            false,
            format!("probe failed: {}", e.without_url()),
        ),
    }
    let attested = checks.iter().all(|c| c["pass"] == Value::Bool(true));
    Ok(json_response(
        200,
        &json!({"attested": attested, "checks": checks, "ts": util::now_f64()}),
    ))
}

fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        if e.is_connect() {
            "ConnectTimeout"
        } else {
            "ReadTimeout"
        }
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RemoteProtocolError"
    }
}

pub async fn admin_health(ctx: &Ctx) -> Result<Response, Fail> {
    let id = ctx.identity().await?;
    state_gates(&id, "admin/health")?;
    let app = &ctx.app;
    let c = &app.cfg;
    let targets: Vec<(&str, Option<String>)> = vec![
        ("api-gateway", None),
        (
            "identity-service",
            Some(format!("{}/health", c.identity_url)),
        ),
        (
            "inventory-service",
            Some(format!("{}/health", c.inventory_url)),
        ),
        (
            "terminal-service",
            Some(format!("{}/health", c.terminal_url)),
        ),
        (
            "recording-service",
            Some(format!("{}/health", c.recording_url)),
        ),
        (
            "automation-service",
            Some(format!("{}/health", c.automation_url)),
        ),
        (
            "zabbix-integration-service",
            Some(format!("{}/health", c.zabbix_integration_url)),
        ),
        ("metrics-service", Some(format!("{}/health", c.metrics_url))),
        ("posture-service", Some(format!("{}/health", c.posture_url))),
    ];
    let probes = targets.into_iter().map(|(name, url)| async move {
        let Some(url) = url else {
            return json!({"service": name, "status": "ok", "http": 200, "latency_ms": 0, "detail": "gateway"});
        };
        let t = std::time::Instant::now();
        let lat = || (t.elapsed().as_secs_f64() * 1000.0).round_ties_even() as i64;
        match app.http.get(&url).timeout(Duration::from_secs(4)).send().await {
            Ok(r) => {
                let code = r.status().as_u16();
                let ms = lat();
                let j: Value = r.json().await.unwrap_or(Value::Object(Map::new()));
                let Some(jo) = j.as_object() else {
                    return json!({"service": name, "status": "down", "http": 0, "latency_ms": ms, "detail": "AttributeError"});
                };
                let ok = code == 200;
                let detail = if jo.contains_key("db") {
                    if jo.get("db").is_some_and(sr_rbaccore::truthy) { "db ok" } else { "db down" }
                } else {
                    ""
                };
                let st = if ok { jo.get("status").cloned().filter(sr_rbaccore::truthy) } else { None };
                json!({"service": name, "status": st.unwrap_or(json!(if ok {"ok"} else {"down"})),
                       "http": code, "latency_ms": ms, "detail": detail})
            }
            Err(e) => json!({"service": name, "status": "down", "http": 0, "latency_ms": lat(), "detail": err_name(&e)}),
        }
    });
    let mut services: Vec<Value> = futures_util::future::join_all(probes).await;
    services.push(
        json!({"service": "redis", "status": if app.redis_ping().await.is_ok() {"ok"} else {"down"},
                         "http": 0, "latency_ms": 0, "detail": ""}),
    );
    Ok(json_response(
        200,
        &json!({"services": services, "latency": app.obs_snapshot()}),
    ))
}

// ---- roles cache ----------------------------------------------------------------

/// Fetch role permission documents from identity-service into the RBAC cache.
pub async fn load_role_perms(app: &App) {
    let go = async {
        let mut h = proxy::system_headers(app, "identity-service", "GET", "/api/v1/roles").ok()?;
        h.remove("x-user-id");
        h.insert("x-user-id", "__system__".parse().ok()?);
        let r = app
            .http
            .get(format!("{}/api/v1/roles", app.cfg.identity_url))
            .headers(h)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| tracing::warn!("role perms refresh failed: {}", e.without_url()))
            .ok()?;
        if r.status().as_u16() == 200 {
            let v: Value = r.json().await.ok()?;
            let mut m = std::collections::HashMap::new();
            for role in v.as_array()? {
                let name = role.get("name")?.as_str()?.to_string();
                let perms = role
                    .get("permissions")
                    .filter(|p| sr_rbaccore::truthy(p))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                m.insert(name, perms);
            }
            rbac::set_role_perms(app, m);
        }
        Some(())
    };
    let _ = go.await;
}

// ---- the catch-all ---------------------------------------------------------------

const PUBLIC_PATHS: [&str; 6] = [
    "auth/login",
    "auth/sso-exchange",
    "auth/zbx-sso-init",
    "auth/jumpserver-login",
    "authorizations/email-action",
    "changes/email-action",
];

fn is_public(path: &str) -> bool {
    PUBLIC_PATHS.contains(&path)
}

/// Catch-all `/api/v1/{path}`. An MCP-tagged PAT call gets exactly one audit row
/// whatever the outcome.
pub async fn gateway(ctx: &Ctx, path: &str, body: Bytes) -> Result<Response, Fail> {
    let tool = mcp::tool_from_headers(&ctx.headers);
    let mut seen: Option<Identity> = None;
    let result = gateway_inner(ctx, path, body, &mut seen, tool.as_deref()).await;
    match &result {
        Err(Fail::Http { status, detail, .. }) => {
            audit_mcp_call(
                ctx,
                seen.as_ref(),
                tool.as_deref(),
                path,
                *status,
                Some(detail),
            );
        }
        Err(Fail::Internal) => {}
        Ok(r) => {
            let st = r.status().as_u16();
            audit_mcp_call(ctx, seen.as_ref(), tool.as_deref(), path, st, None);
            let ok = (200..300).contains(&st);
            if path == "settings/mcp" && ctx.method == Method::PUT && ok {
                settings::invalidate_mcp_settings(&ctx.app).await;
            }
            if path.starts_with("integrations/modules/") && ctx.method == Method::PUT && ok {
                settings::invalidate_modules(&ctx.app).await;
                settings::invalidate_mcp_settings(&ctx.app).await;
            }
        }
    }
    result
}

const MFA_ENROLL_PATHS: [&str; 3] = ["auth/mfa/setup", "auth/mfa/setup-email", "auth/mfa/enable"];

/// Session-state gates shared by the HTTP catch-all and the WebSocket upgrade, so the
/// two cannot drift: password change, MFA verification and MFA enrolment pending. Only the
/// FIRST outstanding step is enforced (password, then MFA, the sign-in screen's order):
/// side by side, a session that needs two steps had each refuse the other's endpoint. The
/// password change re-mints the session with its MFA step still set. Python: session_gate.py.
pub fn state_gates(id: &Identity, path: &str) -> Result<(), Fail> {
    let (open, message): (&[&str], &str) = if id.pwc {
        (&["auth/change-password"], "password change required: POST /api/v1/auth/change-password")
    } else if id.mfa_pending {
        (
            &["auth/mfa/verify-login", "auth/mfa/resend"],
            "MFA verification required: POST /api/v1/auth/mfa/verify-login",
        )
    } else if id.mfa_setup_required {
        (&MFA_ENROLL_PATHS, "your group requires MFA: POST /api/v1/auth/mfa/setup")
    } else {
        return Ok(());
    };
    if path == "auth/nav" || open.contains(&path) {
        return Ok(());
    }
    Err(Fail::http(403, message))
}

/// Paths the gateway never forwards, whoever asks. `internal/` is service-to-service only.
/// `auth/sso-init` no longer exists in identity-service (4.2 security review C-1: it trusted the
/// peer address, which is this gateway on a bare-metal install); refused here as well so an
/// older identity-service behind a newer gateway cannot be reached through it either.
const NEVER_PROXIED: [&str; 2] = ["internal", "auth/sso-init"];

fn never_proxied(path: &str) -> bool {
    NEVER_PROXIED
        .iter()
        .any(|p| path == *p || path.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
}

async fn gateway_inner(
    ctx: &Ctx,
    path: &str,
    body: Bytes,
    seen: &mut Option<Identity>,
    tool: Option<&str>,
) -> Result<Response, Fail> {
    let app = &ctx.app;
    let method = ctx.method.as_str();
    // Dot segments would let RBAC see one path while the upstream serves another.
    if path.split('/').any(|s| s == "." || s == "..") {
        return Err(Fail::http(400, "invalid path"));
    }
    // A '?', '#' or control character in the decoded path would be cut off (or rejected) on
    // the way upstream, so authorization could judge a different path than the one served.
    if path.chars().any(|c| c == '?' || c == '#' || c.is_control()) {
        return Err(Fail::http(400, "invalid path"));
    }
    if never_proxied(path) {
        return Err(Fail::http(404, "not found"));
    }
    // A module that is switched off does not exist for anyone, signed in or not.
    match settings::module_refusal(app, path).await {
        Ok(Some(off)) => return Ok(json_response(404, &off)),
        Ok(None) => {}
        Err(()) => return Err(Fail::Internal),
    }

    let mut identity: Option<Identity> = None;
    if !is_public(path) {
        let mut id =
            auth::resolve_identity(app, header_first(&ctx.headers, "authorization").as_deref())
                .await
                .map_err(AuthErr::into_fail)?;
        *seen = Some(id.clone());
        let seg = path.split('/').next().unwrap_or("");

        state_gates(&id, path)?;
        // Group-enforced MFA overrides the role-level "mfa" flag for enrolment.
        let mfa_bypass = id.mfa_setup_required
            && MFA_ENROLL_PATHS.contains(&path);
        let roles = id.effective_roles();
        if !mfa_bypass && !rbac_err(rbac::is_authorized(app, &roles, method, path))? {
            return Err(Fail::http(
                403,
                "forbidden: your role does not permit this action",
            ));
        }
        // A PAT is additionally confined to its scopes: effective = scopes ∩ role.
        if id.is_pat && !sr_apiscopes::scope_allows(&id.scopes, seg, method, path) {
            return Err(Fail::http(
                403,
                "forbidden: token scope does not permit this action",
            ));
        }
        // "Playbooks agents may run" binds EVERY PAT, not only MCP traffic.
        if id.is_pat && mcp::starts_run(method, path) {
            let s = settings::mcp_settings(app).await;
            if let Some((c, m)) = mcp::check_run_allowlist(&id, method, path, s.as_ref()) {
                return Err(Fail::http(c, m));
            }
        }
        enforce_mcp_call(ctx, &id, tool).await?;
        id.real_role = Some(rbac::primary_role(&roles));
        id.role = rbac::downstream_role(&roles, method, seg);
        identity = Some(id);
    }

    let user_key = identity.as_ref().map_or("anon", |i| i.user_id.as_str());
    // The client's own address, as the edge proxy reports it (review L-3): behind the proxy
    // every caller has the same peer address, and one bucket for all of them.
    let trusted = crate::clientip::trusted(&app.cfg.rate_limit_trusted_proxies).await;
    let client_ip = crate::clientip::client_ip(&ctx.peer_ip, util::header_first(&ctx.headers, "x-real-ip").as_deref(), &trusted);
    let rate_key = format!("{}:{}", client_ip, user_key);
    let module_traffic = settings::zabbix_module_enabled(app)
        && (path == "auth/zbx-sso-init"
            || settings::zabbix_module_trusted_ips(app).contains(&ctx.peer_ip));
    let limit = if module_traffic {
        settings::zabbix_module_elevated_rate_limit(app)
    } else {
        settings::rate_limit_requests(app)
    };
    if !check_rate_limit(
        app,
        &rate_key,
        limit,
        settings::rate_limit_window_seconds(app),
    )
    .await
    {
        return Err(Fail::http(429, "rate limit exceeded"));
    }

    if let Some(id) = &identity {
        let kiosk = id.kiosk_host_id.as_deref().filter(|k| !k.is_empty());
        if path == "hosts" && ctx.method == Method::GET {
            if let Some(k) = kiosk {
                return proxy::kiosk_filtered_hosts(app, k).await;
            }
            if !rbac::sees_all_hosts(&id.roles_for_hosts()) {
                return proxy::filtered_hosts(app, id).await;
            }
        }
        // One host by id is held to the same rule as the list; a path that is not
        // plainly hosts/<id>[/test] is refused (fails closed).
        if kiosk.is_some() || !rbac::sees_all_hosts(&id.roles_for_hosts()) {
            if let Some(target) = proxy::host_path_target(path) {
                if target.is_empty() || !proxy::host_visible(app, id, &target).await? {
                    return Err(Fail::http(404, "host not found"));
                }
            }
        }
    }

    let anon = Identity::default();
    let id_ref = identity.as_ref().unwrap_or(&anon);
    let proxied = proxy::proxy(
        app,
        ProxyIn {
            method: &ctx.method,
            headers: &ctx.headers,
            query: &ctx.query,
            body,
        },
        path,
        id_ref,
    )
    .await?;

    // Cross-tab bootstrap cookie: ONLY on a direct login / password change.
    let mut cookie: Option<HeaderValue> = None;
    if (path == "auth/login" || path == "auth/change-password")
        && (200..300).contains(&proxied.status)
    {
        let token = serde_json::from_slice::<Value>(&proxied.body)
            .ok()
            .and_then(|v| {
                v.get("access_token")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .filter(|t| !t.is_empty());
        if let Some(t) = token {
            let v = format!(
                "{}={}; HttpOnly; Max-Age={}; Path=/; SameSite=lax; Secure",
                SESSION_COOKIE_NAME,
                util::cookie_quote(&t),
                settings::session_absolute_hours(app) * 3600
            );
            cookie = HeaderValue::from_str(&v).ok();
        }
    }
    let status = proxied.status;
    let mut resp = proxied.into_response();
    if let Some(c) = cookie {
        resp.headers_mut().append(header::SET_COOKIE, c);
    }
    // A role mutation refreshes the RBAC cache at once instead of within 45 s.
    if path.split('/').next() == Some("roles")
        && matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
        && (200..300).contains(&status)
    {
        let a = app.clone();
        tokio::spawn(async move { load_role_perms(&a).await });
    }
    Ok(resp)
}

impl Identity {
    /// `identity.get("roles") or []` (the host-visibility checks use the raw list).
    fn roles_for_hosts(&self) -> Vec<String> {
        self.roles.clone()
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    fn id() -> Identity {
        crate::state::Identity::default()
    }

    #[test]
    fn internal_and_sso_init_are_never_proxied() {
        for p in ["internal", "internal/x", "auth/sso-init", "auth/sso-init/", "auth/sso-init/x"] {
            assert!(never_proxied(p), "{p}");
        }
        for p in ["auth/zbx-sso-init", "auth/sso-exchange", "auth/sso-initx", "internals", "auth/login", "x/internal"] {
            assert!(!never_proxied(p), "{p}");
        }
        // the module's signed entry point stays public; the removed route is not
        assert!(is_public("auth/zbx-sso-init"));
        assert!(!is_public("auth/sso-init"));
    }

    #[test]
    fn state_gates_refuse_pending_sessions_on_any_data_path() {
        let mut i = id();
        assert!(state_gates(&i, "ssh").is_ok());
        i.pwc = true;
        assert!(state_gates(&i, "ssh").is_err());
        assert!(state_gates(&i, "auth/change-password").is_ok());
        i.pwc = false;
        i.mfa_pending = true;
        assert!(state_gates(&i, "notifications").is_err());
        i.mfa_pending = false;
        i.mfa_setup_required = true;
        assert!(state_gates(&i, "job-runs").is_err());
        assert!(state_gates(&i, "auth/mfa/setup").is_ok());
        // two steps outstanding: exactly one way forward, the password first
        for (pending, setup) in [(true, false), (false, true)] {
            (i.pwc, i.mfa_pending, i.mfa_setup_required) = (true, pending, setup);
            assert!(state_gates(&i, "auth/change-password").is_ok());
            assert!(state_gates(&i, "auth/nav").is_ok());
            for p in ["auth/mfa/verify-login", "auth/mfa/enable", "hosts", ""] {
                assert!(state_gates(&i, p).is_err(), "{p}");
            }
        }
    }

    #[test]
    fn deep_json_is_bounded_by_serde_recursion_limit() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(serde_json::from_str::<Value>(&deep).is_err());
    }
}
