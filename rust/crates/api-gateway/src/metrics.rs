//! /api/metrics/* (Zabbix HTTP-agent JSON, PAT with `metrics:read`) and
//! /api/health/{live,ready} (routers/metrics.py, routers/health.py).

use crate::collectors as col;
use crate::state::App;
use crate::util::{self, header_first, Fail};
use axum::{
    http::{header, HeaderMap, HeaderValue},
    response::Response,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const DEFAULT_TTL: i64 = 30;

async fn require_metrics_token(app: &App, headers: &HeaderMap) -> Result<(), Fail> {
    let auth = header_first(headers, "authorization");
    let Some(auth) = auth.filter(|a| a.starts_with("Bearer ")) else {
        return Err(Fail::Http {
            status: 401,
            detail: "metrics:read token required — use Authorization: Bearer sr_...".into(),
            headers: vec![("www-authenticate", "Bearer".into())],
        });
    };
    let token = util::py_strip(&auth["Bearer ".len()..]);
    if !token.starts_with("sr_") {
        return Err(Fail::http(
            401,
            "use a Personal Access Token (sr_...) for metrics access, not a session JWT",
        ));
    }
    let id = crate::auth::verify_pat(app, token)
        .await
        .map_err(|e| e.into_fail())?;
    if !id.scopes.iter().any(|s| s == "metrics:read") {
        return Err(Fail::http(
            403,
            "token lacks metrics:read scope — regenerate with metrics:read",
        ));
    }
    Ok(())
}

fn resp(data: &Value) -> Response {
    let mut r = util::json_response(200, data);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    r
}

/// Redis cache first; on a miss run the collector and store the result.
async fn cached(
    app: &App,
    key: &str,
    ttl: i64,
    c: impl std::future::Future<Output = col::CResult>,
) -> Result<Value, Fail> {
    let k = format!("{}{key}", col::CACHE_KEY_PREFIX);
    let raw = app.redis_get(&k).await.map_err(|_| Fail::Internal)?;
    if let Some(raw) = raw.filter(|r| !r.is_empty()) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            return Ok(v);
        }
    }
    let data = c.await.map_err(|_| Fail::Internal)?;
    let _ = app.redis_setex(&k, ttl, &data.to_string()).await;
    Ok(data)
}

/// GET /api/metrics/<name>. None = not a metrics route.
pub async fn metrics_route(
    app: &App,
    name: &str,
    headers: &HeaderMap,
) -> Option<Result<Response, Fail>> {
    let known = [
        "system",
        "app",
        "playbooks",
        "webhooks",
        "executions",
        "housekeeping",
        "integrations",
        "queue",
        "audit",
        "response-times",
        "all",
    ];
    if !known.contains(&name) {
        return None;
    }
    Some(metrics_inner(app, name, headers).await)
}

async fn metrics_inner(app: &App, name: &str, headers: &HeaderMap) -> Result<Response, Fail> {
    if name == "system" {
        // container-level stats, deliberately unauthenticated (as in Python)
        let c = col::collect_system();
        return Ok(resp(&cached(app, "system", 15, c).await?));
    }
    require_metrics_token(app, headers).await?;
    let data = match name {
        "app" => cached(app, "app", DEFAULT_TTL, col::collect_app(app)).await?,
        "playbooks" => cached(app, "playbooks", DEFAULT_TTL, col::collect_playbooks(app)).await?,
        "webhooks" => cached(app, "webhooks", DEFAULT_TTL, col::collect_webhooks(app)).await?,
        "executions" => {
            cached(app, "executions", DEFAULT_TTL, col::collect_executions(app)).await?
        }
        "housekeeping" => cached(app, "housekeeping", 60, col::collect_housekeeping(app)).await?,
        "integrations" => cached(app, "integrations", 60, col::collect_integrations(app)).await?,
        "queue" => cached(app, "queue", 15, col::collect_queue(app)).await?,
        "audit" => cached(app, "audit", 60, col::collect_audit(app)).await?,
        "response-times" => {
            let snap = app.obs_snapshot();
            let data: Vec<Value> = snap
                .iter()
                .map(|(svc, stats)| {
                    let mut m = serde_json::Map::new();
                    m.insert("{#SERVICE}".into(), json!(svc));
                    if let Value::Object(o) = stats {
                        for (k, v) in o {
                            m.insert(k.clone(), v.clone());
                        }
                    }
                    Value::Object(m)
                })
                .collect();
            json!({"data": data, "services": snap})
        }
        _ => {
            // "all": the bundle with its own 60 s cache
            let k = format!("{}all", col::CACHE_KEY_PREFIX);
            let raw = app.redis_get(&k).await.map_err(|_| Fail::Internal)?;
            if let Some(v) = raw
                .filter(|r| !r.is_empty())
                .and_then(|r| serde_json::from_str::<Value>(&r).ok())
            {
                v
            } else {
                let data = col::collect_all(app).await;
                let _ = app.redis_setex(&k, 60, &data.to_string()).await;
                data
            }
        }
    };
    Ok(resp(&data))
}

// ---- health ---------------------------------------------------------------

pub fn liveness(app: &App) -> Response {
    util::json_response(
        200,
        &json!({
            "status": "ok",
            "timestamp": util::now_secs(),
            "uptime_seconds": (util::now_f64() - app.started_wall) as i64,
            "service": "api-gateway",
        }),
    )
}

fn ms(t: Instant) -> i64 {
    (t.elapsed().as_secs_f64() * 1000.0).round_ties_even() as i64
}
fn trunc80(s: &str) -> String {
    s.chars().take(80).collect()
}

pub async fn readiness(app: &App) -> Response {
    let mut checks = serde_json::Map::new();
    let mut ok_all = true;
    let t0 = Instant::now();
    match app.redis_ping().await {
        Ok(()) => {
            checks.insert(
                "redis".into(),
                json!({"status": "ok", "latency_ms": ms(t0)}),
            );
        }
        Err(e) => {
            checks.insert(
                "redis".into(),
                json!({"status": "error", "detail": trunc80(&e)}),
            );
            ok_all = false;
        }
    }
    let c = &app.cfg;
    for (name, url) in [
        ("identity_service", &c.identity_url),
        ("inventory_service", &c.inventory_url),
        ("terminal_service", &c.terminal_url),
        ("recording_service", &c.recording_url),
    ] {
        let t = Instant::now();
        match app
            .http
            .get(format!("{url}/health"))
            .timeout(Duration::from_secs(3))
            .send()
            .await
        {
            Ok(r) => {
                let ok = r.status().as_u16() == 200;
                checks.insert(
                    name.into(),
                    json!({"status": if ok {"ok"} else {"degraded"}, "latency_ms": ms(t), "http_status": r.status().as_u16()}),
                );
                if !ok {
                    ok_all = false;
                }
            }
            Err(e) => {
                checks.insert(
                    name.into(),
                    json!({"status": "error", "detail": trunc80(&e.to_string())}),
                );
                ok_all = false;
            }
        }
    }
    for (name, url) in [
        ("automation_service", &c.automation_url),
        ("zabbix_integration_service", &c.zabbix_integration_url),
    ] {
        let t = Instant::now();
        match app
            .http
            .get(format!("{url}/health"))
            .timeout(Duration::from_secs(3))
            .send()
            .await
        {
            Ok(r) => {
                checks.insert(
                    name.into(),
                    json!({"status": if r.status().as_u16() == 200 {"ok"} else {"degraded"}, "latency_ms": ms(t), "optional": true}),
                );
            }
            Err(_) => {
                checks.insert(
                    name.into(),
                    json!({"status": "unavailable", "optional": true}),
                );
            }
        }
    }
    util::json_response(
        if ok_all { 200 } else { 503 },
        &json!({
            "status": if ok_all {"ok"} else {"degraded"},
            "timestamp": util::now_secs(),
            "checks": checks,
        }),
    )
}
