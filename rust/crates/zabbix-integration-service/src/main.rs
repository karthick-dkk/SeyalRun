//! Rust port of core/services/zabbix-integration-service.
//!
//! Same port, routes, headers, status codes, JSON bodies and error `detail` text as the
//! FastAPI service, same database (Alembic still owns the schema), same Redis keys and the
//! same webhook HMAC / replay / rate-limit rules. Logs go to stdout and to LOG_PATH as JSON
//! lines, in libs/securelog's shape.
//!
//! Routing is done by hand (one catch-all handler) so that 404/405/307 behave like
//! Starlette's router, and every handler runs the FastAPI dependency chain itself, in
//! FastAPI's order (see `deps`).

// VErr carries the whole pydantic error entry; it only ever travels on the (rare) error path.
#![allow(clippy::result_large_err)]

mod bindings;
mod deps;
mod fapi;
mod log;
mod models;
mod monitor;
mod pyval;
mod state;
mod webhook;
mod zbx_internal;

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use fapi::{detail_response, json_response, Fail, Res, UnhandledMarker};
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use state::{AppState, Cfg, S, SERVICE};
use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

/// Python has no body limit on the webhook; a bound keeps a stranger's POST from filling memory.
const MAX_BODY: usize = 32 * 1024 * 1024;

pub struct Ctx {
    pub s: S,
    pub headers: HeaderMap,
    pub query: Vec<(String, String)>,
    pub peer: Option<String>,
}

impl Ctx {
    /// Starlette keeps the last of a repeated query parameter.
    pub fn query_last(&self, k: &str) -> Option<String> {
        self.query
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    }
}

/// One URL path segment, percent-encoded (ids that come from a body or an upstream answer).
pub fn seg(s: &str) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const KEEP: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(s, KEEP).to_string()
}

// ---------------------------------------------------------------- routing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R {
    Webhook,
    Execute,
    BindList,
    BindCreate,
    BindGet,
    BindPut,
    BindDelete,
    Resolve,
    Manual,
    Search,
    Live,
    HostFor,
    Monitor,
    MaintCreate,
    MaintEnd,
    Problems,
    Health,
    Metrics,
    Plugins,
}

/// In the order FastAPI registers them (it decides which `Allow` a 405 carries).
const ROUTES: &[(&str, &str, R)] = &[
    ("POST", "/api/v1/webhook/zabbix", R::Webhook),
    ("POST", "/api/v1/webhook/zabbix/execute", R::Execute),
    ("GET", "/api/v1/trigger-bindings", R::BindList),
    ("POST", "/api/v1/trigger-bindings", R::BindCreate),
    ("GET", "/api/v1/trigger-bindings/{binding_id}", R::BindGet),
    ("PUT", "/api/v1/trigger-bindings/{binding_id}", R::BindPut),
    (
        "DELETE",
        "/api/v1/trigger-bindings/{binding_id}",
        R::BindDelete,
    ),
    ("GET", "/api/v1/triggers/resolve", R::Resolve),
    ("POST", "/api/v1/triggers/manual", R::Manual),
    ("GET", "/api/v1/triggers/search", R::Search),
    ("GET", "/api/v1/triggers/live-problems", R::Live),
    ("GET", "/api/v1/triggers/host-for-trigger", R::HostFor),
    ("GET", "/api/v1/webhook/zabbix/monitor", R::Monitor),
    (
        "POST",
        "/api/v1/internal/zabbix/maintenance",
        R::MaintCreate,
    ),
    (
        "DELETE",
        "/api/v1/internal/zabbix/maintenance/{maintenance_id}",
        R::MaintEnd,
    ),
    ("GET", "/api/v1/internal/zabbix/problems", R::Problems),
    ("GET", "/health", R::Health),
    ("GET", "/metrics", R::Metrics),
    ("GET", "/api/v1/internal/plugins", R::Plugins),
];

/// `{param}` segments match any non-empty segment; returns the captured value (at most one here).
fn path_match(pattern: &str, path: &str) -> Option<Option<String>> {
    let (mut p, mut q) = (pattern.split('/'), path.split('/'));
    let mut cap = None;
    loop {
        match (p.next(), q.next()) {
            (None, None) => return Some(cap),
            (Some(a), Some(b)) => {
                if a.starts_with('{') {
                    if b.is_empty() {
                        return None;
                    }
                    cap = Some(b.to_string());
                } else if a != b {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

enum Routed {
    Hit(R, Option<String>),
    /// Path exists under other methods: 405 with this `Allow`.
    Partial(&'static str),
    NoMatch,
}

fn route(method: &str, path: &str) -> Routed {
    let mut partial = None;
    for (m, pat, r) in ROUTES {
        if let Some(cap) = path_match(pat, path) {
            if *m == method {
                return Routed::Hit(*r, cap);
            }
            partial.get_or_insert(*m);
        }
    }
    match partial {
        Some(m) => Routed::Partial(m),
        None => Routed::NoMatch,
    }
}

fn needs_body(r: R) -> bool {
    matches!(
        r,
        R::Webhook | R::Execute | R::BindCreate | R::BindPut | R::Manual | R::MaintCreate
    )
}

// ---------------------------------------------------------------- handlers

async fn health(c: &Ctx) -> Res<Response> {
    let ok = sqlx::query("SELECT 1").execute(&c.s.db).await.is_ok();
    Ok(json_response(
        200,
        &json!({ "status": if ok { "ok" } else { "degraded" }, "db": ok }),
    ))
}

async fn metrics(c: &Ctx) -> Res<Response> {
    let up = (c.s.started.elapsed().as_secs_f64() * 100.0).round() / 100.0;
    let body = format!(
        "{{\"requests_total\":{},\"errors_total\":{},\"uptime_seconds\":{}}}",
        c.s.requests.load(Ordering::Relaxed),
        c.s.errors.load(Ordering::Relaxed),
        sr_pyjson::py_float(up)
    );
    let mut r = Response::new(Body::from(body));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

/// The live plugin registry. Python reports what discovery found in app/plugins/triggers;
/// that package ships no plugin, and this port has no dynamic loading, so the static
/// registry of built-in triggers is empty and is reported as such.
async fn plugins(c: &Ctx) -> Res<Response> {
    let mut d = deps::Deps::new(c);
    d.service_token()?;
    d.finish()?;
    Ok(json_response(
        200,
        &json!({"service": SERVICE, "plugins": []}),
    ))
}

async fn handle(c: Ctx, r: R, cap: Option<String>, body: Body) -> Res<Response> {
    let raw = if needs_body(r) {
        match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b,
            Err(_) => return Err(Fail::Http(413, "Request body too large".into())),
        }
    } else {
        Default::default()
    };
    let cap = cap.unwrap_or_default();
    match r {
        R::Webhook => webhook::zabbix_webhook(&c, &raw).await,
        R::Execute => webhook::zabbix_execute(&c, &raw).await,
        R::BindList => bindings::list_bindings(&c).await,
        R::BindCreate => bindings::create_binding(&c, &raw).await,
        R::BindGet => bindings::get_binding(&c, &cap).await,
        R::BindPut => bindings::update_binding(&c, &cap, &raw).await,
        R::BindDelete => bindings::delete_binding(&c, &cap).await,
        R::Resolve => bindings::resolve_bindings(&c).await,
        R::Manual => bindings::manual_trigger(&c, &raw).await,
        R::Search => bindings::search_triggers(&c).await,
        R::Live => bindings::live_problems(&c).await,
        R::HostFor => bindings::host_for_trigger(&c).await,
        R::Monitor => monitor::zabbix_monitor(&c).await,
        R::MaintCreate => zbx_internal::create_maintenance(&c, &raw).await,
        R::MaintEnd => zbx_internal::end_maintenance(&c, &cap).await,
        R::Problems => zbx_internal::open_problems(&c).await,
        R::Health => health(&c).await,
        R::Metrics => metrics(&c).await,
        R::Plugins => plugins(&c).await,
    }
}

async fn dispatch(State(s): State<S>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw_path = parts.uri.path().to_string();
    let path = percent_encoding::percent_decode_str(&raw_path)
        .decode_utf8_lossy()
        .into_owned();
    let query: Vec<(String, String)> =
        form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string());
    match route(parts.method.as_str(), &path) {
        Routed::Hit(r, cap) => {
            let ctx = Ctx {
                s,
                headers: parts.headers,
                query,
                peer,
            };
            match handle(ctx, r, cap, body).await {
                Ok(resp) => resp,
                Err(f) => {
                    if matches!(f, Fail::Unhandled) {
                        tracing::error!(target: "uvicorn.error", "Exception in ASGI application: {} {}", parts.method, raw_path);
                    }
                    f.into_response()
                }
            }
        }
        Routed::Partial(allow) => {
            let mut r = detail_response(405, "Method Not Allowed");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(allow));
            r
        }
        Routed::NoMatch => {
            // Starlette's redirect_slashes: /x/ -> /x when only the slash-less path exists.
            if path.len() > 1 && path.ends_with('/') {
                let stripped = path.trim_end_matches('/');
                if ROUTES
                    .iter()
                    .any(|(_, pat, _)| path_match(pat, stripped).is_some())
                {
                    let host = parts
                        .headers
                        .get(header::HOST)
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("localhost");
                    let loc = format!(
                        "http://{host}{}{}",
                        raw_path.trim_end_matches('/'),
                        parts
                            .uri
                            .query()
                            .map(|q| format!("?{q}"))
                            .unwrap_or_default()
                    );
                    let mut r = Response::new(Body::empty());
                    *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
                    if let Ok(v) = HeaderValue::from_str(&loc) {
                        r.headers_mut().insert(header::LOCATION, v);
                    }
                    return r;
                }
            }
            detail_response(404, "Not Found")
        }
    }
}

// ---------------------------------------------------------------- layers

async fn count_requests(State(s): State<S>, req: Request, next: Next) -> Response {
    s.count_request();
    let resp = next.run(req).await;
    // Python's counter sees responses, not exceptions: an unhandled 500 is not counted.
    if resp.status().is_server_error() && resp.extensions().get::<UnhandledMarker>().is_none() {
        s.errors.fetch_add(1, Ordering::Relaxed);
    }
    resp
}

/// Outermost layer, as GatewayIdentity in Python: inbound X-User-* headers are always
/// removed and put back only from a verified X-Gateway-Identity token (403 if it does not
/// verify, 503 when GATEWAY_SIGNING_PUB is unset). A request without the token has no user.
async fn gateway_identity(State(s): State<S>, mut req: Request, next: Next) -> Response {
    // The token is good for this request only: its method and path (L-6).
    let (gw_method, gw_path) = (req.method().as_str().to_string(), req.uri().path().to_string());
    match sr_servicetoken::gateway::apply_gateway_identity(req.headers_mut(), SERVICE, &s.cfg.gateway_signing_pub, &gw_method, &gw_path) {
        Ok(dropped) => {
            if !dropped.is_empty() {
                tracing::warn!(
                    target: "libs.servicetoken.gateway",
                    "dropped identity headers sent without a gateway signature: {}",
                    dropped.join(",")
                );
            }
            next.run(req).await
        }
        Err(r) => {
            tracing::warn!(target: "libs.servicetoken.gateway", "refused a gateway identity token: {}", r.detail);
            // libs/servicetoken/gateway.py writes this one by hand: json.dumps' default separators.
            let body = format!("{{\"detail\": {}}}", serde_json::Value::String(r.detail));
            let mut resp = Response::new(Body::from(body));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
    }
}

fn app(state: S) -> Router {
    Router::new()
        .fallback(dispatch)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            count_requests,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_identity,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------- startup

/// A settings field, as pydantic-settings reads it: unset -> default, set -> verbatim.
fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn env_int(k: &str, d: i64) -> i64 {
    match std::env::var(k) {
        Err(_) => d,
        Ok(v) => v.trim().parse().unwrap_or_else(|_| {
            eprintln!("Refusing to start: {k} is not an integer.");
            std::process::exit(1);
        }),
    }
}

fn load_cfg() -> (Cfg, String) {
    let secrets = [
        ("db_password", std::env::var("DB_PASSWORD").ok()),
        (
            "service_jwt_secret",
            std::env::var("SERVICE_JWT_SECRET").ok(),
        ),
        (
            "zabbix_webhook_hmac_secret",
            std::env::var("ZABBIX_WEBHOOK_HMAC_SECRET").ok(),
        ),
    ];
    let fields: Vec<(&str, Option<&str>)> =
        secrets.iter().map(|(n, v)| (*n, v.as_deref())).collect();
    if let Err(e) = sr_secrets::require_secrets(&fields) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    let cfg = Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET", ""),
        gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
        zabbix_signing_key: env("ZABBIX_SIGNING_KEY", ""),
        automation_service_url: env("AUTOMATION_SERVICE_URL", "http://automation-service:8105"),
        inventory_service_url: env("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
        identity_service_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
        zabbix_api_url: env("ZABBIX_API_URL", ""),
        zabbix_api_token: env("ZABBIX_API_TOKEN", ""),
        zabbix_webhook_hmac_secret: env("ZABBIX_WEBHOOK_HMAC_SECRET", ""),
        job_exec_timeout_seconds: env_int("JOB_EXEC_TIMEOUT_SECONDS", 3600),
        webhook_rate_limit_per_minute: env_int("WEBHOOK_RATE_LIMIT_PER_MINUTE", 120),
        webhook_replay_window_seconds: env_int("WEBHOOK_REPLAY_WINDOW_SECONDS", 300),
        zabbix_webhook_ip_allowlist: env("ZABBIX_WEBHOOK_IP_ALLOWLIST", ""),
        services_json: env("MONITORING_SERVICES_JSON", "/app/monitoring/services.json"),
    };
    (cfg, env("REDIS_URL", "redis://redis:6379/0"))
}

fn main() {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(pyval::WORKER_STACK)
        .build()
        .expect("runtime")
        .block_on(run());
}

async fn run() {
    let bind = env("BIND", "0.0.0.0:8106");
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        use std::io::{Read, Write};
        let port = bind.rsplit(':').next().unwrap_or("8106");
        let ok = format!("127.0.0.1:{port}")
            .parse()
            .ok()
            .and_then(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
            .and_then(|mut c| {
                c.write_all(b"GET /health HTTP/1.0\r\n\r\n").ok()?;
                let mut b = String::new();
                c.read_to_string(&mut b).ok()?;
                Some(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
            })
            .unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "INFO").to_lowercase()))
            .with(log::JsonLines::new(
                SERVICE,
                &env(
                    "LOG_PATH",
                    "/var/log/seyalrun/zabbix-integration-service.jsonl",
                ),
            ))
            .init();
    }
    let (cfg, redis_url) = load_cfg();
    if env("DB_ENGINE", "postgres") != "postgres" {
        eprintln!("Refusing to start: this build supports DB_ENGINE=postgres only.");
        std::process::exit(1);
    }
    let ssl = match env("DB_SSLMODE", "require").as_str() {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => PgSslMode::Require,
    };
    let opts = PgConnectOptions::new()
        .host(&env("DB_HOST", "localhost"))
        .port(env("DB_PORT", "5432").parse().unwrap_or(5432))
        .username(&env("DB_USER", "seyalrun"))
        .password(&env("DB_PASSWORD", ""))
        .database(&env("AUTOMATION_DB_NAME", "seyalrun_automation"))
        .ssl_mode(ssl);
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_lazy_with(opts);
    let state: S = std::sync::Arc::new(AppState::new(db, cfg, &redis_url));
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut t) = signal(SignalKind::terminate()) {
            tokio::select! { _ = t.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    })
    .await
    .expect("serve");
}

#[cfg(test)]
mod tests {
    //! Rules that must hold without a database or Redis: who gets in, in what order, and what
    //! the refusals look like (core/tests/test_every_route_needs_a_user.py, test_gateway_identity.py).
    use super::*;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    const SECRET: &str = "test-secret-test-secret-test-secret";
    const HMAC: &str = "hmac-secret-hmac-secret-hmac-secret";
    // api-gateway's public key from the seeded vectors (rust/crates/sr-servicetoken/tests/vectors).
    const GW_PUB: &str = "MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";

    fn state() -> S {
        let opts = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(1)
            .database("x");
        let cfg = Cfg {
            service_jwt_secret: SECRET.into(),
            gateway_signing_pub: GW_PUB.into(),
            zabbix_signing_key: String::new(),
            automation_service_url: "http://127.0.0.1:1".into(),
            inventory_service_url: "http://127.0.0.1:1".into(),
            identity_service_url: "http://127.0.0.1:1".into(),
            zabbix_api_url: String::new(),
            zabbix_api_token: String::new(),
            zabbix_webhook_hmac_secret: HMAC.into(),
            job_exec_timeout_seconds: 3600,
            webhook_rate_limit_per_minute: 120,
            webhook_replay_window_seconds: 300,
            zabbix_webhook_ip_allowlist: String::new(),
            services_json: "/nonexistent.json".into(),
        };
        std::sync::Arc::new(AppState::new(
            PgPoolOptions::new().connect_lazy_with(opts),
            cfg,
            "redis://127.0.0.1:1/0",
        ))
    }

    async fn call(
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: &str,
    ) -> (u16, HeaderMap, String) {
        let mut b = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            // header values are latin-1 on the wire
            b = b.header(
                *k,
                HeaderValue::from_bytes(&v.chars().map(|c| c as u8).collect::<Vec<u8>>()).unwrap(),
            );
        }
        let resp = app(state())
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let h = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (st, h, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn svc() -> (&'static str, String) {
        (
            "x-service-token",
            sr_servicetoken::mint("api-gateway", SERVICE, SECRET, 60, None).unwrap(),
        )
    }

    #[tokio::test]
    async fn user_routes_need_token_then_signed_user() {
        // No token and no user: the user check raises first (the token's 422 is dropped).
        let (st, _, b) = call("GET", "/api/v1/trigger-bindings", &[], "").await;
        assert_eq!(
            (st, b.as_str()),
            (401, r#"{"detail":"a signed-in user is required"}"#)
        );
        // Token but no user.
        let (st, _, b) = call("GET", "/api/v1/trigger-bindings", &[svc()], "").await;
        assert_eq!((st, b.contains("signed-in user")), (401, true));
        // A user header nobody signed is dropped by the gateway layer.
        let (st, _, b) = call(
            "GET",
            "/api/v1/trigger-bindings",
            &[
                svc(),
                ("x-user-id", "attacker".into()),
                ("x-user-role", "superadmin".into()),
            ],
            "",
        )
        .await;
        assert_eq!((st, b.contains("signed-in user")), (401, true));
        // Forged gateway identity.
        let (st, _, _) = call(
            "GET",
            "/api/v1/trigger-bindings",
            &[svc(), ("x-gateway-identity", "forged.token.x".into())],
            "",
        )
        .await;
        assert_eq!(st, 403);
        // Wrong service token.
        let (st, _, b) = call(
            "GET",
            "/api/v1/internal/plugins",
            &[("x-service-token", "nope".into())],
            "",
        )
        .await;
        assert_eq!(
            (st, b.as_str()),
            (401, r#"{"detail":"invalid service token"}"#)
        );
        // Missing service token on a token-only route is a 422 header error.
        let (st, _, b) = call("GET", "/api/v1/internal/plugins", &[], "").await;
        assert_eq!(st, 422);
        assert!(b.contains(r#""loc":["header","X-Service-Token"]"#));
    }

    #[tokio::test]
    async fn plugins_and_open_routes() {
        let (st, _, b) = call("GET", "/api/v1/internal/plugins", &[svc()], "").await;
        assert_eq!(
            (st, b.as_str()),
            (
                200,
                r#"{"service":"zabbix-integration-service","plugins":[]}"#
            )
        );
        assert_eq!(call("GET", "/metrics", &[], "").await.0, 200);
        let (st, _, _) = call(
            "GET",
            "/health",
            &[("x-gateway-identity", "forged.token.x".into())],
            "",
        )
        .await;
        assert_eq!(st, 403);
    }

    #[tokio::test]
    async fn router_behaves_like_starlette() {
        let (st, _, b) = call("GET", "/nope", &[], "").await;
        assert_eq!((st, b.as_str()), (404, r#"{"detail":"Not Found"}"#));
        let (st, h, _) = call("DELETE", "/api/v1/trigger-bindings", &[], "").await;
        assert_eq!((st, h["allow"].to_str().unwrap()), (405, "GET"));
        assert_eq!(call("HEAD", "/health", &[], "").await.0, 405);
        let (st, h, _) = call(
            "GET",
            "/api/v1/trigger-bindings/?a=b",
            &[("host", "x.test:9".into())],
            "",
        )
        .await;
        assert_eq!(
            (st, h["location"].to_str().unwrap()),
            (307, "http://x.test:9/api/v1/trigger-bindings?a=b")
        );
        assert_eq!(
            call("GET", "/api/v1/trigger-bindings/x/y", &[], "").await.0,
            404
        );
    }

    #[tokio::test]
    async fn webhook_hmac_is_checked_before_anything_touches_redis() {
        let (st, _, b) = call(
            "POST",
            "/api/v1/webhook/zabbix",
            &[("x-seyalrun-signature", "00".into())],
            "{}",
        )
        .await;
        assert_eq!(
            (st, b.as_str()),
            (401, r#"{"detail":"invalid HMAC signature"}"#)
        );
        let (st, _, _) = call("POST", "/api/v1/webhook/zabbix/execute", &[], "{}").await;
        assert_eq!(st, 401);
        // Non-ASCII signature: compare_digest raises in Python, an unhandled 500.
        let (st, h, b) = call(
            "POST",
            "/api/v1/webhook/zabbix",
            &[("x-seyalrun-signature", "\u{e9}".into())],
            "{}",
        )
        .await;
        assert_eq!((st, b.as_str()), (500, "Internal Server Error"));
        assert!(h["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain"));
        // A valid HMAC with Redis down fails closed (500), it does not accept.
        let sig = {
            use hmac::{Hmac, Mac};
            let mut m = Hmac::<sha2::Sha256>::new_from_slice(HMAC.as_bytes()).unwrap();
            m.update(b"{}");
            hex::encode(m.finalize().into_bytes())
        };
        let (st, _, _) = call(
            "POST",
            "/api/v1/webhook/zabbix",
            &[("x-seyalrun-signature", sig)],
            "{}",
        )
        .await;
        assert_eq!(st, 500);
    }

    #[tokio::test]
    async fn monitor_token_and_validation() {
        let (st, _, b) = call("GET", "/api/v1/webhook/zabbix/monitor", &[], "").await;
        assert_eq!(
            (st, b.as_str()),
            (401, r#"{"detail":"invalid monitor token"}"#)
        );
        let (st, _, _) = call(
            "GET",
            "/api/v1/webhook/zabbix/monitor",
            &[("x-monitor-token", HMAC.into())],
            "",
        )
        .await;
        assert_eq!(st, 500); // registry file unreadable: fail closed, not "all down"
        let (st, _, b) = call(
            "DELETE",
            "/api/v1/internal/zabbix/maintenance/abc",
            &[svc()],
            "",
        )
        .await;
        assert_eq!(
            (st, b.as_str()),
            (400, r#"{"detail":"invalid maintenance id"}"#)
        );
        let (st, _, b) = call(
            "POST",
            "/api/v1/internal/zabbix/maintenance",
            &[svc(), ("content-type", "application/json".into())],
            r#"{"host_id":"","reference":"a b","minutes":1}"#,
        )
        .await;
        assert_eq!(st, 422);
        assert!(
            b.contains("string_too_short")
                && b.contains("string_pattern_mismatch")
                && b.contains("greater_than_equal")
        );
    }

    #[tokio::test]
    async fn body_errors_win_over_headers() {
        let (st, _, b) = call("POST", "/api/v1/trigger-bindings", &[], r#"{"name": "#).await;
        assert_eq!(st, 422);
        assert!(b.contains("json_invalid"));
        // all collected errors, headers first
        let (st, _, b) = call("POST", "/api/v1/trigger-bindings", &[], "{}").await;
        assert_eq!(st, 422);
        let i = |n: &str| b.find(n).unwrap();
        assert!(i("X-Service-Token") < i("X-User-Id") && i("X-User-Id") < i("job_template_id"));
    }
}
