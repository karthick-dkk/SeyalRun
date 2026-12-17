//! Rust port of core/services/api-gateway (FastAPI).
//!
//! Same port, routes, headers, status codes, JSON bodies and error `detail` text
//! as the Python gateway: session / PAT authentication, RBAC, PAT scopes, MCP
//! gate, module switches, rate limiting (Redis), the reverse proxy with
//! gateway-signed identities, the WebSocket proxy, metrics and health.
//!
//! One dispatcher plays the role of Starlette's router (so 404/405/307 bodies
//! match FastAPI's) and a CORS layer plays CORSMiddleware.

mod auth;
mod clientip;
mod collectors;
mod handlers;
mod log;
mod mcp;
mod metrics;
mod proxy;
mod rbac;
mod settings;
mod state;
mod util;
mod ws;

use axum::{
    extract::{ws::WebSocketUpgrade, ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::Response,
    Router,
};
use handlers::Ctx;
use state::{App, Cfg, Redis};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use util::{decode_path, detail, detail_with, parse_query, Fail};

const BODY_LIMIT: usize = 256 * 1024 * 1024;
const CATCH_ALL: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

// ---- routing (Starlette Router semantics) ----------------------------------------

enum Route {
    Health,
    HealthV1,
    Metrics,
    Live,
    Ready,
    ApiMetrics(String),
    McpPolicy,
    AuthNav,
    AuthPrefs,
    AuthSession,
    AuthLogout,
    AuthTouch,
    IntegrationInfo,
    IntegrationsPlugins,
    AdminAttest,
    AdminHealth,
    CatchAll(String),
}

/// (route, allowed method) for an exact path; None if no specific route has it.
fn specific(path: &str) -> Option<(Route, &'static str)> {
    Some(match path {
        "/health" => (Route::Health, "GET"),
        "/api/v1/health" => (Route::HealthV1, "GET"),
        "/metrics" => (Route::Metrics, "GET"),
        "/api/health/live" => (Route::Live, "GET"),
        "/api/health/ready" => (Route::Ready, "GET"),
        "/api/v1/mcp/policy" => (Route::McpPolicy, "GET"),
        "/api/v1/auth/nav" => (Route::AuthNav, "GET"),
        "/api/v1/auth/prefs" => (Route::AuthPrefs, "GET"),
        "/api/v1/auth/session" => (Route::AuthSession, "GET"),
        "/api/v1/auth/logout" => (Route::AuthLogout, "POST"),
        "/api/v1/auth/touch" => (Route::AuthTouch, "POST"),
        "/api/v1/integration/info" => (Route::IntegrationInfo, "GET"),
        "/api/v1/integrations/plugins" => (Route::IntegrationsPlugins, "GET"),
        "/api/v1/admin/attest" => (Route::AdminAttest, "GET"),
        "/api/v1/admin/health" => (Route::AdminHealth, "GET"),
        p => {
            let name = p.strip_prefix("/api/metrics/")?;
            if [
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
            ]
            .contains(&name)
            {
                (Route::ApiMetrics(name.to_string()), "GET")
            } else {
                return None;
            }
        }
    })
}

enum Resolved {
    Run(Route),
    NotAllowed(&'static str),
    Redirect(String),
    NotFound,
}

fn resolve(method: &Method, path: &str) -> Resolved {
    let m = method.as_str();
    let catch_all = |p: &str| p.strip_prefix("/api/v1/").map(str::to_string);
    if let Some((route, allowed)) = specific(path) {
        if m == allowed {
            return Resolved::Run(route);
        }
        // a later FULL match (the catch-all) wins over this partial one
        if let (true, Some(rest)) = (CATCH_ALL.contains(&m), catch_all(path)) {
            return Resolved::Run(Route::CatchAll(rest));
        }
        return Resolved::NotAllowed(allowed);
    }
    if let Some(rest) = catch_all(path) {
        if CATCH_ALL.contains(&m) {
            return Resolved::Run(Route::CatchAll(rest));
        }
        return Resolved::NotAllowed("DELETE, GET, PATCH, POST, PUT");
    }
    // redirect_slashes: only when nothing matched at all
    if path != "/" {
        let toggled = match path.strip_suffix('/') {
            Some(t) => t.to_string(),
            None => format!("{path}/"),
        };
        if specific(&toggled).is_some() || toggled == "/api/v1/" {
            return Resolved::Redirect(toggled);
        }
    }
    Resolved::NotFound
}

// ---- CORS (starlette CORSMiddleware: one origin, credentials, any method/header) -----

fn cors_preflight(app: &App, h: &HeaderMap) -> Response {
    let origin = util::header_first(h, "origin").unwrap_or_default();
    let method = util::header_first(h, "access-control-request-method").unwrap_or_default();
    let req_headers = util::header_first(h, "access-control-request-headers");
    let mut failures: Vec<&str> = Vec::new();
    let mut out: Vec<(&str, String)> = vec![
        ("vary", "Origin".into()),
        (
            "access-control-allow-methods",
            "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT".into(),
        ),
        ("access-control-max-age", "600".into()),
        ("access-control-allow-credentials", "true".into()),
    ];
    if origin == app.cfg.frontend_origin {
        out.push(("access-control-allow-origin", origin));
    } else {
        failures.push("origin");
    }
    if !["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"].contains(&method.as_str()) {
        failures.push("method");
    }
    if let Some(rh) = req_headers {
        out.push(("access-control-allow-headers", rh));
    }
    let mut r = if failures.is_empty() {
        util::plain(200, "OK")
    } else {
        util::plain(400, &format!("Disallowed CORS {}", failures.join(", ")))
    };
    for (k, v) in out {
        if let Ok(v) = HeaderValue::from_bytes(v.as_bytes()) {
            r.headers_mut().insert(k, v);
        }
    }
    r
}

fn cors_simple(app: &App, req_headers: &HeaderMap, resp: &mut Response) {
    let Some(origin) = req_headers.get(header::ORIGIN) else {
        return;
    };
    let h = resp.headers_mut();
    h.insert(
        "access-control-allow-credentials",
        HeaderValue::from_static("true"),
    );
    if origin.as_bytes() == app.cfg.frontend_origin.as_bytes() {
        h.insert("access-control-allow-origin", origin.clone());
        let vary = match h.get(header::VARY) {
            Some(v) => {
                let mut b = v.as_bytes().to_vec();
                b.extend_from_slice(b", Origin");
                HeaderValue::from_bytes(&b).ok()
            }
            None => Some(HeaderValue::from_static("Origin")),
        };
        if let Some(v) = vary {
            h.insert(header::VARY, v);
        }
    }
}

// ---- dispatch ----------------------------------------------------------------------

fn redirect(host: Option<String>, new_path: &str, query: Option<&str>) -> Response {
    let host = host.unwrap_or_default();
    let mut loc = format!("http://{host}{new_path}");
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        loc.push('?');
        loc.push_str(q);
    }
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    if let Ok(v) = HeaderValue::from_str(&loc) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

async fn dispatch(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws: Option<WebSocketUpgrade>,
    req: Request,
) -> Response {
    // The client's own address for this request or upgrade (clientip.rs).
    let trusted = clientip::trusted(&app.cfg.rate_limit_trusted_proxies).await;
    let client = clientip::client_ip(
        &peer.ip().to_string(),
        util::header_first(req.headers(), "x-real-ip").as_deref(),
        &trusted,
    );
    clientip::CURRENT
        .scope(client, dispatch_inner(app, peer, ws, req))
        .await
}

async fn dispatch_inner(
    app: Arc<App>,
    peer: SocketAddr,
    ws: Option<WebSocketUpgrade>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let path = decode_path(parts.uri.path());
    let query_raw = parts.uri.query().unwrap_or("").to_string();

    if let Some(ws) = ws {
        // WebSocket scope: only /ws/{path}; anything else is a refused handshake
        return match path.strip_prefix("/ws/") {
            Some(rest) => ws::handle(app, ws, rest.to_string(), parse_query(&query_raw)).await,
            None => {
                let mut r = Response::new(axum::body::Body::empty());
                *r.status_mut() = StatusCode::FORBIDDEN;
                r
            }
        };
    }

    app.count_request();
    let origin_present = parts.headers.contains_key(header::ORIGIN);
    let mut resp = if origin_present
        && parts.method == Method::OPTIONS
        && parts.headers.contains_key("access-control-request-method")
    {
        cors_preflight(&app, &parts.headers)
    } else {
        let mut r = route_http(&app, &parts, body, &path, &query_raw, peer).await;
        cors_simple(&app, &parts.headers, &mut r);
        r
    };
    if resp.status().is_server_error() {
        app.count_error();
    }
    // make sure a body-less response never carries a stale length
    if resp.status() == StatusCode::NO_CONTENT || resp.status() == StatusCode::NOT_MODIFIED {
        resp.headers_mut().remove(header::CONTENT_LENGTH);
    }
    resp
}

async fn route_http(
    app: &Arc<App>,
    parts: &axum::http::request::Parts,
    body: axum::body::Body,
    path: &str,
    query_raw: &str,
    peer: SocketAddr,
) -> Response {
    let ctx = Ctx {
        app: app.clone(),
        method: parts.method.clone(),
        headers: parts.headers.clone(),
        query: parse_query(query_raw),
        peer_ip: peer.ip().to_string(),
    };
    let route = match resolve(&parts.method, path) {
        Resolved::Run(r) => r,
        Resolved::NotAllowed(allow) => {
            return detail_with(405, "Method Not Allowed", &[("allow", allow)]);
        }
        Resolved::Redirect(p) => {
            return redirect(
                util::header_first(&parts.headers, "host"),
                &p,
                parts.uri.query(),
            );
        }
        Resolved::NotFound => return detail(404, "Not Found"),
    };
    let res: Result<Response, Fail> = match route {
        Route::Health => Ok(handlers::health(app).await),
        Route::HealthV1 => Ok(handlers::health_v1(app).await),
        Route::Metrics => Ok(handlers::metrics(app)),
        Route::Live => Ok(metrics::liveness(app)),
        Route::Ready => Ok(metrics::readiness(app).await),
        Route::ApiMetrics(name) => match metrics::metrics_route(app, &name, &parts.headers).await {
            Some(r) => r,
            None => Ok(detail(404, "Not Found")),
        },
        Route::McpPolicy => handlers::mcp_policy(&ctx).await,
        Route::AuthNav => handlers::auth_nav(&ctx).await,
        Route::AuthPrefs => handlers::auth_prefs(&ctx).await,
        Route::AuthSession => handlers::auth_session(&ctx).await,
        Route::AuthLogout => handlers::auth_logout(&ctx).await,
        Route::AuthTouch => handlers::auth_touch(&ctx).await,
        Route::IntegrationInfo => handlers::integration_info(&ctx).await,
        Route::IntegrationsPlugins => handlers::integrations_plugins(&ctx).await,
        Route::AdminAttest => handlers::admin_attest(&ctx).await,
        Route::AdminHealth => handlers::admin_health(&ctx).await,
        Route::CatchAll(rest) => match axum::body::to_bytes(body, BODY_LIMIT).await {
            Ok(b) => handlers::gateway(&ctx, &rest, b).await,
            Err(_) => Ok(util::plain(413, "Payload Too Large")),
        },
    };
    match res {
        Ok(r) => r,
        Err(f) => f.into_response(),
    }
}

// ---- startup -----------------------------------------------------------------------

fn healthcheck() -> ! {
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8000".into());
    let port = bind.rsplit(':').next().unwrap_or("8000").to_string();
    let tls = std::env::var("UVICORN_SSL_CERTFILE").is_ok_and(|v| !v.is_empty());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let ok = rt
        .map(|rt| {
            rt.block_on(async {
                let c = reqwest::Client::builder()
                    .danger_accept_invalid_certs(true) // loopback probe only
                    .timeout(Duration::from_secs(3))
                    .build()
                    .ok()?;
                let scheme = if tls { "https" } else { "http" };
                let r = c
                    .get(format!("{scheme}://127.0.0.1:{port}/health"))
                    .send()
                    .await
                    .ok()?;
                Some(r.status().as_u16() == 200)
            })
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

fn build_http_client() -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(60));
    // Internal TLS: the deployment CA bundle (httpx honours SSL_CERT_FILE too).
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if let Ok(pem) = std::fs::read(&path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem) {
                for c in certs {
                    b = b.add_root_certificate(c);
                }
            }
        }
    }
    b.build().unwrap_or_else(|e| {
        eprintln!("cannot build HTTP client: {e}");
        std::process::exit(1)
    })
}

/// `--healthcheck` must run before any tokio runtime exists: it builds its own current-thread
/// runtime, and `block_on` inside `#[tokio::main]` panics ("Cannot start a runtime from within a
/// runtime"), which made the published image's compose healthcheck always fail.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        healthcheck();
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(run());
}

async fn run() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = Cfg::from_env().unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(cfg.log_level.to_lowercase()))
            .with(log::JsonLines::new(state::SERVICE, &cfg.log_path))
            .init();
    }
    let redis = Redis::new(&cfg.redis_url).unwrap_or_else(|e| {
        eprintln!("invalid REDIS_URL: {e}");
        std::process::exit(1)
    });
    let bind: SocketAddr = std::env::var("BIND")
        .unwrap_or_else(|_| "0.0.0.0:8000".into())
        .parse()
        .unwrap_or_else(|_| {
            eprintln!("invalid BIND");
            std::process::exit(1)
        });
    let tls = (
        std::env::var("UVICORN_SSL_CERTFILE").unwrap_or_default(),
        std::env::var("UVICORN_SSL_KEYFILE").unwrap_or_default(),
    );
    let app = Arc::new(App::new(cfg, build_http_client(), redis));

    // warm the RBAC and platform-settings caches before serving, then keep them fresh
    handlers::load_role_perms(&app).await;
    settings::refresh(&app).await;
    tokio::spawn(collectors::background_metric_refresh(app.clone()));
    {
        let a = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(45)).await;
                handlers::load_role_perms(&a).await;
            }
        });
        let a = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(40)).await;
                settings::refresh(&a).await;
            }
        });
    }

    let router: Router = Router::new().fallback(dispatch).with_state(app.clone());
    let svc = router.into_make_service_with_connect_info::<SocketAddr>();
    tracing::info!("api-gateway listening on {bind}");
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if !tls.0.is_empty() && !tls.1.is_empty() {
        let cfg = axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.0, &tls.1)
            .await
            .unwrap_or_else(|e| {
                eprintln!("cannot load TLS key pair: {e}");
                std::process::exit(1)
            });
        let handle = axum_server::Handle::new();
        let h2 = handle.clone();
        tokio::spawn(async move {
            shutdown.await;
            h2.graceful_shutdown(Some(Duration::from_secs(5)));
        });
        if let Err(e) = axum_server::bind_rustls(bind, cfg)
            .handle(handle)
            .serve(svc)
            .await
        {
            eprintln!("server error: {e}");
            std::process::exit(1);
        }
    } else {
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .unwrap_or_else(|e| {
                eprintln!("cannot bind {bind}: {e}");
                std::process::exit(1)
            });
        if let Err(e) = axum::serve(listener, svc)
            .with_graceful_shutdown(shutdown)
            .await
        {
            eprintln!("server error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    fn run(m: &str, p: &str) -> String {
        match resolve(&m.parse::<Method>().unwrap(), p) {
            Resolved::Run(Route::CatchAll(r)) => format!("catch:{r}"),
            Resolved::Run(Route::Health) => "health".into(),
            Resolved::Run(_) => "own".into(),
            Resolved::NotAllowed(a) => format!("405:{a}"),
            Resolved::Redirect(l) => format!("307:{l}"),
            Resolved::NotFound => "404".into(),
        }
    }

    #[test]
    fn own_routes_win_for_their_method() {
        assert_eq!(run("GET", "/health"), "health");
        assert_eq!(run("POST", "/api/v1/auth/logout"), "own");
        assert_eq!(run("GET", "/api/metrics/app"), "own");
    }

    #[test]
    fn wrong_method_is_405_unless_the_catch_all_matches() {
        assert_eq!(run("POST", "/health"), "405:GET");
        assert_eq!(run("GET", "/api/v1/auth/logout"), "catch:auth/logout");
        assert_eq!(run("PUT", "/api/v1/auth/nav"), "catch:auth/nav");
        assert_eq!(
            run("HEAD", "/api/v1/zones"),
            "405:DELETE, GET, PATCH, POST, PUT"
        );
        assert_eq!(
            run("OPTIONS", "/api/v1/zones"),
            "405:DELETE, GET, PATCH, POST, PUT"
        );
    }

    #[test]
    fn catch_all_and_redirects() {
        assert_eq!(run("GET", "/api/v1/zones"), "catch:zones");
        assert_eq!(run("GET", "/api/v1/a/b/"), "catch:a/b/");
        assert_eq!(run("GET", "/health/"), "307:/health");
        assert_eq!(run("GET", "/api/v1"), "307:/api/v1/");
        assert_eq!(run("GET", "/nope"), "404");
        assert_eq!(run("GET", "/"), "404");
        assert_eq!(run("GET", "/api/metrics/bogus"), "404");
    }
}
