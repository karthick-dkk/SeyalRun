//! Rust port of core/services/automation-service.
//!
//! Same port, routes, headers, status codes, JSON bodies and error `detail` text as the
//! FastAPI service, same database (Alembic still owns the schema), same Redis channels, same
//! background loops (scheduler, housekeeping) and executors. Routing is done by hand (one
//! catch-all handler) so that 404/405/307 behave like Starlette's router, and every handler
//! runs the FastAPI dependency chain itself, in FastAPI's order (see `deps`).

#![allow(clippy::result_large_err)]

mod api;
mod approval;
mod attribution;
mod controller;
mod cron;
mod deps;
mod exec;
mod fapi;
mod host_ops;
mod housekeeping;
mod log;
mod models;
mod params;
mod posture;
mod pyval;
mod run_authz;
mod runner;
mod scheduler;
mod serverpolicy;
mod state;
mod util;
mod ws;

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

/// Python has no body limit; a bound keeps a stranger's POST from filling memory.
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

// ---------------------------------------------------------------- routing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R {
    ProjList,
    ProjCreate,
    ProjGet,
    ProjPut,
    ProjDelete,
    TplList,
    TplCreate,
    TplImport,
    TplGet,
    TplPut,
    TplDelete,
    TplRun,
    SchList,
    SchCreate,
    SchGet,
    SchPut,
    SchDelete,
    RunList,
    RunGet,
    RunCancel,
    RunRerun,
    RunApprove,
    RunReject,
    IntRun,
    IntNotify,
    IntFacts,
    IntRunGet,
    IntHostRuns,
    IntHostRunCollected,
    IntHookTpl,
    IntHookRuns,
    HkList,
    HkPut,
    HkTrigger,
    TestConn,
    NotifList,
    NotifRead,
    NotifReadAll,
    NotifDelete,
    PrefGet,
    PrefPut,
    Health,
    Metrics,
    Plugins,
}

/// In the order FastAPI registers them (it decides which `Allow` a 405 carries).
const ROUTES: &[(&str, &str, R)] = &[
    ("GET", "/api/v1/projects", R::ProjList),
    ("POST", "/api/v1/projects", R::ProjCreate),
    ("GET", "/api/v1/projects/{id}", R::ProjGet),
    ("PUT", "/api/v1/projects/{id}", R::ProjPut),
    ("DELETE", "/api/v1/projects/{id}", R::ProjDelete),
    ("GET", "/api/v1/job-templates", R::TplList),
    ("POST", "/api/v1/job-templates", R::TplCreate),
    ("POST", "/api/v1/job-templates/import-playbook", R::TplImport),
    ("GET", "/api/v1/job-templates/{id}", R::TplGet),
    ("PUT", "/api/v1/job-templates/{id}", R::TplPut),
    ("DELETE", "/api/v1/job-templates/{id}", R::TplDelete),
    ("POST", "/api/v1/job-templates/{id}/run", R::TplRun),
    ("GET", "/api/v1/schedules", R::SchList),
    ("POST", "/api/v1/schedules", R::SchCreate),
    ("GET", "/api/v1/schedules/{id}", R::SchGet),
    ("PUT", "/api/v1/schedules/{id}", R::SchPut),
    ("DELETE", "/api/v1/schedules/{id}", R::SchDelete),
    ("GET", "/api/v1/job-runs", R::RunList),
    ("GET", "/api/v1/job-runs/{id}", R::RunGet),
    ("DELETE", "/api/v1/job-runs/{id}", R::RunCancel),
    ("POST", "/api/v1/job-runs/{id}/rerun", R::RunRerun),
    ("POST", "/api/v1/job-runs/{id}/approve", R::RunApprove),
    ("POST", "/api/v1/job-runs/{id}/reject", R::RunReject),
    ("POST", "/api/v1/internal/job-runs", R::IntRun),
    ("POST", "/api/v1/internal/notifications", R::IntNotify),
    ("POST", "/api/v1/internal/posture/facts-runs", R::IntFacts),
    ("GET", "/api/v1/internal/job-runs/{id}", R::IntRunGet),
    ("POST", "/api/v1/internal/posture/host-runs", R::IntHostRuns),
    (
        "POST",
        "/api/v1/internal/posture/host-runs/{id}/collected",
        R::IntHostRunCollected,
    ),
    (
        "GET",
        "/api/v1/internal/posture/hook-templates/{id}",
        R::IntHookTpl,
    ),
    ("POST", "/api/v1/internal/posture/hook-runs", R::IntHookRuns),
    ("GET", "/api/v1/housekeeping/jobs", R::HkList),
    ("PUT", "/api/v1/housekeeping/jobs/{id}", R::HkPut),
    ("POST", "/api/v1/housekeeping/jobs/{id}/trigger", R::HkTrigger),
    ("POST", "/api/v1/test-connection", R::TestConn),
    ("GET", "/api/v1/notifications", R::NotifList),
    ("POST", "/api/v1/notifications/{id}/read", R::NotifRead),
    ("POST", "/api/v1/notifications/read-all", R::NotifReadAll),
    ("DELETE", "/api/v1/notifications/{id}", R::NotifDelete),
    ("GET", "/api/v1/notifications/preferences", R::PrefGet),
    ("PUT", "/api/v1/notifications/preferences", R::PrefPut),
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
        R::ProjCreate
            | R::ProjPut
            | R::TplCreate
            | R::TplImport
            | R::TplPut
            | R::TplRun
            | R::SchCreate
            | R::SchPut
            | R::RunReject
            | R::IntRun
            | R::IntNotify
            | R::IntFacts
            | R::IntHostRuns
            | R::IntHookRuns
            | R::HkPut
            | R::TestConn
            | R::PrefPut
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

/// The live plugin registry (`describe_plugins("executors", ...)`): what was really loaded.
async fn plugins(c: &Ctx) -> Res<Response> {
    let mut d = deps::Deps::new(c);
    d.service_token()?;
    d.finish()?;
    let out: Vec<serde_json::Value> = c
        .s
        .registry()
        .iter()
        .map(|(_, e)| {
            json!({
                "axis": "executors",
                "axis_label": "Automation executors",
                "name": e.name(),
                "service": SERVICE,
                "module": e.module(),
                "class": e.class(),
                "summary": e.summary(),
                "togglable": true,
                "locked_reason": "",
            })
        })
        .collect();
    Ok(json_response(
        200,
        &json!({"service": SERVICE, "plugins": out}),
    ))
}

async fn handle(c: Ctx, r: R, cap: Option<String>, body: Body) -> Res<Response> {
    use api::{hk, internal, notifications, projects, runs, schedules, templates, test_connection};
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
        R::ProjList => projects::list_projects(&c).await,
        R::ProjCreate => projects::create_project(&c, &raw).await,
        R::ProjGet => projects::get_project_route(&c, &cap).await,
        R::ProjPut => projects::update_project(&c, &cap, &raw).await,
        R::ProjDelete => projects::delete_project(&c, &cap).await,
        R::TplList => templates::list_templates(&c).await,
        R::TplCreate => templates::create_template(&c, &raw).await,
        R::TplImport => templates::import_playbook(&c, &raw).await,
        R::TplGet => templates::get_template_route(&c, &cap).await,
        R::TplPut => templates::update_template(&c, &cap, &raw).await,
        R::TplDelete => templates::delete_template(&c, &cap).await,
        R::TplRun => templates::run_template(&c, &cap, &raw).await,
        R::SchList => schedules::list_schedules(&c).await,
        R::SchCreate => schedules::create_schedule(&c, &raw).await,
        R::SchGet => schedules::get_schedule_route(&c, &cap).await,
        R::SchPut => schedules::update_schedule(&c, &cap, &raw).await,
        R::SchDelete => schedules::delete_schedule(&c, &cap).await,
        R::RunList => runs::list_runs(&c).await,
        R::RunGet => runs::get_run_route(&c, &cap).await,
        R::RunCancel => runs::cancel_run(&c, &cap).await,
        R::RunRerun => runs::rerun(&c, &cap).await,
        R::RunApprove => runs::approve_run(&c, &cap).await,
        R::RunReject => runs::reject_run(&c, &cap, &raw).await,
        R::IntRun => internal::create_run(&c, &raw).await,
        R::IntNotify => internal::create_notification(&c, &raw).await,
        R::IntFacts => internal::facts_runs(&c, &raw).await,
        R::IntRunGet => internal::get_run(&c, &cap).await,
        R::IntHostRuns => internal::host_runs(&c, &raw).await,
        R::IntHostRunCollected => internal::host_run_collected(&c, &cap).await,
        R::IntHookTpl => internal::hook_template(&c, &cap).await,
        R::IntHookRuns => internal::hook_runs(&c, &raw).await,
        R::HkList => hk::list_jobs(&c).await,
        R::HkPut => hk::update_job(&c, &cap, &raw).await,
        R::HkTrigger => hk::trigger_job(&c, &cap).await,
        R::TestConn => test_connection::test_connection(&c, &raw).await,
        R::NotifList => notifications::list(&c).await,
        R::NotifRead => notifications::mark_read(&c, &cap).await,
        R::NotifReadAll => notifications::read_all(&c).await,
        R::NotifDelete => notifications::delete(&c, &cap).await,
        R::PrefGet => notifications::get_prefs(&c).await,
        R::PrefPut => notifications::put_prefs(&c, &raw).await,
        R::Health => health(&c).await,
        R::Metrics => metrics(&c).await,
        R::Plugins => plugins(&c).await,
    }
}

fn is_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

async fn dispatch(State(s): State<S>, req: Request) -> Response {
    let raw_path = req.uri().path().to_string();
    let path = percent_encoding::percent_decode_str(&raw_path)
        .decode_utf8_lossy()
        .into_owned();
    // WebSocket routes exist only for the websocket scope; any other websocket handshake is
    // refused with HTTP 403 by Starlette.
    if is_upgrade(req.headers()) {
        return ws::route(s, req, &path).await;
    }
    let (parts, body) = req.into_parts();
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

fn load_cfg() -> Cfg {
    let secrets = [
        ("db_password", std::env::var("DB_PASSWORD").ok()),
        (
            "service_jwt_secret",
            std::env::var("SERVICE_JWT_SECRET").ok(),
        ),
    ];
    let fields: Vec<(&str, Option<&str>)> =
        secrets.iter().map(|(n, v)| (*n, v.as_deref())).collect();
    if let Err(e) = sr_secrets::require_secrets(&fields) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    let mut caller_pubs = std::collections::BTreeMap::new();
    for (svc, key) in [
        ("identity-service", "IDENTITY_SIGNING_PUB"),
        ("inventory-service", "INVENTORY_SIGNING_PUB"),
        ("zabbix-integration-service", "ZABBIX_SIGNING_PUB"),
        ("posture-service", "POSTURE_SIGNING_PUB"),
    ] {
        let v = env(key, "");
        if !v.is_empty() {
            caller_pubs.insert(svc.to_string(), v);
        }
    }
    Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET", ""),
        gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
        automation_signing_key: env("AUTOMATION_SIGNING_KEY", ""),
        caller_pubs,
        identity_service_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
        inventory_service_url: env("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
        recording_service_url: env("RECORDING_SERVICE_URL", "http://recording-service:8104"),
        redis_url: env("REDIS_URL", "redis://redis:6379/0"),
        job_exec_timeout_seconds: env_int("JOB_EXEC_TIMEOUT_SECONDS", 3600),
        max_output_lines: env_int("MAX_OUTPUT_LINES", 500),
        ssh_known_hosts_path: env("SSH_KNOWN_HOSTS_PATH", ""),
        es_url: env("ES_URL", ""),
        es_index_prefix: env("ES_INDEX_PREFIX", "seyalrun"),
    }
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
    let bind = env("BIND", "0.0.0.0:8105");
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        use std::io::{Read, Write};
        let port = bind.rsplit(':').next().unwrap_or("8105");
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
                &env("LOG_PATH", "/var/log/seyalrun/automation-service.jsonl"),
            ))
            .init();
    }
    // Before any child can exist: a playbook or run_local script runs as this service's own user,
    // and must not be able to read the secrets out of /proc/<this pid>/environ.
    if !exec::harden_process() {
        tracing::warn!("could not mark the process non-dumpable: child processes can read this service's environment through /proc");
    }
    let cfg = load_cfg();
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
    let state: S = std::sync::Arc::new(AppState::new(db, cfg));
    let _ = state.executors.set(exec::Registry::builtin());
    tracing::info!(
        "executors loaded: {:?}",
        state.registry().names()
    );

    // First and on its own: deploys start this service before running its migrations, so the
    // seeding below may fail on a new column, and this must not fail with it.
    if let Err(e) = posture::reconcile_interrupted(&state).await {
        tracing::error!("interrupted posture runs could not be reconciled: {e:?}");
    }
    if let Err(e) = posture::seed_default_templates(&state).await {
        tracing::error!("default template seed failed: {e:?}");
    }
    if let Err(e) = posture::seed_posture_templates(&state).await {
        tracing::error!("posture template seed failed: {e:?}");
    }
    let sched = tokio::spawn(scheduler::scheduler_loop(state.clone()));
    let hk = tokio::spawn(housekeeping::housekeeping_loop(state.clone()));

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
    sched.abort();
    hk.abort();
}
