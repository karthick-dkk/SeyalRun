//! Rust port of core/services/identity-service (FastAPI, port 8101).
//!
//! Same routes, headers, status codes, JSON shapes and database (Alembic keeps owning the
//! schema). Routing follows Starlette, not axum: routes are tried in registration order, the
//! first FULL (path+method) match wins, a path match with another method is a 405, and a
//! missing/extra trailing slash is a 307 redirect. See `Router`.

#![allow(dead_code)]
mod alerts;
mod audit;
mod authdeps;
mod cli;
mod docs_routes;
mod fapi;
mod lockout;
mod log;
mod mailer;
mod pyval;
mod r_audit_tokens;
mod r_auth;
mod r_authz;
mod r_internal;
mod r_settings;
mod r_users;
mod rbac;
mod security;
mod seed;
mod store;
mod x_authz;
mod x_internal;
mod x_settings;
mod x_users;
mod sessions;
mod util;
mod vault;

use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router as AxRouter,
};
use bytes::Bytes;
use fapi::{Fail, Res};
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "identity-service";
pub const API: &str = "/api/v1";

pub struct Cfg {
    pub jwt_secret: String,
    pub redis_url: String,
    pub session_idle_minutes: i64,
    pub service_jwt_secret: String,
    pub gateway_signing_pub: String,
    /// Public keys of `authdeps::ZABBIX_SETTINGS_CALLERS`.
    pub zabbix_settings_keys: std::collections::BTreeMap<String, String>,
    pub identity_signing_key: String,
    pub vault_field_secret: String,
    pub api_token_pepper: String,
    pub za_vault_password: String,
    pub za_vault_salt: String,
    pub kms_provider: String,
    pub zabbix_api_url: String,
    pub zabbix_api_token: String,
    pub zabbix_module_secret: String,
    pub jumpserver_api_url: String,
    pub jumpserver_ca_bundle: String,
    pub inventory_service_url: String,
    pub automation_service_url: String,
    pub terminal_service_url: String,
    pub frontend_origin: String,
    pub audit_log_retention_days: i64,
    /// Longest life of a Personal Access Token in days; 0 = no limit (review L-2).
    pub pat_max_lifetime_days: i64,
    pub seed_admin_username: String,
    pub login_max_failures: i64,
    pub login_lockout_seconds: i64,
    pub login_attempt_window_seconds: i64,
    pub login_spike_threshold: i64,
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub redis: redis::Client,
    pub rconn: tokio::sync::OnceCell<redis::aio::ConnectionManager>,
    pub started: Instant,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    /// Zabbix SSO codes are held in-process, as in Python (plugins/idp/zabbix_sso.py).
    pub sso_codes: Mutex<HashMap<String, (String, i64, f64)>>,
    /// Vault readiness cache (vault.py::require_vault_open), monotonic seconds of last ok.
    pub vault_ready_at: Mutex<Option<Instant>>,
}
pub type S = Arc<AppState>;

impl AppState {
    pub fn new(db: PgPool, cfg: Cfg) -> Self {
        let redis = redis::Client::open(cfg.redis_url.as_str())
            .unwrap_or_else(|_| redis::Client::open("redis://127.0.0.1:1/0").unwrap());
        AppState {
            db,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
            cfg,
            redis,
            rconn: tokio::sync::OnceCell::new(),
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            sso_codes: Mutex::new(HashMap::new()),
            vault_ready_at: Mutex::new(None),
        }
    }
}

// ------------------------------------------------------------------ request model

/// One request after Starlette-style decoding. Handlers get this and the shared state.
pub struct Req {
    pub method: String,
    pub headers: HeaderMap,
    /// Decoded path (as uvicorn hands it to Starlette).
    pub path: String,
    /// Values of the `{param}` segments, in order of appearance in the route path.
    pub params: Vec<String>,
    /// `parse_qsl(keep_blank_values=True)`.
    pub query: Vec<(String, String)>,
    pub raw_query: String,
    pub body: Bytes,
    /// Peer socket address (`request.client.host`).
    pub peer: String,
}

impl Req {
    /// Starlette `Headers.get`: first value, latin-1.
    pub fn header(&self, name: &str) -> Option<String> {
        fapi::header_str(&self.headers, name)
    }
    /// FastAPI scalar query param: the LAST occurrence wins.
    pub fn q(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn param(&self, i: usize) -> &str {
        &self.params[i]
    }
}

pub type HResult = Res<Response>;
type BoxFut = Pin<Box<dyn Future<Output = HResult> + Send>>;
type Handler = Arc<dyn Fn(S, Req) -> BoxFut + Send + Sync>;

enum Seg {
    Lit(String),
    Param,
}
struct Route {
    methods: Vec<&'static str>,
    path: String,
    segs: Vec<Seg>,
    h: Handler,
}

/// Starlette-style router: registration order matters.
#[derive(Default)]
pub struct Router {
    routes: Vec<Route>,
}

impl Router {
    pub fn add<F, Fut>(&mut self, methods: &[&'static str], path: &str, f: F)
    where
        F: Fn(S, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HResult> + Send + 'static,
    {
        // FastAPI's APIRoute does not add HEAD to a GET route (only Starlette's plain Route does):
        // HEAD on any of these answers 405 with `Allow: GET`.
        let ms: Vec<&'static str> = methods.to_vec();
        let segs = path
            .split('/')
            .map(|s| {
                if s.starts_with('{') && s.ends_with('}') {
                    Seg::Param
                } else {
                    Seg::Lit(s.to_string())
                }
            })
            .collect();
        self.routes.push(Route {
            methods: ms,
            path: path.to_string(),
            segs,
            h: Arc::new(move |s, r| Box::pin(f(s, r))),
        });
    }
    pub fn get<F, Fut>(&mut self, path: &str, f: F)
    where
        F: Fn(S, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HResult> + Send + 'static,
    {
        self.add(&["GET"], path, f)
    }
    pub fn post<F, Fut>(&mut self, path: &str, f: F)
    where
        F: Fn(S, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HResult> + Send + 'static,
    {
        self.add(&["POST"], path, f)
    }
    pub fn put<F, Fut>(&mut self, path: &str, f: F)
    where
        F: Fn(S, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HResult> + Send + 'static,
    {
        self.add(&["PUT"], path, f)
    }
    pub fn delete<F, Fut>(&mut self, path: &str, f: F)
    where
        F: Fn(S, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HResult> + Send + 'static,
    {
        self.add(&["DELETE"], path, f)
    }

    /// `METHOD path-template` per line, registration order (rust/parity/identity_routes_diff.py).
    pub fn dump(&self) -> String {
        let mut out = String::new();
        for r in &self.routes {
            for m in r.methods.iter().filter(|m| **m != "HEAD") {
                out.push_str(&format!("{m} {}\n", r.path));
            }
        }
        out
    }

    fn matches(route: &Route, path: &str) -> Option<Vec<String>> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != route.segs.len() {
            return None;
        }
        let mut params = Vec::new();
        for (seg, part) in route.segs.iter().zip(parts) {
            match seg {
                Seg::Lit(l) => {
                    if l != part {
                        return None;
                    }
                }
                Seg::Param => {
                    if part.is_empty() {
                        return None;
                    }
                    params.push(part.to_string());
                }
            }
        }
        Some(params)
    }

    /// (first full match, first partial match's methods)
    fn find(&self, method: &str, path: &str) -> (Option<(Handler, Vec<String>)>, Option<Vec<&'static str>>) {
        let mut partial = None;
        for r in &self.routes {
            if let Some(p) = Self::matches(r, path) {
                if r.methods.contains(&method) {
                    return (Some((r.h.clone(), p)), None);
                }
                if partial.is_none() {
                    partial = Some(r.methods.clone());
                }
            }
        }
        (None, partial)
    }
}

/// Python `urllib.parse.parse_qsl(qs, keep_blank_values=True)`.
fn parse_qsl(qs: &str) -> Vec<(String, String)> {
    let dec = |s: &str| {
        let s = s.replace('+', " ");
        percent_encoding::percent_decode_str(&s)
            .decode_utf8_lossy()
            .into_owned()
    };
    qs.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (dec(k), dec(v)),
            None => (dec(p), String::new()),
        })
        .collect()
}

pub struct Shared {
    st: S,
    router: Router,
}

async fn entry(
    State(sh): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    mut headers: HeaderMap,
    body: Body,
) -> Response {
    let st = &sh.st;
    // GatewayIdentity is the outermost middleware: X-User-* come back only from a verified token.
    // The token is good for this request only: its method and path (L-6).
    match sr_servicetoken::gateway::apply_gateway_identity(
        &mut headers,
        SERVICE,
        &st.cfg.gateway_signing_pub,
        method.as_str(),
        uri.path(),
    ) {
        Ok(dropped) => {
            if !dropped.is_empty() {
                tracing::warn!(
                    "dropped identity headers sent without a gateway signature: {}",
                    dropped.join(",")
                );
            }
        }
        Err(r) => {
            tracing::warn!("refused a gateway identity token: {}", r.detail);
            let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            return fapi::detail_response(status.as_u16(), &r.detail);
        }
    }
    let bytes = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return fapi::detail_response(413, "Request Entity Too Large"),
    };
    st.requests.fetch_add(1, Ordering::Relaxed);
    let resp = dispatch(&sh, method.as_str(), &uri, headers, bytes, peer).await;
    if resp.status().is_server_error() && resp.extensions().get::<fapi::UnhandledMarker>().is_none() {
        st.errors.fetch_add(1, Ordering::Relaxed);
    }
    resp
}

async fn dispatch(
    sh: &Arc<Shared>,
    method: &str,
    uri: &Uri,
    headers: HeaderMap,
    body: Bytes,
    peer: SocketAddr,
) -> Response {
    let raw_path = uri.path();
    let path = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .into_owned();
    let raw_query = uri.query().unwrap_or("").to_string();
    let (full, partial) = sh.router.find(method, &path);
    if let Some((h, params)) = full {
        let req = Req {
            method: method.to_string(),
            headers,
            path,
            params,
            query: parse_qsl(&raw_query),
            raw_query,
            body,
            peer: peer.ip().to_string(),
        };
        return match h(sh.st.clone(), req).await {
            Ok(r) => r,
            Err(f) => f.into_response(),
        };
    }
    if let Some(ms) = partial {
        let mut r = fapi::detail_response(405, "Method Not Allowed");
        r.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_str(&ms.join(", ")).unwrap(),
        );
        return r;
    }
    // redirect_slashes
    let alt = if let Some(p) = path.strip_suffix('/') {
        p.to_string()
    } else {
        format!("{path}/")
    };
    if alt != path {
        let (f2, p2) = sh.router.find(method, &alt);
        let any = f2.is_some() || p2.is_some();
        // Starlette matches on ANY method here (Match.FULL or PARTIAL)
        if any {
            let host = fapi::header_str(&headers, "host").unwrap_or_default();
            let mut loc = format!("http://{host}{alt}");
            if !raw_query.is_empty() {
                loc.push('?');
                loc.push_str(&raw_query);
            }
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
            if let Ok(v) = HeaderValue::from_str(&loc) {
                r.headers_mut().insert(header::LOCATION, v);
            }
            return r;
        }
    }
    fapi::detail_response(404, "Not Found")
}

// ------------------------------------------------------------------ app-level routes

async fn health(s: S, _r: Req) -> HResult {
    let db_ok = sqlx::query("SELECT 1").execute(&s.db).await.is_ok();
    let redis_ok = sessions::ping(&s).await;
    let ok = db_ok && redis_ok;
    Ok(fapi::json_response(
        200,
        &json!({"status": if ok {"ok"} else {"degraded"}, "service": SERVICE, "db": db_ok, "redis": redis_ok}),
    ))
}

async fn metrics(s: S, _r: Req) -> HResult {
    let up = s.started.elapsed().as_secs_f64();
    Ok(fapi::json_response(
        200,
        &json!({
            "requests_total": s.requests.load(Ordering::Relaxed),
            "errors_total": s.errors.load(Ordering::Relaxed),
            "uptime_seconds": (up * 100.0).round() / 100.0,
        }),
    ))
}

async fn internal_plugins(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mk = |name: &str, module: &str, class: &str| {
        json!({
            "axis": "idp", "axis_label": "Identity providers", "name": name,
            "service": SERVICE, "module": module, "class": class,
            "summary": "Authenticates a user and optionally syncs identity from an external source.",
            "togglable": true, "locked_reason": "",
        })
    };
    Ok(fapi::json_response(
        200,
        &json!({"service": SERVICE, "plugins": [
            mk("jumpserver", "app.plugins.idp.jumpserver", "JumpServerProvider"),
            mk("local", "app.plugins.idp.local", "LocalIdentityProvider"),
            mk("zabbix_sso", "app.plugins.idp.zabbix_sso", "ZabbixSSOProvider"),
        ]}),
    ))
}

pub fn build_router() -> Router {
    let mut r = Router::default();
    docs_routes::register(&mut r); // FastAPI.__init__ registers the docs routes before any router
    // Same order as app.include_router(...) in main.py.
    r_auth::register_auth(&mut r);
    r_auth::register_my_access(&mut r);
    r_users::register(&mut r);
    r_authz::register_access_requests(&mut r);
    r_authz::register_host_tree(&mut r);
    r_authz::register_authorizations(&mut r);
    r_authz::register_command_filters(&mut r);
    r_authz::register_login_acls(&mut r);
    r_audit_tokens::register_tokens(&mut r);
    r_audit_tokens::register_audit(&mut r);
    r_settings::register_settings(&mut r);
    r_settings::register_mail_settings(&mut r);
    r_internal::register(&mut r);
    r_authz::register_access_review(&mut r);
    r_settings::register_modules(&mut r);
    r_settings::register_modules_internal(&mut r);
    r_settings::register_integrations(&mut r);
    r_settings::register_integrations_internal(&mut r);
    r.get("/health", health);
    r.get("/metrics", metrics);
    r.get("/api/v1/internal/plugins", internal_plugins);
    r
}

pub fn app(state: S) -> AxRouter {
    let sh = Arc::new(Shared {
        st: state,
        router: build_router(),
    });
    AxRouter::new().fallback(entry).with_state(sh)
}

// ------------------------------------------------------------------ startup

fn env(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}
fn env_raw(k: &str, d: &str) -> String {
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

fn load_cfg() -> (Cfg, PgConnectOptions) {
    let names = [
        "db_password",
        "jwt_secret",
        "service_jwt_secret",
        "api_token_pepper",
        "za_vault_password",
        "za_vault_salt",
    ];
    let vals: Vec<Option<String>> = names
        .iter()
        .map(|n| std::env::var(n.to_uppercase()).ok())
        .collect();
    let fields: Vec<(&str, Option<&str>)> = names
        .iter()
        .zip(vals.iter())
        .map(|(n, v)| (*n, v.as_deref()))
        .collect();
    if let Err(e) = sr_secrets::require_secrets(&fields) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    if env("DB_ENGINE", "postgres") != "postgres" {
        eprintln!("Refusing to start: this build supports DB_ENGINE=postgres only.");
        std::process::exit(1);
    }
    if env("JWT_ALGORITHM", "HS256") != "HS256" {
        eprintln!("Refusing to start: this build supports JWT_ALGORITHM=HS256 only.");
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
        .host(&env("DB_HOST", "127.0.0.1"))
        .port(env("DB_PORT", "5432").parse().unwrap_or(5432))
        .username(&env("DB_USER", "seyalrun"))
        .password(&env_raw("DB_PASSWORD", ""))
        .database(&env("IDENTITY_DB_NAME", "seyalrun_identity"))
        .ssl_mode(ssl);
    let cfg = Cfg {
        jwt_secret: env_raw("JWT_SECRET", ""),
        redis_url: env("REDIS_URL", "redis://redis:6379/0"),
        session_idle_minutes: env_int("SESSION_IDLE_MINUTES", 30),
        service_jwt_secret: env_raw("SERVICE_JWT_SECRET", ""),
        gateway_signing_pub: env_raw("GATEWAY_SIGNING_PUB", ""),
        zabbix_settings_keys: sr_servicetoken::signed::public_keys_from_env(authdeps::ZABBIX_SETTINGS_CALLERS),
        identity_signing_key: env_raw("IDENTITY_SIGNING_KEY", ""),
        vault_field_secret: env_raw("VAULT_FIELD_SECRET", ""),
        api_token_pepper: env_raw("API_TOKEN_PEPPER", ""),
        za_vault_password: env_raw("ZA_VAULT_PASSWORD", ""),
        za_vault_salt: env_raw("ZA_VAULT_SALT", ""),
        kms_provider: env_raw("KMS_PROVIDER", "env"),
        zabbix_api_url: env_raw("ZABBIX_API_URL", ""),
        zabbix_api_token: env_raw("ZABBIX_API_TOKEN", ""),
        zabbix_module_secret: env_raw("ZABBIX_MODULE_SECRET", ""),
        jumpserver_api_url: env_raw("JUMPSERVER_API_URL", ""),
        jumpserver_ca_bundle: env_raw("JUMPSERVER_CA_BUNDLE", ""),
        inventory_service_url: env_raw("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
        automation_service_url: env_raw("AUTOMATION_SERVICE_URL", "http://automation-service:8105"),
        terminal_service_url: env_raw("TERMINAL_SERVICE_URL", "http://terminal-service:8103"),
        frontend_origin: env_raw("FRONTEND_ORIGIN", ""),
        audit_log_retention_days: env_int("AUDIT_LOG_RETENTION_DAYS", 180),
        pat_max_lifetime_days: env_int("PAT_MAX_LIFETIME_DAYS", 90),
        seed_admin_username: env_raw("SEED_ADMIN_USERNAME", "Admin"),
        login_max_failures: env_int("LOGIN_MAX_FAILURES", 5),
        login_lockout_seconds: env_int("LOGIN_LOCKOUT_SECONDS", 900),
        login_attempt_window_seconds: env_int("LOGIN_ATTEMPT_WINDOW_SECONDS", 900),
        login_spike_threshold: env_int("LOGIN_SPIKE_THRESHOLD", 3),
    };
    (cfg, opts)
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
    let bind = env("BIND", "0.0.0.0:8101");
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        use std::io::{Read, Write};
        let port = bind.rsplit(':').next().unwrap_or("8101");
        let ok = format!("127.0.0.1:{port}")
            .parse()
            .ok()
            .and_then(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok())
            .and_then(|mut c| {
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                c.write_all(b"GET /health HTTP/1.0\r\n\r\n").ok()?;
                let mut b = String::new();
                c.read_to_string(&mut b).ok()?;
                Some(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
            })
            .unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }
    if std::env::args().nth(1).as_deref() == Some("--routes") {
        print!("{}", build_router().dump());
        return;
    }
    // console tool with no database and no log file: the password arrives on stdin
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        std::process::exit(cli::hash_password());
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "INFO").to_lowercase()))
            .with(log::JsonLines::new(
                SERVICE,
                &env("LOG_PATH", "/var/log/seyalrun/identity-service.jsonl"),
            ))
            .init();
    }
    let (cfg, opts) = load_cfg();
    let db = PgPoolOptions::new()
        .max_connections(30)
        .connect_lazy_with(opts);
    let state: S = Arc::new(AppState::new(db, cfg));
    if std::env::args().nth(1).as_deref() == Some("--seed") {
        std::process::exit(seed::run(&state).await);
    }
    // the other host-console tools (app/modulesctl.py, the audit chain check): see cli.rs
    match std::env::args().nth(1).as_deref() {
        Some("modulesctl") => {
            let argv: Vec<String> = std::env::args().skip(2).collect();
            std::process::exit(cli::modulesctl(&state, &argv).await);
        }
        Some("audit-verify") => std::process::exit(cli::audit_verify(&state).await),
        _ => {}
    }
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

#[allow(dead_code)]
fn _unused(_: Value, _: Fail) {}
