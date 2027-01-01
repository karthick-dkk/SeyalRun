//! Rust port of core/services/terminal-service (FastAPI, port 8103): SSH sessions over WebSocket,
//! session lifecycle REST, SFTP, live supervision, command filters, access-expiry watch.
//!
//! Same routes, headers, status codes, WebSocket close codes and JSON shapes as the Python service,
//! same database (Alembic still owns the schema). Differences are listed in rust/README.md and
//! printed as KNOWN-DIFF by rust/parity/run_terminal_parity.sh.

#[allow(dead_code)]
mod fapi;
mod db;
mod docs_routes;
mod expiry;
mod log;
mod pyjwt;
#[allow(dead_code)]
mod pyval;
mod regexpy;
mod rest;
mod sftp;
mod spectate;
mod ssh;
mod term;
mod up;
mod zmodem;

use axum::{
    body::Body,
    extract::{ws::WebSocketUpgrade, ConnectInfo, FromRequestParts, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use fapi::{Fail, Res};
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};
use tokio::sync::{mpsc, watch};

pub const SERVICE: &str = "terminal-service";

pub struct Cfg {
    pub service_jwt_secret: String,
    pub gateway_signing_pub: String,
    pub terminal_signing_key: String,
    pub ssh_known_hosts_path: String,
    pub identity_url: String,
    pub inventory_url: String,
    pub recording_url: String,
    pub sftp_root: String,
    pub recording_max_frames: usize,
    pub policy_refresh_seconds: f64,
    pub ssh_shell_timeout: f64,
    pub idle_timeout_seconds: i64,
    pub pending_reap_seconds: i64,
}

/// asyncio.Event: set once, any number of waiters.
pub struct Event {
    tx: watch::Sender<bool>,
}
impl Event {
    pub fn new() -> Arc<Self> {
        Arc::new(Event {
            tx: watch::channel(false).0,
        })
    }
    pub fn set(&self) {
        self.tx.send_replace(true);
    }
    pub fn is_set(&self) -> bool {
        *self.tx.borrow()
    }
    pub async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub started: SystemTime,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    /// session id -> terminate event (DELETE /ssh/sessions/{id} sets it, the WS handler awaits it).
    pub terminate_events: Mutex<HashMap<String, Arc<Event>>>,
    /// session id -> how many WS handlers hold its terminate event (`_event_holders`): a second
    /// connection to the same session shares the event, and it leaves the registry with its last
    /// holder.
    pub terminate_holders: Mutex<HashMap<String, usize>>,
    /// session id -> the user whose session it is, while a handler of it is alive
    /// (`_event_owners`). terminate-by-user goes by this, not by the row's status.
    pub terminate_owners: Mutex<HashMap<String, String>>,
    /// spectator's user id -> one "leave now" event per spectate socket of theirs (`_watchers`).
    pub watchers: Mutex<HashMap<String, Vec<(u64, Arc<Event>)>>>,
    /// session id -> spectators (each a channel into that spectator's socket task).
    pub spectators: Mutex<HashMap<String, Vec<(u64, mpsc::UnboundedSender<String>)>>>,
    /// session id -> the live SSH connection SFTP rides on.
    pub conns: Mutex<HashMap<String, Arc<ssh::Conn>>>,
    /// session id -> supervision handles.
    pub controls: Mutex<HashMap<String, Arc<term::Control>>>,
    pub next_id: AtomicU64,
    /// Terminal handlers that are running, or whose recording is still being sent (term::Unsaved).
    pub unsaved: AtomicUsize,
}
pub type S = Arc<AppState>;

fn env(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}
fn env_raw(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}
fn require(k: &str) -> String {
    let v = std::env::var(k).unwrap_or_default();
    if v.trim().is_empty() {
        eprintln!("Refusing to start: required secret(s) unset or empty: {k}.");
        std::process::exit(1);
    }
    v
}
fn num<T: std::str::FromStr>(k: &str, d: &str) -> T {
    match env(k, d).trim().parse::<T>() {
        Ok(v) => v,
        Err(_) => {
            eprintln!("Refusing to start: {k} is not a valid number.");
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------- the HTTP request as the routes see it

pub struct Req {
    pub method: Method,
    /// Percent-decoded path, as uvicorn puts it in scope["path"].
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: HeaderMap,
    pub peer: Option<IpAddr>,
    pub params: Vec<String>,
}

impl Req {
    /// Starlette `request.headers.get`: the first value, latin-1.
    pub fn h(&self, name: &str) -> Option<String> {
        fapi::header_str(&self.headers, name)
    }
    /// A query parameter; the last occurrence wins (Starlette's multidict).
    pub fn q(&self, name: &str) -> Option<String> {
        self.query
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum R {
    Health,
    Metrics,
    Plugins,
    Hosts,
    Creds,
    CreateSess,
    ListSess,
    GetSess,
    SessCmds,
    DelSess,
    TermByUser,
    InternalSess,
    SftpList,
    SftpDownload,
    SftpUpload,
    SftpMkdir,
    SftpRename,
    SftpRm,
    OpenApi,
    Docs,
    DocsRedirect,
    Redoc,
}

/// In registration order (the first path match with another method answers 405, as Starlette).
const ROUTES: &[(&str, &str, R)] = &[
    // FastAPI's docs routes (docs_routes.rs): registered first, GET and HEAD.
    ("GET", "/openapi.json", R::OpenApi),
    ("HEAD", "/openapi.json", R::OpenApi),
    ("GET", "/docs", R::Docs),
    ("HEAD", "/docs", R::Docs),
    ("GET", "/docs/oauth2-redirect", R::DocsRedirect),
    ("HEAD", "/docs/oauth2-redirect", R::DocsRedirect),
    ("GET", "/redoc", R::Redoc),
    ("HEAD", "/redoc", R::Redoc),
    ("GET", "/api/v1/ssh/hosts", R::Hosts),
    ("GET", "/api/v1/ssh/credentials", R::Creds),
    ("POST", "/api/v1/ssh/sessions", R::CreateSess),
    ("GET", "/api/v1/ssh/sessions", R::ListSess),
    ("GET", "/api/v1/ssh/sessions/{}", R::GetSess),
    ("GET", "/api/v1/ssh/sessions/{}/commands", R::SessCmds),
    ("DELETE", "/api/v1/ssh/sessions/{}", R::DelSess),
    (
        "POST",
        "/api/v1/internal/ssh/sessions/terminate-by-user",
        R::TermByUser,
    ),
    ("GET", "/api/v1/internal/sessions/{}", R::InternalSess),
    ("GET", "/api/v1/sftp/{}/list", R::SftpList),
    ("GET", "/api/v1/sftp/{}/download", R::SftpDownload),
    ("POST", "/api/v1/sftp/{}/upload", R::SftpUpload),
    ("POST", "/api/v1/sftp/{}/mkdir", R::SftpMkdir),
    ("POST", "/api/v1/sftp/{}/rename", R::SftpRename),
    ("DELETE", "/api/v1/sftp/{}/rm", R::SftpRm),
    ("GET", "/health", R::Health),
    ("GET", "/metrics", R::Metrics),
    ("GET", "/api/v1/internal/plugins", R::Plugins),
];

fn match_path(pattern: &str, path: &str) -> Option<Vec<String>> {
    let (mut ps, mut xs) = (pattern.split('/'), path.split('/'));
    let mut out = vec![];
    loop {
        match (ps.next(), xs.next()) {
            (None, None) => return Some(out),
            (Some("{}"), Some(x)) if !x.is_empty() => out.push(x.to_string()),
            (Some(p), Some(x)) if p == x => {}
            _ => return None,
        }
    }
}

enum Found {
    Hit(R, Vec<String>),
    WrongMethod(&'static str),
    No,
}

fn find(method: &Method, path: &str) -> Found {
    let mut partial = None;
    for (m, pat, r) in ROUTES {
        if let Some(p) = match_path(pat, path) {
            if method.as_str() == *m {
                return Found::Hit(*r, p);
            }
            partial.get_or_insert(*m);
        }
    }
    match partial {
        Some(m) => Found::WrongMethod(m),
        None => Found::No,
    }
}

fn decode_path(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned()
}

fn is_ws_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

async fn entry(
    State(s): State<S>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (mut parts, body) = req.into_parts();
    // Outermost layer (GatewayIdentity): inbound X-User-* headers are always removed and put back
    // only from a verified X-Gateway-Identity token. A refusal is 403/503 for HTTP and a rejected
    // handshake (403) for WebSocket.
    let ws = is_ws_upgrade(&parts.headers);
    // The token is good for this request only: its method and path (L-6; an upgrade is a GET).
    let (gw_method, gw_path) = (parts.method.as_str().to_string(), parts.uri.path().to_string());
    match sr_servicetoken::gateway::apply_gateway_identity(
        &mut parts.headers,
        SERVICE,
        &s.cfg.gateway_signing_pub,
        &gw_method,
        &gw_path,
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
            if ws {
                return refuse_ws();
            }
            // The middleware writes its own body with json.dumps defaults (", " and ": "), not the
            // compact form the routes use.
            let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            let mut resp = Response::new(Body::from(pyval::dumps_db(&json!({ "detail": r.detail }))));
            *resp.status_mut() = status;
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
            return resp;
        }
    }
    let path = decode_path(parts.uri.path());
    let query: Vec<(String, String)> = form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if ws {
        let sid = ws_target(&path);
        let Some((sid, spectate)) = sid else {
            return refuse_ws();
        };
        let headers = parts.headers.clone();
        let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &s).await else {
            return refuse_ws();
        };
        let upgrade = upgrade.max_message_size(16 * 1024 * 1024).max_frame_size(16 * 1024 * 1024);
        return if spectate {
            spectate::route(s, upgrade, headers, sid).await
        } else {
            term::route(s, upgrade, headers, query, sid)
        };
    }

    s.requests.fetch_add(1, Ordering::Relaxed);
    let resp = dispatch(&s, parts, body, path, query, Some(peer.ip())).await;
    // Python's counter sees responses, not exceptions: an unhandled error is not counted.
    if resp.status().is_server_error() && resp.extensions().get::<fapi::UnhandledMarker>().is_none() {
        s.errors.fetch_add(1, Ordering::Relaxed);
    }
    resp
}

/// `/ws/ssh/{id}` (false) or `/ws/ssh/{id}/spectate` (true).
fn ws_target(path: &str) -> Option<(String, bool)> {
    if let Some(p) = match_path("/ws/ssh/{}", path) {
        return Some((p[0].clone(), false));
    }
    match_path("/ws/ssh/{}/spectate", path).map(|p| (p[0].clone(), true))
}

/// Closing before accept(): the client sees the handshake rejected with 403.
pub fn refuse_ws() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FORBIDDEN;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
    r
}

async fn dispatch(
    s: &S,
    parts: axum::http::request::Parts,
    body: Body,
    path: String,
    query: Vec<(String, String)>,
    peer: Option<IpAddr>,
) -> Response {
    let (r, params) = match find(&parts.method, &path) {
        Found::Hit(r, p) => (r, p),
        Found::WrongMethod(allow) => {
            let mut resp = fapi::detail_response(405, "Method Not Allowed");
            resp.headers_mut().insert(header::ALLOW, allow.parse().unwrap());
            return resp;
        }
        Found::No => {
            // Starlette redirect_slashes: the same path with the slash toggled, if that one exists.
            if path != "/" {
                let alt = match path.strip_suffix('/') {
                    Some(p) => p.to_string(),
                    None => format!("{path}/"),
                };
                if ROUTES.iter().any(|(_, pat, _)| match_path(pat, &alt).is_some()) {
                    let host = parts
                        .headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("localhost");
                    let q = parts
                        .uri
                        .query()
                        .map(|q| format!("?{q}"))
                        .unwrap_or_default();
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::TEMPORARY_REDIRECT;
                    resp.headers_mut().insert(
                        header::LOCATION,
                        format!("http://{host}{alt}{q}").parse().unwrap(),
                    );
                    return resp;
                }
            }
            return fapi::detail_response(404, "Not Found");
        }
    };
    let req = Req {
        method: parts.method.clone(),
        path,
        query,
        headers: parts.headers.clone(),
        peer,
        params,
    };
    let res: Res<Response> = match r {
        R::OpenApi | R::Docs | R::DocsRedirect | R::Redoc => Ok(docs_routes::serve(r)),
        R::Health => Ok(rest::health(s).await),
        R::Metrics => Ok(rest::metrics(s)),
        R::Plugins => rest::plugins(s, &req),
        R::Hosts => rest::hosts(s, &req).await,
        R::Creds => rest::credentials(s, &req).await,
        R::CreateSess => match read_body(body).await {
            Ok(b) => rest::create_session(s, &req, b).await,
            Err(f) => Err(f),
        },
        R::ListSess => rest::list_sessions(s, &req).await,
        R::GetSess => rest::get_session(s, &req).await,
        R::SessCmds => rest::session_commands(s, &req).await,
        R::DelSess => rest::terminate_session(s, &req).await,
        R::TermByUser => rest::terminate_by_user(s, &req).await,
        R::InternalSess => rest::internal_session(s, &req).await,
        R::SftpList => sftp::list_dir(s, &req).await,
        R::SftpDownload => sftp::download(s, &req).await,
        R::SftpUpload => sftp::upload(s, &req, body).await,
        R::SftpMkdir => match read_body(body).await {
            Ok(b) => sftp::mkdir(s, &req, b).await,
            Err(f) => Err(f),
        },
        R::SftpRename => match read_body(body).await {
            Ok(b) => sftp::rename(s, &req, b).await,
            Err(f) => Err(f),
        },
        R::SftpRm => sftp::remove(s, &req).await,
    };
    match res {
        Ok(r) => r,
        Err(f) => f.into_response(),
    }
}

/// JSON request bodies are read whole (Python reads them whole too); bounded so a client cannot
/// make the service buffer without limit.
const MAX_JSON_BODY: usize = 64 * 1024 * 1024;

async fn read_body(body: Body) -> Res<axum::body::Bytes> {
    axum::body::to_bytes(body, MAX_JSON_BODY)
        .await
        .map_err(|_| Fail::Http(413, "Request Entity Too Large".into()))
}

fn app(state: S) -> Router {
    Router::new().fallback(entry).with_state(state)
}

// ---------------------------------------------------------------- background: stuck "pending" sessions

async fn reap_pending_loop(s: S) {
    loop {
        if let Err(e) = db::reap_pending(&s.db, s.cfg.pending_reap_seconds).await {
            tracing::error!("pending-session reaper error: {e}");
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let port = std::env::var("BIND")
        .ok()
        .and_then(|b| b.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()))
        .unwrap_or(8103);
    let ok = std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(3),
    )
    .and_then(|mut c| {
        c.set_read_timeout(Some(Duration::from_secs(4)))?;
        c.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
        let mut b = String::new();
        c.read_to_string(&mut b)?;
        Ok(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
    })
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

/// Worker stack: request bodies and WebSocket frames may nest up to pyval's MAX_DEPTH levels and
/// parsing, cloning, dumping and dropping all recurse. Reserved lazily, so free at rest.
const WORKER_STACK: usize = 64 * 1024 * 1024;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        healthcheck();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_STACK)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            std::process::exit(1);
        }
    };
    rt.block_on(async_main());
}

async fn async_main() {
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(format!(
                "{},russh=warn,sqlx=warn,hyper=warn,reqwest=warn,h2=warn,rustls=warn",
                env("LOG_LEVEL", "info").to_lowercase()
            )))
            .with(log::JsonLines::new(
                SERVICE,
                &env("LOG_PATH", "/var/log/seyalrun/terminal-service.jsonl"),
            ))
            .init();
    }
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
        .host(&env("DB_HOST", "127.0.0.1"))
        .port(num("DB_PORT", "5432"))
        .username(&env("DB_USER", "seyalrun"))
        .password(&require("DB_PASSWORD"))
        .database(&env("TERMINAL_DB_NAME", "seyalrun_terminal"))
        .ssl_mode(ssl);
    let db = PgPoolOptions::new()
        .max_connections(30)
        .connect_lazy_with(opts);
    let cfg = Cfg {
        service_jwt_secret: require("SERVICE_JWT_SECRET"),
        gateway_signing_pub: env_raw("GATEWAY_SIGNING_PUB", ""),
        terminal_signing_key: env_raw("TERMINAL_SIGNING_KEY", ""),
        ssh_known_hosts_path: env_raw("SSH_KNOWN_HOSTS_PATH", ""),
        identity_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
        inventory_url: env("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
        recording_url: env("RECORDING_SERVICE_URL", "http://recording-service:8104"),
        sftp_root: env_raw("SFTP_ROOT", "/tmp"),
        recording_max_frames: num("TERMINAL_RECORDING_MAX_FRAMES", "20000"),
        policy_refresh_seconds: num("TERMINAL_POLICY_REFRESH_SECONDS", "60"),
        ssh_shell_timeout: num("SSH_SHELL_TIMEOUT", "30.0"),
        idle_timeout_seconds: num("IDLE_TIMEOUT_SECONDS", "180"),
        pending_reap_seconds: num("PENDING_REAP_SECONDS", "120"),
    };
    let state: S = Arc::new(AppState {
        db,
        cfg,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client"),
        started: SystemTime::now(),
        requests: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        terminate_events: Mutex::new(HashMap::new()),
        terminate_holders: Mutex::new(HashMap::new()),
        terminate_owners: Mutex::new(HashMap::new()),
        watchers: Mutex::new(HashMap::new()),
        spectators: Mutex::new(HashMap::new()),
        conns: Mutex::new(HashMap::new()),
        controls: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
        unsaved: AtomicUsize::new(0),
    });
    if state.cfg.ssh_known_hosts_path.trim().is_empty() {
        tracing::warn!("SSH host-key verification disabled (SSH_KNOWN_HOSTS_PATH unset) — MITM risk");
    }
    tokio::spawn(reap_pending_loop(state.clone()));
    let listener = tokio::net::TcpListener::bind(env("BIND", "0.0.0.0:8103"))
        .await
        .expect("bind");
    let stopping = stop_signal_then_save(state.clone());
    let serving = axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<SocketAddr>(),
    );
    tokio::select! {
        r = async { serving.await } => r.expect("serve"),
        _ = stopping => {}
    }
}

/// On SIGTERM (stop, restart, upgrade): end every live session as a termination does and
/// wait until its recording is stored. Without this the process is killed with the
/// recordings still in memory. Below the compose files' stop_grace_period.
async fn stop_signal_then_save(s: S) {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut t) => {
            tokio::select! { _ = t.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    save_and_end(&s, std::time::Duration::from_secs(25)).await;
}

/// `true` when nothing was left unsaved within `limit`.
async fn save_and_end(s: &S, limit: std::time::Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    tracing::info!("stopping: {} terminal session(s) to end and save", s.unsaved.load(Ordering::SeqCst));
    while s.unsaved.load(Ordering::SeqCst) > 0 {
        if std::time::Instant::now() > until {
            tracing::error!("stopping with {} recording(s) not saved", s.unsaved.load(Ordering::SeqCst));
            return false;
        }
        // every turn: a session may have connected since the last one
        let live: Vec<_> = s.terminate_events.lock().unwrap().values().cloned().collect();
        for ev in live {
            ev.set();
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    true
}

pub fn value_u64(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
