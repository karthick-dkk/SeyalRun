//! Rust port of core/services/posture-service.
//!
//! Same port, routes, headers, status codes, JSON bodies and error `detail` text as the
//! FastAPI service, same database (Alembic still owns the schema). Routing is done by hand
//! (one catch-all handler) so 404/405/307 behave like Starlette's router.

#![allow(clippy::result_large_err)]
#![allow(clippy::too_many_arguments)]

mod audit;
mod clients;
mod deps;
mod docs_routes;
mod fapi;
mod collector;
mod db;
mod facts;
mod benchmarks;
mod bodyv;
mod compliance;
mod hosts;
mod patching;
mod patchutil;
mod proxies;
mod pystr;
mod log;
mod pyval;
mod routes;
mod scanning;
mod state;
mod feedbundle;
mod findings_core;
mod jsonstream;
mod pluginbase;
mod policy_pure;
mod refs;
mod risk;
mod rollout_core;
mod scanners;
mod scanutil;
mod serverpolicy;
mod vercmp;
mod changes;
mod changes_core;
mod changes_engine;
mod feeds;
mod findings;
mod policies;
mod policy_engine;
mod scan_api;
mod scan_engine;
mod rollout_engine;

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use fapi::{detail_response, json_response, Fail, Res, UnhandledMarker};
use regex::Regex;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use state::{AppState, AuditState, Cfg, S, SERVICE};
use std::{
    net::SocketAddr,
    sync::{atomic::Ordering, Mutex, OnceLock},
    time::Duration,
};

const MAX_BODY: usize = 32 * 1024 * 1024;
/// Room for the multipart envelope, so the upload's own limit answers first.
const FORM_OVERHEAD: usize = 1024 * 1024;

/// The two upload routes take files up to their configured size; everything else MAX_BODY.
fn body_limit(m: &str, t: &str, feed_max: i64, scan_max: i64) -> usize {
    let max = match (m, t) {
        ("POST", "/api/v1/posture/feeds/import") => feed_max,
        ("POST", "/api/v1/posture/scans/import" | "/api/v1/posture/compliance/benchmarks/import") => scan_max,
        _ => return MAX_BODY,
    };
    usize::try_from(max).unwrap_or(0).saturating_add(FORM_OVERHEAD)
}

/// Why this caller may not use an upload route. The body is held in memory, so the larger limit is
/// only for callers the handler will accept; anyone else is held to MAX_BODY.
fn upload_refusal(c: &Ctx, m: &str, t: &str) -> Option<Fail> {
    match (m, t) {
        ("POST", "/api/v1/posture/feeds/import" | "/api/v1/posture/compliance/benchmarks/import") => deps::fleet_admin(c).err(),
        ("POST", "/api/v1/posture/scans/import") => deps::admin(c).err(),
        _ => None,
    }
}

pub struct Ctx {
    pub s: S,
    pub headers: HeaderMap,
    pub query: Vec<(String, String)>,
    pub peer: Option<String>,
    pub audit: Mutex<AuditState>,
}

impl Ctx {
    /// Starlette keeps the last of a repeated query parameter.
    pub fn query_last(&self, k: &str) -> Option<String> {
        self.query.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }
    pub fn query_all(&self, k: &str) -> Vec<String> {
        self.query.iter().filter(|(n, _)| n == k).map(|(_, v)| v.clone()).collect()
    }
    /// `request.state.audit["details"] = ...`
    pub fn set_details(&self, v: Value) {
        if let Value::Object(m) = v {
            self.audit.lock().unwrap_or_else(|e| e.into_inner()).details = Some(m);
        }
    }
    pub fn mark_audited(&self) {
        self.audit.lock().unwrap_or_else(|e| e.into_inner()).audited = true;
    }
}

pub fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        if e.is_connect() {
            "ConnectTimeout"
        } else {
            "ReadTimeout"
        }
    } else if e.is_connect() {
        "ConnectError"
    } else if e.is_decode() || e.is_body() {
        "ReadError"
    } else {
        "RemoteProtocolError"
    }
}

// ---------------------------------------------------------------- routing

fn path_match(pattern: &str, path: &str) -> Option<Vec<String>> {
    let (mut p, mut q) = (pattern.split('/'), path.split('/'));
    let mut caps = vec![];
    loop {
        match (p.next(), q.next()) {
            (None, None) => return Some(caps),
            (Some(a), Some(b)) => {
                if a.starts_with('{') {
                    if b.is_empty() {
                        return None;
                    }
                    caps.push(b.to_string());
                } else if a != b {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

enum Routed {
    Hit(&'static str, &'static str, Vec<String>),
    Partial(String),
    NoMatch,
}

fn route(method: &str, path: &str) -> Routed {
    let mut first: Option<&str> = None;
    for (m, pat) in routes::ROUTES {
        if let Some(caps) = path_match(pat, path) {
            if *m == method {
                return Routed::Hit(m, pat, caps);
            }
            first.get_or_insert(m);
        }
    }
    match first {
        None => Routed::NoMatch,
        // Starlette answers with the first partially matching route (an APIRoute: its declared methods).
        Some(m) => Routed::Partial(m.to_string()),
    }
}

// ---------------------------------------------------------------- handlers

async fn health(c: &Ctx) -> Res<Response> {
    let ok = sqlx::query("SELECT 1").execute(&c.s.db).await.is_ok();
    Ok(json_response(200, &json!({ "status": if ok { "ok" } else { "degraded" }, "db": ok })))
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
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(r)
}

pub fn unported(m: &str, t: &str) -> Res<Response> {
    Ok(json_response(501, &json!({"detail": format!("UNPORTED {m} {t}")})))
}

async fn handle(c: &Ctx, m: &str, t: &str, cap: Vec<String>, raw: &[u8]) -> Res<Response> {
    if let Some(r) = docs_routes::handle(m, t) {
        return Ok(r);
    }
    if let Some(r) = hosts::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = proxies::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = patching::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = feeds::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = findings::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = policies::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = compliance::handle(c, m, t, &cap, raw).await {
        return r;
    }
    if let Some(r) = changes::handle(c, m, t, &cap, raw).await {
        return r;
    }
    match (m, t) {
        ("GET", "/health") => health(c).await,
        ("GET", "/metrics") => metrics(c).await,
        _ => unported(m, t),
    }
}

async fn dispatch(State(s): State<S>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw_path = parts.uri.path().to_string();
    let path = percent_encoding::percent_decode_str(&raw_path).decode_utf8_lossy().into_owned();
    let query: Vec<(String, String)> = form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
    let method = parts.method.as_str().to_string();
    let routed = route(&method, &path);
    let ctx = Ctx { s: s.clone(), headers: parts.headers.clone(), query, peer, audit: Mutex::new(AuditState::default()) };
    let audited_path = path.starts_with("/api/v1/") && !path.starts_with("/api/v1/internal");
    let resp = match routed {
        Routed::Hit(m, t, cap) => {
            let refusal = upload_refusal(&ctx, m, t);
            let limit = match refusal {
                Some(_) => MAX_BODY,
                None => body_limit(m, t, s.cfg.posture_feed_max_bytes, s.cfg.posture_scan_max_bytes),
            };
            let res = match axum::body::to_bytes(body, limit).await {
                Ok(raw) => {
                    // A body nested deeper than our parser goes (pyval MAX_DEPTH) but within what CPython's
                    // json accepts parses fine in Python; its validation error then echoes the input and
                    // jsonable_encoder hits RecursionError: an unhandled 500, after the dependencies ran.
                    let deep = deep_json_body(&parts.headers, &raw);
                    let res = if deep { handle(&ctx, m, t, cap, b"[]").await } else { handle(&ctx, m, t, cap, &raw).await };
                    match res {
                        Err(Fail::Validation(_)) if deep => Err(Fail::Unhandled),
                        r => r,
                    }
                }
                Err(_) => Err(refusal.unwrap_or_else(|| Fail::Http(413, "Request body too large".into()))),
            };
            match res {
                Ok(r) => r,
                Err(f) => {
                    if matches!(f, Fail::Unhandled) {
                        tracing::error!(target: "uvicorn.error", "Exception in ASGI application: {} {}", method, raw_path);
                    }
                    f.into_response()
                }
            }
        }
        Routed::Partial(allow) => {
            let mut r = detail_response(405, "Method Not Allowed");
            if let Ok(v) = HeaderValue::from_str(&allow) {
                r.headers_mut().insert(header::ALLOW, v);
            }
            r
        }
        Routed::NoMatch => redirect_or_404(&parts, &raw_path, &path),
    };
    if audited_path {
        audit_after(&ctx, &method, &path, resp.status().as_u16()).await;
    }
    resp
}

/// Max nesting of [ / { outside strings (iterative; the body may be too deep to parse).
fn json_depth(raw: &[u8]) -> usize {
    let (mut d, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &b in raw {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                d += 1;
                max = max.max(d);
            }
            b']' | b'}' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// CPython 3.12's json decoder raises RecursionError past ~9997 levels (measured in the image).
const PY_JSON_MAX_DEPTH: usize = 9990;

fn deep_json_body(h: &HeaderMap, raw: &[u8]) -> bool {
    if raw.len() < 1800 {
        return false;
    }
    let json_ct = match fapi::header_str(h, "content-type") {
        None => true,
        Some(c) => fapi::is_json_content_type(&c),
    };
    if !json_ct {
        return false;
    }
    let d = json_depth(raw);
    d > 901 && d <= PY_JSON_MAX_DEPTH
}

fn redirect_or_404(parts: &axum::http::request::Parts, raw_path: &str, path: &str) -> Response {
    if path.len() > 1 && path.ends_with('/') {
        let stripped = path.trim_end_matches('/');
        if routes::ROUTES.iter().any(|(_, pat)| path_match(pat, stripped).is_some()) {
            let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost");
            let loc = format!(
                "http://{host}{}{}",
                raw_path.trim_end_matches('/'),
                parts.uri.query().map(|q| format!("?{q}")).unwrap_or_default()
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

// ---------------------------------------------------------------- audit middleware

/// (method, pattern, action, resource_type): first match wins (app/main.py _AUDIT_ROUTES).
fn audit_table() -> &'static Vec<(&'static str, Regex, &'static str, &'static str)> {
    static T: OnceLock<Vec<(&'static str, Regex, &'static str, &'static str)>> = OnceLock::new();
    T.get_or_init(|| {
        let p = "/api/v1/posture";
        let rows: Vec<(&'static str, String, &'static str, &'static str)> = vec![
            ("GET", format!("^{p}/hosts/?$"), "posture.hosts.list", "host"),
            ("GET", format!("^{p}/hosts/([^/]+)/?$"), "posture.host.view", "host"),
            ("POST", format!("^{p}/hosts/([^/]+)/collect/?$"), "posture.host.collect", "host"),
            ("POST", format!("^{p}/collect/?$"), "posture.collect_all", "host"),
            ("GET", format!("^{p}/feeds/?$"), "posture.feeds.list", "feed_snapshot"),
            ("POST", format!("^{p}/feeds/import/?$"), "posture.feed.import", "feed_snapshot"),
            ("POST", format!("^{p}/feeds/([^/]+)/activate/?$"), "posture.feed.activate", "feed_snapshot"),
            ("GET", format!("^{p}/summary/?$"), "posture.summary.view", ""),
            ("GET", format!("^{p}/findings/?$"), "posture.findings.list", "finding"),
            ("GET", format!("^{p}/findings/summary/?$"), "posture.findings.summary", ""),
            ("GET", format!("^{p}/findings/([^/]+)/?$"), "posture.finding.view", "finding"),
            ("POST", format!("^{p}/findings/([^/]+)/status/?$"), "posture.finding.status", "finding"),
            ("GET", format!("^{p}/unmatched/?$"), "posture.unmatched.list", "unmatched"),
            ("POST", format!("^{p}/unmatched/([^/]+)/assign/?$"), "posture.unmatched.assign", "unmatched"),
            ("GET", format!("^{p}/scanners/?$"), "posture.scanners.list", "scanner"),
            ("POST", format!("^{p}/scanners/native/run/?$"), "posture.native.run", "scanner"),
            ("POST", format!("^{p}/scans/import/?$"), "posture.scan.import", "scan"),
            ("POST", format!("^{p}/hosts/([^/]+)/packages/?$"), "posture.package.op", "host"),
            ("POST", format!("^{p}/hosts/([^/]+)/reboot/?$"), "posture.host.reboot", "host"),
            ("GET", format!("^{p}/package-ops/?$"), "posture.package_ops.list", "package_op"),
            ("GET", format!("^{p}/patch-repos/?$"), "posture.patch_repo.list", "patch_repo"),
            ("POST", format!("^{p}/patch-repos/?$"), "posture.patch_repo.create", "patch_repo"),
            ("PUT", format!("^{p}/patch-repos/([^/]+)/?$"), "posture.patch_repo.update", "patch_repo"),
            ("DELETE", format!("^{p}/patch-repos/([^/]+)/?$"), "posture.patch_repo.delete", "patch_repo"),
            ("GET", format!("^{p}/patch-proxies/?$"), "posture.patch_proxy.list", "patch_proxy"),
            ("POST", format!("^{p}/patch-proxies/?$"), "posture.patch_proxy.create", "patch_proxy"),
            ("PUT", format!("^{p}/patch-proxies/([^/]+)/?$"), "posture.patch_proxy.update", "patch_proxy"),
            ("DELETE", format!("^{p}/patch-proxies/([^/]+)/?$"), "posture.patch_proxy.delete", "patch_proxy"),
            ("GET", format!("^{p}/patch-windows/?$"), "posture.patch_window.list", "patch_window"),
            ("POST", format!("^{p}/patch-windows/?$"), "posture.patch_window.create", "patch_window"),
            ("PUT", format!("^{p}/patch-windows/([^/]+)/?$"), "posture.patch_window.update", "patch_window"),
            ("DELETE", format!("^{p}/patch-windows/([^/]+)/?$"), "posture.patch_window.delete", "patch_window"),
            ("GET", format!("^{p}/patch-baselines/?$"), "posture.patch_baseline.list", "patch_baseline"),
            ("POST", format!("^{p}/patch-baselines/?$"), "posture.patch_baseline.create", "patch_baseline"),
            ("PUT", format!("^{p}/patch-baselines/([^/]+)/?$"), "posture.patch_baseline.update", "patch_baseline"),
            ("DELETE", format!("^{p}/patch-baselines/([^/]+)/?$"), "posture.patch_baseline.delete", "patch_baseline"),
            ("GET", format!("^{p}/patch-windows/([^/]+)/hosts/?$"), "posture.patch_window.hosts", "patch_window"),
            ("GET", format!("^{p}/hosts/([^/]+)/patch-history/?$"), "posture.host.patch_history", "host"),
            ("GET", format!("^{p}/patches/?$"), "posture.patch.list", "patch_rollout"),
            ("POST", format!("^{p}/patches/?$"), "posture.patch.create", "patch_rollout"),
            ("POST", format!("^{p}/patches/preview/?$"), "posture.patch.preview", "patch_rollout"),
            ("GET", format!("^{p}/patches/([^/]+)/?$"), "posture.patch.view", "patch_rollout"),
            ("GET", format!("^{p}/patches/([^/]+)/evidence/?$"), "posture.patch.evidence", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/approve/?$"), "posture.patch.approve", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/reject/?$"), "posture.patch.reject", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/pause/?$"), "posture.patch.pause", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/resume/?$"), "posture.patch.resume", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/cancel/?$"), "posture.patch.cancel", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/retry/?$"), "posture.patch.host_retry", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/skip/?$"), "posture.patch.host_skip", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/rollback/?$"), "posture.patch.host_rollback", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/release/?$"), "posture.patch.host_release", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/force_release/?$"), "posture.patch.host_force_release", "patch_rollout"),
            ("POST", format!("^{p}/patches/([^/]+)/hosts/[^/]+/[^/]+/?$"), "posture.patch.host_action", "patch_rollout"),
            ("GET", format!("^{p}/policies/schema/?$"), "posture.policy.schema", "server_policy"),
            ("POST", format!("^{p}/policies/validate/?$"), "posture.policy.validate", "server_policy"),
            ("GET", format!("^{p}/policies/?$"), "posture.policy.list", "server_policy"),
            ("POST", format!("^{p}/policies/?$"), "posture.policy.create", "server_policy"),
            ("GET", format!("^{p}/policies/([^/]+)/?$"), "posture.policy.view", "server_policy"),
            ("PUT", format!("^{p}/policies/([^/]+)/?$"), "posture.policy.update", "server_policy"),
            ("DELETE", format!("^{p}/policies/([^/]+)/?$"), "posture.policy.delete", "server_policy"),
            ("GET", format!("^{p}/policies/([^/]+)/versions/[^/]+/?$"), "posture.policy.version", "server_policy"),
            ("POST", format!("^{p}/policies/([^/]+)/assignments/?$"), "posture.policy.assign", "server_policy"),
            ("DELETE", format!("^{p}/policies/([^/]+)/assignments/[^/]+/?$"), "posture.policy.unassign", "server_policy"),
            ("GET", format!("^{p}/policies/([^/]+)/hosts/?$"), "posture.policy.hosts", "server_policy"),
            ("GET", format!("^{p}/policies/([^/]+)/hosts/[^/]+/?$"), "posture.policy.host", "server_policy"),
            ("POST", format!("^{p}/policies/([^/]+)/check/?$"), "posture.policy.check", "server_policy"),
            ("POST", format!("^{p}/policies/([^/]+)/hosts/[^/]+/check/?$"), "posture.policy.check", "server_policy"),
            ("POST", format!("^{p}/policies/([^/]+)/apply/?$"), "posture.policy.apply", "server_policy"),
            ("POST", format!("^{p}/policies/([^/]+)/hosts/[^/]+/fix/?$"), "posture.policy.fix", "server_policy"),
            ("GET", format!("^{p}/hosts/([^/]+)/policies/?$"), "posture.host.policies", "host"),
            ("GET", format!("^{p}/policy-requests/?$"), "posture.policy_request.list", "policy_request"),
            ("POST", format!("^{p}/policy-requests/([^/]+)/approve/?$"), "posture.policy.approve", "policy_request"),
            ("POST", format!("^{p}/policy-requests/([^/]+)/reject/?$"), "posture.policy.reject", "policy_request"),
            ("POST", format!("^{p}/policy-requests/([^/]+)/cancel/?$"), "posture.policy.cancel", "policy_request"),
            ("GET", format!("^{p}/compliance/frameworks/?$"), "posture.compliance.list", "compliance"),
            ("GET", format!("^{p}/compliance/frameworks/([^/]+)/?$"), "posture.compliance.view", "compliance"),
            ("GET", format!("^{p}/compliance/frameworks/([^/]+)/controls/[^/]+/?$"), "posture.compliance.control", "compliance"),
            ("PUT", format!("^{p}/compliance/frameworks/([^/]+)/scope/?$"), "posture.compliance.scope", "compliance"),
            ("GET", format!("^{p}/compliance/benchmarks/?$"), "posture.compliance.benchmarks", "compliance"),
            ("POST", format!("^{p}/compliance/benchmarks/import/?$"), "posture.compliance.import", "compliance"),
            ("DELETE", format!("^{p}/compliance/benchmarks/([^/]+)/?$"), "posture.compliance.delete_scan", "compliance"),
            ("POST", format!("^{p}/compliance/frameworks/([^/]+)/controls/[^/]+/records/?$"), "posture.compliance.record", "compliance"),
            ("GET", format!("^{p}/compliance/records/?$"), "posture.compliance.records", "compliance"),
            ("POST", format!("^{p}/compliance/records/([^/]+)/decision/?$"), "posture.compliance.decide", "compliance"),
            ("DELETE", format!("^{p}/compliance/records/([^/]+)/?$"), "posture.compliance.end_record", "compliance"),
            ("GET", format!("^{p}/compliance/frameworks/([^/]+)/snapshots/?$"), "posture.compliance.snapshots", "compliance"),
            ("POST", format!("^{p}/compliance/frameworks/([^/]+)/snapshots/?$"), "posture.compliance.snapshot", "compliance"),
            ("GET", format!("^{p}/compliance/snapshots/([^/]+)/?$"), "posture.compliance.view_snapshot", "compliance"),
            ("GET", format!("^{p}/compliance/scans/?$"), "posture.compliance.scans", "compliance"),
            ("POST", format!("^{p}/compliance/scans/?$"), "posture.compliance.scan", "compliance"),
            ("DELETE", format!("^{p}/compliance/scans/([^/]+)/?$"), "posture.compliance.cancel_scan", "compliance"),
            ("GET", format!("^{p}/compliance/schedule/?$"), "posture.compliance.view_schedule", "compliance"),
            ("PUT", format!("^{p}/compliance/schedule/?$"), "posture.compliance.schedule", "compliance"),
            ("GET", "^/api/v1/changes/email-action/?$".into(), "changes.link.view", "change_request"),
            ("POST", "^/api/v1/changes/email-action/?$".into(), "changes.link.use", "change_request"),
            ("GET", "^/api/v1/changes/summary/?$".into(), "changes.summary", "change_request"),
            ("GET", "^/api/v1/changes/people/?$".into(), "changes.people", "change_request"),
            ("GET", "^/api/v1/changes/policies(?:/match)?/?$".into(), "changes.policy.list", "change_policy"),
            ("POST", "^/api/v1/changes/policies/?$".into(), "changes.policy.create", "change_policy"),
            ("PUT", "^/api/v1/changes/policies/([^/]+)/?$".into(), "changes.policy.update", "change_policy"),
            ("DELETE", "^/api/v1/changes/policies/([^/]+)/?$".into(), "changes.policy.delete", "change_policy"),
            ("GET", "^/api/v1/changes/?$".into(), "changes.list", "change_request"),
            ("POST", "^/api/v1/changes/?$".into(), "changes.create", "change_request"),
            ("GET", "^/api/v1/changes/([^/]+)(?:/audit\\.csv)?/?$".into(), "changes.view", "change_request"),
            ("PUT", "^/api/v1/changes/([^/]+)/?$".into(), "changes.edit", "change_request"),
            ("POST", "^/api/v1/changes/([^/]+)/([a-z]+)/?$".into(), "changes.action", "change_request"),
        ];
        rows.into_iter().map(|(m, r, a, t)| (m, Regex::new(&r).expect("audit regex"), a, t)).collect()
    })
}

fn audit_action(method: &str, path: &str) -> (String, String, String) {
    for (m, rx, action, rtype) in audit_table() {
        if *m == method {
            if let Some(h) = rx.captures(path) {
                let id: String = h.get(1).map(|g| g.as_str()).unwrap_or("").chars().take(36).collect();
                return (action.to_string(), rtype.to_string(), id);
            }
        }
    }
    (format!("posture.api.{}", method.to_lowercase()), String::new(), String::new())
}

async fn audit_after(c: &Ctx, method: &str, path: &str, status: u16) {
    let (audited, details) = {
        let g = c.audit.lock().unwrap_or_else(|e| e.into_inner());
        (g.audited, g.details.clone())
    };
    if audited && status < 400 {
        return;
    }
    let h = |n: &str| fapi::header_str(&c.headers, n);
    let mut user_id: Option<String> = None;
    let mut username = String::new();
    let tok = h("x-service-token").unwrap_or_default();
    if sr_servicetoken::verify(&tok, SERVICE, &c.s.cfg.service_jwt_secret).is_ok() {
        user_id = h("x-user-id").filter(|u| !u.is_empty());
        username = h("x-user-name").unwrap_or_default();
    }
    let (action, rtype, rid) = audit_action(method, path);
    let mut d = details.unwrap_or_default();
    d.insert("method".into(), json!(method));
    d.insert("path".into(), json!(path.chars().take(200).collect::<String>()));
    d.insert("status".into(), json!(status));
    if user_id.is_none() {
        d.insert("unauthenticated".into(), json!(true));
    }
    let ip: String = h("x-real-ip")
        .filter(|s| !s.is_empty())
        .or_else(|| c.peer.clone())
        .unwrap_or_default()
        .chars()
        .take(64)
        .collect();
    let result = if status < 400 { "success" } else if status == 401 || status == 403 { "denied" } else { "failure" };
    let _ = audit::log_action(&c.s, user_id.as_deref(), &username, &action, &rtype, &rid, Value::Object(d), &ip, Some(result), false).await;
}

// ---------------------------------------------------------------- layers

async fn count_requests(State(s): State<S>, req: Request, next: Next) -> Response {
    s.count_request();
    let resp = next.run(req).await;
    if resp.status().is_server_error() && resp.extensions().get::<UnhandledMarker>().is_none() {
        s.errors.fetch_add(1, Ordering::Relaxed);
    }
    resp
}

async fn gateway_identity(State(s): State<S>, mut req: Request, next: Next) -> Response {
    // The token is good for this request only: its method and path (L-6).
    let (gw_method, gw_path) = (req.method().as_str().to_string(), req.uri().path().to_string());
    match sr_servicetoken::gateway::apply_gateway_identity(req.headers_mut(), SERVICE, &s.cfg.gateway_signing_pub, &gw_method, &gw_path) {
        Ok(dropped) => {
            if !dropped.is_empty() {
                tracing::warn!(target: "libs.servicetoken.gateway", "dropped identity headers sent without a gateway signature: {}", dropped.join(","));
            }
            next.run(req).await
        }
        Err(r) => {
            tracing::warn!(target: "libs.servicetoken.gateway", "refused a gateway identity token: {}", r.detail);
            let body = format!("{{\"detail\": {}}}", Value::String(r.detail));
            let mut resp = Response::new(Body::from(body));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp
        }
    }
}

fn app(state: S) -> Router {
    Router::new()
        .fallback(dispatch)
        .layer(middleware::from_fn_with_state(state.clone(), count_requests))
        .layer(middleware::from_fn_with_state(state.clone(), gateway_identity))
        .with_state(state)
}

// ---------------------------------------------------------------- startup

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
    for (n, v) in [("DB_PASSWORD", std::env::var("DB_PASSWORD").ok()), ("SERVICE_JWT_SECRET", std::env::var("SERVICE_JWT_SECRET").ok())] {
        if v.as_deref().unwrap_or("").is_empty() {
            eprintln!("Refusing to start: {n} is not set.");
            std::process::exit(1);
        }
    }
    Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET", ""),
        gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
        posture_signing_key: env("POSTURE_SIGNING_KEY", ""),
        identity_service_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
        inventory_service_url: env("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
        automation_service_url: env("AUTOMATION_SERVICE_URL", "http://automation-service:8105"),
        zabbix_integration_service_url: env("ZABBIX_INTEGRATION_SERVICE_URL", "http://zabbix-integration-service:8106"),
        posture_feed_trusted_keys: env("POSTURE_FEED_TRUSTED_KEYS", ""),
        posture_feed_trusted_keys_file: env("POSTURE_FEED_TRUSTED_KEYS_FILE", ""),
        posture_feed_max_bytes: env_int("POSTURE_FEED_MAX_BYTES", 256 * 1024 * 1024),
        posture_feed_max_unpacked_bytes: env_int("POSTURE_FEED_MAX_UNPACKED_BYTES", 4 * 1024 * 1024 * 1024),
        posture_feed_max_members: env_int("POSTURE_FEED_MAX_MEMBERS", 20000),
        posture_data_dir: env("POSTURE_DATA_DIR", "/var/lib/seyalrun/posture"),
        posture_stale_hours: env_int("POSTURE_STALE_HOURS", 24),
        posture_poll_interval_seconds: env_int("POSTURE_POLL_INTERVAL_SECONDS", 5),
        posture_forget_hosts_seconds: env_int("POSTURE_FORGET_HOSTS_SECONDS", 600),
        posture_collect_timeout_minutes: env_int("POSTURE_COLLECT_TIMEOUT_MINUTES", 60),
        posture_feed_stale_days: env_int("POSTURE_FEED_STALE_DAYS", 7),
        posture_scan_max_bytes: env_int("POSTURE_SCAN_MAX_BYTES", 64 * 1024 * 1024),
        posture_scan_max_records: env_int("POSTURE_SCAN_MAX_RECORDS", 500000),
        posture_rollout_tick_seconds: env_int("POSTURE_ROLLOUT_TICK_SECONDS", 5),
        posture_step_timeout_minutes: env_int("POSTURE_STEP_TIMEOUT_MINUTES", 120),
        posture_policy_check_time: env("POSTURE_POLICY_CHECK_TIME", "02:00"),
        posture_policy_check_timezone: env("POSTURE_POLICY_CHECK_TIMEZONE", "UTC"),
        posture_policy_check_stagger_seconds: env_int("POSTURE_POLICY_CHECK_STAGGER_SECONDS", 10),
        posture_policy_run_timeout_minutes: env_int("POSTURE_POLICY_RUN_TIMEOUT_MINUTES", 30),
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
    let bind = env("BIND", "0.0.0.0:8108");
    match std::env::args().nth(1).as_deref() {
        Some("--healthcheck") => {
            use std::io::{Read, Write};
            let port = bind.rsplit(':').next().unwrap_or("8108");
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
        Some("--routes") => {
            for (m, p) in routes::ROUTES {
                println!("{m} {p}");
            }
            return;
        }
        _ => {}
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "INFO").to_lowercase()))
            .with(log::JsonLines::new(SERVICE, &env("LOG_PATH", "/var/log/seyalrun/posture-service.jsonl")))
            .init();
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
        .database(&env("POSTURE_DB_NAME", "seyalrun_posture"))
        .ssl_mode(ssl);
    let db = PgPoolOptions::new().max_connections(10).connect_lazy_with(opts);
    let state: S = std::sync::Arc::new(AppState::new(db, cfg));
    // lifespan (app/main.py): data dir + feed reconciliation, then the background loops
    feeds::startup(&state).await;
    tokio::spawn(collector::poll_loop(state.clone()));
    scanning::spawn(&state);
    rollout_engine::spawn(&state);
    policy_engine::spawn(&state);
    changes_engine::spawn(&state);
    scan_engine::spawn(&state);
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    axum::serve(listener, app(state).into_make_service_with_connect_info::<SocketAddr>())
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

pub fn pystr_repr(s: &str) -> String {
    sr_hosttags::py_repr(s)
}

#[cfg(test)]
mod body_limit_tests {
    use super::{body_limit, route, Routed, FORM_OVERHEAD, MAX_BODY};

    #[test]
    fn upload_routes_take_their_configured_size() {
        let mib = 1024 * 1024;
        let limit = |path: &str| match route("POST", path) {
            Routed::Hit(m, t, _) => body_limit(m, t, 256 * mib, 64 * mib),
            _ => panic!("{path} is not routed"),
        };
        assert_eq!(limit("/api/v1/posture/feeds/import"), 256 * mib as usize + FORM_OVERHEAD);
        assert_eq!(limit("/api/v1/posture/scans/import"), 64 * mib as usize + FORM_OVERHEAD);
        assert_eq!(body_limit("POST", "/api/v1/posture/feeds/{id}/activate", 256 * mib, 64 * mib), MAX_BODY);
    }
}
