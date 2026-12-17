//! Rust port of core/services/inventory-service.
//!
//! Same port, routes, headers, status codes, JSON bodies and error `detail` text as the FastAPI
//! service, same database (Alembic still owns the schema) and the same credential encryption
//! (sr-secrets / sr-vaultkeys), byte-compatible both ways. Routing is done by hand (one catch-all
//! handler) so that 404/405/307 behave like Starlette's router, and every handler runs the
//! FastAPI dependency chain itself, in FastAPI's order (see `deps`).

// VErr carries the whole pydantic error entry; it only ever travels on the (rare) error path.
#![allow(clippy::result_large_err)]

mod audit;
mod backends;
mod cli;
mod credentials;
mod deps;
mod fapi;
mod grouptree;
mod hosts;
mod log;
mod log_backend;
mod models;
mod ops_cli;
mod pyjwt;
mod pyval;
mod rotation;
mod shipper;
mod state;
mod util;
mod vault;
mod vault_admin;
mod zones;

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
        self.query.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }
}

// ---------------------------------------------------------------- routing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R {
    OpenApi,
    Docs,
    DocsRedirect,
    Redoc,
    HostsList,
    HostCreate,
    HostGet,
    GroupMembers,
    TagMembers,
    HostAccounts,
    HostInternal,
    CheckProduction,
    HostTest,
    HostUpdate,
    HostDelete,
    GroupsList,
    GroupGet,
    GroupCreate,
    GroupUpdate,
    GroupDelete,
    ZabbixSync,
    TmplList,
    TmplCreate,
    TmplUpdate,
    TmplReveal,
    TmplDelete,
    CredList,
    CredCreate,
    CredUpdate,
    CredDelete,
    CredWeak,
    CredWeakCount,
    CredReveal,
    CredMeta,
    CredRevealAuthorized,
    CredSecret,
    CredSecretPut,
    PolicyGet,
    PolicyPut,
    History,
    Rotate,
    RotateDue,
    LogGet,
    LogPut,
    LogShipping,
    LogTest,
    ZoneList,
    ZoneCreate,
    ZoneUpdate,
    ZoneChain,
    ZoneDelete,
    GatewayInternal,
    GatewayList,
    GatewayCreate,
    GatewayUpdate,
    GatewayDelete,
    GatewayTest,
    VaultServiceStatus,
    VaultSealField,
    VaultOpenField,
    VaultLocalStatus,
    VaultInit,
    VaultUnseal,
    VaultSeal,
    VaultRewrap,
    VaultCheck,
    Health,
    Metrics,
    Plugins,
}

/// In the order FastAPI registers them (it decides which `Allow` a 405 carries).
const ROUTES: &[(&str, &str, R)] = &[
    ("GET", "/openapi.json", R::OpenApi),
    ("GET", "/docs", R::Docs),
    ("GET", "/docs/oauth2-redirect", R::DocsRedirect),
    ("GET", "/redoc", R::Redoc),
    ("GET", "/api/v1/hosts", R::HostsList),
    ("POST", "/api/v1/hosts", R::HostCreate),
    ("GET", "/api/v1/hosts/{p}", R::HostGet),
    ("GET", "/api/v1/internal/host-group-members", R::GroupMembers),
    ("GET", "/api/v1/internal/host-tag-members", R::TagMembers),
    ("GET", "/api/v1/internal/hosts/{p}/accounts", R::HostAccounts),
    ("GET", "/api/v1/internal/hosts/{p}", R::HostInternal),
    ("POST", "/api/v1/internal/hosts/check-production", R::CheckProduction),
    ("POST", "/api/v1/hosts/{p}/test", R::HostTest),
    ("PUT", "/api/v1/hosts/{p}", R::HostUpdate),
    ("DELETE", "/api/v1/hosts/{p}", R::HostDelete),
    ("GET", "/api/v1/host-groups", R::GroupsList),
    ("GET", "/api/v1/host-groups/{p}", R::GroupGet),
    ("POST", "/api/v1/host-groups", R::GroupCreate),
    ("PUT", "/api/v1/host-groups/{p}", R::GroupUpdate),
    ("DELETE", "/api/v1/host-groups/{p}", R::GroupDelete),
    ("POST", "/api/v1/hosts/sync-from-zabbix", R::ZabbixSync),
    ("GET", "/api/v1/credential-templates", R::TmplList),
    ("POST", "/api/v1/credential-templates", R::TmplCreate),
    ("PUT", "/api/v1/credential-templates/{p}", R::TmplUpdate),
    ("GET", "/api/v1/credential-templates/{p}/reveal", R::TmplReveal),
    ("DELETE", "/api/v1/credential-templates/{p}", R::TmplDelete),
    ("GET", "/api/v1/credentials", R::CredList),
    ("POST", "/api/v1/credentials", R::CredCreate),
    ("PUT", "/api/v1/credentials/{p}", R::CredUpdate),
    ("DELETE", "/api/v1/credentials/{p}", R::CredDelete),
    ("GET", "/api/v1/credentials/weak", R::CredWeak),
    ("GET", "/api/v1/internal/credentials/weak-count", R::CredWeakCount),
    ("GET", "/api/v1/credentials/{p}/reveal", R::CredReveal),
    ("GET", "/api/v1/internal/credentials/{p}", R::CredMeta),
    ("GET", "/api/v1/internal/credentials/{p}/reveal-authorized", R::CredRevealAuthorized),
    ("GET", "/api/v1/internal/credentials/{p}/secret", R::CredSecret),
    ("PUT", "/api/v1/internal/credentials/{p}/secret", R::CredSecretPut),
    ("GET", "/api/v1/credentials/{p}/rotation-policy", R::PolicyGet),
    ("PUT", "/api/v1/credentials/{p}/rotation-policy", R::PolicyPut),
    ("GET", "/api/v1/credentials/{p}/history", R::History),
    ("POST", "/api/v1/credentials/{p}/rotate", R::Rotate),
    ("POST", "/api/v1/internal/credentials/rotate-due", R::RotateDue),
    ("GET", "/api/v1/log-backend", R::LogGet),
    ("PUT", "/api/v1/log-backend", R::LogPut),
    ("GET", "/api/v1/log-backend/internal/shipping", R::LogShipping),
    ("POST", "/api/v1/log-backend/test", R::LogTest),
    ("GET", "/api/v1/zones", R::ZoneList),
    ("POST", "/api/v1/zones", R::ZoneCreate),
    ("PUT", "/api/v1/zones/{p}", R::ZoneUpdate),
    ("GET", "/api/v1/internal/zones/{p}/gateway-chain", R::ZoneChain),
    ("DELETE", "/api/v1/zones/{p}", R::ZoneDelete),
    ("GET", "/api/v1/internal/gateways/{p}", R::GatewayInternal),
    ("GET", "/api/v1/zones/{p}/gateways", R::GatewayList),
    ("POST", "/api/v1/zones/{p}/gateways", R::GatewayCreate),
    ("PUT", "/api/v1/zones/{p}/gateways/{p}", R::GatewayUpdate),
    ("DELETE", "/api/v1/zones/{p}/gateways/{p}", R::GatewayDelete),
    ("POST", "/api/v1/zones/{p}/gateways/{p}/test", R::GatewayTest),
    ("GET", "/api/v1/internal/vault/status", R::VaultServiceStatus),
    ("POST", "/api/v1/internal/vault/seal-field", R::VaultSealField),
    ("POST", "/api/v1/internal/vault/open-field", R::VaultOpenField),
    ("GET", "/internal/vault/status", R::VaultLocalStatus),
    ("POST", "/internal/vault/init", R::VaultInit),
    ("POST", "/internal/vault/unseal", R::VaultUnseal),
    ("POST", "/internal/vault/seal", R::VaultSeal),
    ("POST", "/internal/vault/rewrap", R::VaultRewrap),
    ("POST", "/internal/vault/check", R::VaultCheck),
    ("GET", "/health", R::Health),
    ("GET", "/metrics", R::Metrics),
    ("GET", "/api/v1/internal/plugins", R::Plugins),
];

/// `{p}` segments match any non-empty segment; the captured values come back in order.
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
    Hit(R, Vec<String>),
    /// Path exists under other methods: 405 with this `Allow`.
    Partial(&'static str),
    NoMatch,
}

fn route(method: &str, path: &str) -> Routed {
    let mut partial = None;
    for (m, pat, r) in ROUTES {
        if let Some(caps) = path_match(pat, path) {
            if *m == method {
                return Routed::Hit(*r, caps);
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
    use R::*;
    matches!(
        r,
        HostCreate | CheckProduction | HostUpdate | GroupCreate | GroupUpdate | TmplCreate | TmplUpdate | CredCreate | CredUpdate | CredSecretPut | PolicyPut | Rotate | LogPut | ZoneCreate | ZoneUpdate | GatewayCreate | GatewayUpdate | VaultSealField | VaultOpenField | VaultInit | VaultUnseal | VaultRewrap | VaultCheck
    )
}

// ---------------------------------------------------------------- handlers

async fn health(c: &Ctx) -> Res<Response> {
    let ok = sqlx::query("SELECT 1").execute(&c.s.db).await.is_ok();
    let vault = c.s.vault.status(None).await;
    Ok(json_response(
        200,
        &json!({"status": if ok { "ok" } else { "degraded" }, "service": SERVICE, "db": ok, "vault": vault["state"]}),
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
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(r)
}

/// The plugin registry as Python's discovery reports it (credential kinds and key providers are
/// fixed in this build, so the answer is a constant captured from the Python service).
async fn plugins(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut r = Response::new(Body::from(include_str!("plugins.json").trim_end().to_string()));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(r)
}

/// FastAPI's default documentation routes, captured byte for byte from the Python service (GET
/// /openapi.json, /docs, /docs/oauth2-redirect, /redoc; refresh after a model change): the schema describes the Python models, which
/// this port answers to unchanged.
fn static_doc(body: &'static str, ctype: &'static str) -> Response {
    let mut r = Response::new(Body::from(body));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r
}

async fn handle(c: Ctx, r: R, caps: Vec<String>, body: Body) -> Res<Response> {
    let raw = if needs_body(r) {
        match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b,
            Err(_) => return Err(Fail::Http(413, "Request body too large".into())),
        }
    } else {
        Default::default()
    };
    let p0 = caps.first().cloned().unwrap_or_default();
    let p1 = caps.get(1).cloned().unwrap_or_default();
    match r {
        R::OpenApi => Ok(static_doc(include_str!("docs/openapi.json"), "application/json")),
        R::Docs => Ok(static_doc(include_str!("docs/docs.html"), "text/html; charset=utf-8")),
        R::DocsRedirect => Ok(static_doc(include_str!("docs/oauth2-redirect.html"), "text/html; charset=utf-8")),
        R::Redoc => Ok(static_doc(include_str!("docs/redoc.html"), "text/html; charset=utf-8")),
        R::HostsList => hosts::list_hosts(&c).await,
        R::HostCreate => hosts::create_host(&c, &raw).await,
        R::HostGet => hosts::get_host(&c, &p0).await,
        R::GroupMembers => hosts::host_group_members(&c).await,
        R::TagMembers => hosts::host_tag_members(&c).await,
        R::HostAccounts => hosts::host_accounts(&c, &p0).await,
        R::HostInternal => hosts::host_internal(&c, &p0).await,
        R::CheckProduction => hosts::check_production(&c, &raw).await,
        R::HostTest => hosts::test_host(&c, &p0).await,
        R::HostUpdate => hosts::update_host(&c, &p0, &raw).await,
        R::HostDelete => hosts::delete_host(&c, &p0).await,
        R::GroupsList => hosts::list_groups(&c).await,
        R::GroupGet => hosts::get_group(&c, &p0).await,
        R::GroupCreate => hosts::create_group(&c, &raw).await,
        R::GroupUpdate => hosts::update_group(&c, &p0, &raw).await,
        R::GroupDelete => hosts::delete_group(&c, &p0).await,
        R::ZabbixSync => hosts::sync_from_zabbix(&c).await,
        R::TmplList => credentials::list_templates(&c).await,
        R::TmplCreate => credentials::create_template(&c, &raw).await,
        R::TmplUpdate => credentials::update_template(&c, &p0, &raw).await,
        R::TmplReveal => credentials::reveal_template(&c, &p0).await,
        R::TmplDelete => credentials::delete_template(&c, &p0).await,
        R::CredList => credentials::list_credentials(&c).await,
        R::CredCreate => credentials::create_credential(&c, &raw).await,
        R::CredUpdate => credentials::update_credential(&c, &p0, &raw).await,
        R::CredDelete => credentials::delete_credential(&c, &p0).await,
        R::CredWeak => credentials::list_weak(&c).await,
        R::CredWeakCount => credentials::weak_count(&c).await,
        R::CredReveal => credentials::reveal_credential(&c, &p0).await,
        R::CredMeta => credentials::internal_meta(&c, &p0).await,
        R::CredRevealAuthorized => credentials::reveal_authorized(&c, &p0).await,
        R::CredSecret => credentials::internal_secret(&c, &p0).await,
        R::CredSecretPut => credentials::update_secret(&c, &p0, &raw).await,
        R::PolicyGet => rotation::get_rotation_policy(&c, &p0).await,
        R::PolicyPut => rotation::put_rotation_policy(&c, &p0, &raw).await,
        R::History => rotation::get_history(&c, &p0).await,
        R::Rotate => rotation::rotate_now(&c, &p0, &raw).await,
        R::RotateDue => rotation::rotate_due(&c).await,
        R::LogGet => log_backend::get_config(&c).await,
        R::LogPut => log_backend::put_config(&c, &raw).await,
        R::LogShipping => log_backend::internal_shipping(&c).await,
        R::LogTest => log_backend::test_connection(&c).await,
        R::ZoneList => zones::list_zones(&c).await,
        R::ZoneCreate => zones::create_zone(&c, &raw).await,
        R::ZoneUpdate => zones::update_zone(&c, &p0, &raw).await,
        R::ZoneChain => zones::gateway_chain(&c, &p0).await,
        R::ZoneDelete => zones::delete_zone(&c, &p0).await,
        R::GatewayInternal => zones::gateway_internal(&c, &p0).await,
        R::GatewayList => zones::list_gateways(&c, &p0).await,
        R::GatewayCreate => zones::create_gateway(&c, &p0, &raw).await,
        R::GatewayUpdate => zones::update_gateway(&c, &p0, &p1, &raw).await,
        R::GatewayDelete => zones::delete_gateway(&c, &p0, &p1).await,
        R::GatewayTest => zones::test_gateway(&c, &p0, &p1).await,
        R::VaultServiceStatus => vault_admin::service_status(&c).await,
        R::VaultSealField => vault_admin::seal_field(&c, &raw).await,
        R::VaultOpenField => vault_admin::open_field(&c, &raw).await,
        R::VaultLocalStatus => vault_admin::local_status(&c).await,
        R::VaultInit => vault_admin::init(&c, &raw).await,
        R::VaultUnseal => vault_admin::unseal(&c, &raw).await,
        R::VaultSeal => vault_admin::seal(&c).await,
        R::VaultRewrap => vault_admin::rewrap(&c, &raw).await,
        R::VaultCheck => vault_admin::check(&c, &raw).await,
        R::Health => health(&c).await,
        R::Metrics => metrics(&c).await,
        R::Plugins => plugins(&c).await,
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
    let (peer, scheme) = proxy_headers(peer, &parts.headers);
    match route(parts.method.as_str(), &path) {
        Routed::Hit(r, caps) => {
            let ctx = Ctx { s, headers: parts.headers, query, peer };
            match handle(ctx, r, caps, body).await {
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
            r.headers_mut().insert(header::ALLOW, HeaderValue::from_static(allow));
            r
        }
        Routed::NoMatch => {
            // Starlette's redirect_slashes: /x/ -> /x when only the slash-less path exists.
            if path.len() > 1 && path.ends_with('/') {
                let stripped = path.trim_end_matches('/');
                if ROUTES.iter().any(|(_, pat, _)| path_match(pat, stripped).is_some()) {
                    let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost");
                    let loc = format!(
                        "{scheme}://{host}{}{}",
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
    }
}

/// uvicorn's ProxyHeadersMiddleware with its default trust list (FORWARDED_ALLOW_IPS unset =
/// "127.0.0.1"): a peer at 127.0.0.1 may name the client (X-Forwarded-For, the first untrusted
/// host from the right, else the leftmost) and the scheme (X-Forwarded-Proto). Repeated headers:
/// the last one wins, as `dict(scope["headers"])` keeps it.
fn proxy_headers(peer: Option<String>, headers: &HeaderMap) -> (Option<String>, &'static str) {
    let trusted_list = std::env::var("FORWARDED_ALLOW_IPS").unwrap_or_else(|_| "127.0.0.1".into());
    let trusted_list: Vec<String> = trusted_list.split(',').map(|x| x.trim().to_string()).collect();
    let always = trusted_list.iter().any(|t| t == "*");
    let trusted = |h: &str| -> bool {
        if always {
            return true;
        }
        if h.is_empty() {
            return false;
        }
        match h.parse::<std::net::IpAddr>() {
            Ok(ip) => trusted_list.iter().any(|t| t.parse::<std::net::IpAddr>().map(|x| x == ip).unwrap_or(false)),
            Err(_) => trusted_list.iter().any(|t| t == h),
        }
    };
    let latin1 = |v: &HeaderValue| v.as_bytes().iter().map(|&b| b as char).collect::<String>();
    let mut scheme = "http";
    let Some(p) = peer.clone() else { return (peer, scheme) };
    if !trusted(&p) {
        return (peer, scheme);
    }
    if let Some(v) = headers.get_all("x-forwarded-proto").iter().last() {
        scheme = match latin1(v).trim() {
            "http" => "http",
            "https" => "https",
            "ws" => "ws",
            "wss" => "wss",
            _ => scheme,
        };
    }
    if let Some(v) = headers.get_all("x-forwarded-for").iter().last() {
        let hosts: Vec<String> = latin1(v).split(',').map(|x| x.trim().to_string()).collect();
        let host = if always {
            hosts[0].clone()
        } else {
            hosts.iter().rev().find(|h| !trusted(h)).cloned().unwrap_or_else(|| hosts[0].clone())
        };
        if !host.is_empty() {
            return (Some(host), scheme);
        }
    }
    (peer, scheme)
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

/// Outermost layer, as GatewayIdentity in Python: inbound X-User-* headers are always removed and
/// put back only from a verified X-Gateway-Identity token (403 if it does not verify, 503 when
/// GATEWAY_SIGNING_PUB is unset). A request without the token has no user.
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
            // libs/servicetoken/gateway.py writes this one by hand: json.dumps' default separators.
            let body = format!("{{\"detail\": {}}}", serde_json::Value::String(r.detail));
            let mut resp = Response::new(Body::from(body));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp
        }
    }
}

pub fn app(state: S) -> Router {
    Router::new()
        .fallback(dispatch)
        .layer(middleware::from_fn_with_state(state.clone(), count_requests))
        .layer(middleware::from_fn_with_state(state.clone(), gateway_identity))
        .with_state(state)
}

// ---------------------------------------------------------------- startup

/// A settings field, as pydantic-settings reads it: unset -> default, set -> verbatim.
pub fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn env_parse<T: std::str::FromStr>(k: &str, d: T, what: &str) -> T {
    match std::env::var(k) {
        Err(_) => d,
        Ok(v) => v.trim().parse().unwrap_or_else(|_| {
            eprintln!("Refusing to start: {k} is not {what}.");
            std::process::exit(1);
        }),
    }
}

pub fn load_cfg() -> Cfg {
    let names = ["DB_PASSWORD", "SERVICE_JWT_SECRET", "JWT_SECRET", "ZA_VAULT_PASSWORD", "ZA_VAULT_SALT"];
    let fields = ["db_password", "service_jwt_secret", "jwt_secret", "za_vault_password", "za_vault_salt"];
    let vals: Vec<Option<String>> = names.iter().map(|n| std::env::var(n).ok()).collect();
    let pairs: Vec<(&str, Option<&str>)> = fields.iter().zip(&vals).map(|(f, v)| (*f, v.as_deref())).collect();
    if let Err(e) = sr_secrets::require_secrets(&pairs) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    Cfg {
        service_jwt_secret: env("SERVICE_JWT_SECRET", ""),
        gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
        inventory_signing_key: env("INVENTORY_SIGNING_KEY", ""),
        vault_field_secret: env("VAULT_FIELD_SECRET", ""),
        automation_signing_pub: env("AUTOMATION_SIGNING_PUB", ""),
        terminal_signing_pub: env("TERMINAL_SIGNING_PUB", ""),
        posture_signing_pub: env("POSTURE_SIGNING_PUB", ""),
        zabbix_signing_pub: env("ZABBIX_SIGNING_PUB", ""),
        identity_signing_pub: env("IDENTITY_SIGNING_PUB", ""),
        za_vault_password: env("ZA_VAULT_PASSWORD", ""),
        za_vault_salt: env("ZA_VAULT_SALT", ""),
        kms_provider: env("KMS_PROVIDER", "env"),
        vault_addr: env("VAULT_ADDR", ""),
        vault_token: env("VAULT_TOKEN", ""),
        vault_role_id: env("VAULT_ROLE_ID", ""),
        vault_secret_id: env("VAULT_SECRET_ID", ""),
        vault_transit_mount: env("VAULT_TRANSIT_MOUNT", "transit"),
        vault_transit_key: env("VAULT_TRANSIT_KEY", "seyalrun"),
        vault_namespace: env("VAULT_NAMESPACE", ""),
        vault_cacert: env("VAULT_CACERT", ""),
        vault_transit_cache_seconds: env_parse("VAULT_TRANSIT_CACHE_SECONDS", 60.0, "a number"),
        jwt_secret: env("JWT_SECRET", ""),
        jwt_algorithm: env("JWT_ALGORITHM", "HS256"),
        weak_credential_threshold: env_parse("WEAK_CREDENTIAL_THRESHOLD", 2, "an integer"),
        rotation_default_days: env_parse("ROTATION_DEFAULT_DAYS", 90, "an integer"),
        identity_service_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
        automation_service_url: env("AUTOMATION_SERVICE_URL", "http://automation-service:8105"),
        zabbix_api_url: env("ZABBIX_API_URL", ""),
        zabbix_api_token: env("ZABBIX_API_TOKEN", ""),
        log_dir: env("LOG_SHIP_DIR", "/var/log/seyalrun"),
        log_ship_interval_seconds: env_parse("LOG_SHIP_INTERVAL_SECONDS", 15.0, "a number"),
        local_token_file: env("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token"),
    }
}

pub fn db_options() -> PgConnectOptions {
    let ssl = match env("DB_SSLMODE", "require").as_str() {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => PgSslMode::Require,
    };
    PgConnectOptions::new()
        .host(&env("DB_HOST", "127.0.0.1"))
        .port(env("DB_PORT", "5432").parse().unwrap_or(5432))
        .username(&env("DB_USER", "seyalrun"))
        .password(&env("DB_PASSWORD", ""))
        .database(&env("INVENTORY_DB_NAME", "seyalrun_inventory"))
        .ssl_mode(ssl)
}

/// `_new_local_token`: a fresh token in a 0600 file nobody else made (O_EXCL after unlink).
fn new_local_token(path: &str) -> std::io::Result<String> {
    use base64::Engine;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(token.as_bytes())?;
    Ok(token)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(pyval::WORKER_STACK)
        .build()
        .expect("runtime")
        .block_on(run(args));
}

async fn run(args: Vec<String>) {
    let bind = env("BIND", "0.0.0.0:8102");
    match args.get(1).map(String::as_str) {
        Some("--healthcheck") => {
            use std::io::{Read, Write};
            let port = bind.rsplit(':').next().unwrap_or("8102");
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
        Some("vaultctl") | Some("vault-rewrap") => {
            std::process::exit(cli::run(&args[1], &args[2..]).await);
        }
        Some("seed-demo") => std::process::exit(ops_cli::seed_demo().await),
        Some("rotate-vault-key") => std::process::exit(ops_cli::rotate_vault_key().await),
        _ => {}
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "INFO").to_lowercase()))
            .with(log::JsonLines::new(SERVICE, &env("LOG_PATH", "/var/log/seyalrun/inventory-service.jsonl")))
            .init();
    }
    let cfg = load_cfg();
    if env("DB_ENGINE", "postgres") != "postgres" {
        eprintln!("Refusing to start: this build supports DB_ENGINE=postgres only.");
        std::process::exit(1);
    }
    // Fail closed on the key provider before serving anything.
    let vault = vault::Vault::new(&cfg).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    let local_token = new_local_token(&cfg.local_token_file).unwrap_or_else(|e| {
        eprintln!("cannot write the vault local token file {}: {e}", cfg.local_token_file);
        std::process::exit(1)
    });
    let db = PgPoolOptions::new().max_connections(10).connect_lazy_with(db_options());
    let state: S = std::sync::Arc::new(AppState::new(db, cfg, vault, local_token));
    // startup hooks: the log shipper, then the sealed vault's key check
    tokio::spawn(shipper::run(state.clone()));
    {
        let loaded = async {
            let mut conn = state.db.acquire().await.map_err(|_| ())?;
            vault_admin::load_vault_meta(&state, &mut conn).await.map_err(|_| ())
        }
        .await;
        if loaded.is_err() {
            tracing::warn!(target: "app.main", "vault state not loaded at start-up; will retry on demand");
        }
        if state.cfg.kms_provider == "sealed" {
            let st = state.vault.state_name();
            if st != "unsealed" {
                tracing::warn!(target: "app.main", "VAULT IS {}: stored secrets cannot be read until `seyalrunctl unseal` is run on this server", st.to_uppercase());
            }
        }
    }
    let listener = tokio::net::TcpListener::bind(&bind).await.unwrap_or_else(|e| {
        eprintln!("cannot bind {bind}: {e}");
        std::process::exit(1)
    });
    let svc = app(state).into_make_service_with_connect_info::<SocketAddr>();
    let shutdown = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut t) = signal(SignalKind::terminate()) {
            tokio::select! { _ = t.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    let tls = (env("UVICORN_SSL_CERTFILE", ""), env("UVICORN_SSL_KEYFILE", ""));
    let _ = tls;
    axum::serve(listener, svc).with_graceful_shutdown(shutdown).await.expect("serve");
}
