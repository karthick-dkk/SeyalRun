//! Reverse proxy to the internal services (proxy.py): header filtering, service
//! token minting, the gateway-signed `X-Gateway-Identity` per downstream
//! audience, and the host-visibility filters.

use crate::state::{App, Identity};
use crate::util::{self, Fail};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::Response,
};
use bytes::Bytes;
use serde_json::Value;
use std::time::{Duration, Instant};

const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Every trust/identity header this gateway sets itself: stripped from the
/// CLIENT's inbound headers unconditionally (not just overwritten), so a value
/// planted by a caller can never survive where the gateway sets none.
const IDENTITY_HEADERS: [&str; 10] = [
    "x-service-token",
    "x-gateway-identity",
    "x-caller-token",
    "x-user-id",
    "x-user-role",
    "x-user-real-role",
    "x-user-name",
    "x-kiosk-host-id",
    "x-user-scopes",
    "x-elevated-until",
];

#[derive(Clone, Copy, PartialEq)]
pub enum Upstream {
    Identity,
    Inventory,
    Terminal,
    Recording,
    Automation,
    ZabbixIntegration,
    Metrics,
    Posture,
}

impl Upstream {
    pub fn audience(self) -> &'static str {
        match self {
            Upstream::Identity => "identity-service",
            Upstream::Inventory => "inventory-service",
            Upstream::Terminal => "terminal-service",
            Upstream::Recording => "recording-service",
            Upstream::Automation => "automation-service",
            Upstream::ZabbixIntegration => "zabbix-integration-service",
            Upstream::Metrics => "metrics-service",
            Upstream::Posture => "posture-service",
        }
    }
    pub fn base(self, app: &App) -> &str {
        let c = &app.cfg;
        match self {
            Upstream::Identity => &c.identity_url,
            Upstream::Inventory => &c.inventory_url,
            Upstream::Terminal => &c.terminal_url,
            Upstream::Recording => &c.recording_url,
            Upstream::Automation => &c.automation_url,
            Upstream::ZabbixIntegration => &c.zabbix_integration_url,
            Upstream::Metrics => &c.metrics_url,
            Upstream::Posture => &c.posture_url,
        }
    }
}

/// First path segment after /api/v1/ -> upstream service.
pub fn service_route(segment: &str) -> Option<Upstream> {
    use Upstream::*;
    Some(match segment {
        "auth" | "users" | "roles" | "authorizations" | "access-reviews" | "command-groups"
        | "command-filters" | "login-acls" | "api-tokens" | "audit" | "settings"
        | "integrations" => Identity,
        "hosts"
        | "host-groups"
        | "credentials"
        | "credential-templates"
        | "log-backend"
        | "zones" => Inventory,
        "ssh" | "sftp" => Terminal,
        "recordings" => Recording,
        "projects"
        | "job-templates"
        | "schedules"
        | "job-runs"
        | "secret-management-jobs"
        | "housekeeping"
        | "test-connection"
        | "notifications" => Automation,
        "trigger-bindings" | "triggers" => ZabbixIntegration,
        "metrics" => Metrics,
        "posture" | "changes" => Posture,
        _ => return None,
    })
}

fn is_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}
fn is_identity(name: &str) -> bool {
    IDENTITY_HEADERS.contains(&name)
}

/// Client headers minus hop-by-hop and identity headers. A repeated header keeps
/// its LAST value (the Python dict built from `headers.items()`).
fn filtered_request_headers(h: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in h.iter() {
        let n = k.as_str();
        if !is_hop(n) && !is_identity(n) {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn hv(s: &str) -> Result<HeaderValue, Fail> {
    HeaderValue::from_bytes(s.as_bytes()).map_err(|_| Fail::Internal)
}

/// Sign `headers` (identity ones) for `audience` and add `X-Gateway-Identity`, made for the
/// one request it is sent with: `method` and the percent-decoded URL `path` the service
/// receives (4.2 security review L-6).
/// Without a key the header is simply absent (services then see no user).
pub fn add_gateway_identity(
    app: &App,
    audience: &str,
    headers: &mut HeaderMap,
    method: &str,
    path: &str,
) -> Result<(), Fail> {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), util::latin1(v.as_bytes())))
        .collect();
    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    match sr_servicetoken::gateway::gateway_identity_header(
        audience,
        &refs,
        &app.cfg.gateway_signing_key,
        method,
        path,
    ) {
        Ok(Some((name, tok))) => {
            headers.insert(HeaderName::from_static("x-gateway-identity"), hv(&tok)?);
            let _ = name;
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(_) => Err(Fail::Internal),
    }
}

/// Headers for the gateway's own reads (not on behalf of a user): service token
/// plus a signed `__system__` identity.
pub fn system_headers(app: &App, audience: &str, method: &str, path: &str) -> Result<HeaderMap, Fail> {
    let mut h = HeaderMap::new();
    h.insert("x-service-token", hv(&app.token_or_fail(audience)?)?);
    h.insert("x-user-id", HeaderValue::from_static("__system__"));
    let mut sid = HeaderMap::new();
    sid.insert("x-user-id", HeaderValue::from_static("__system__"));
    add_gateway_identity(app, audience, &mut sid, method, path)?;
    if let Some(v) = sid.remove("x-gateway-identity") {
        h.insert("x-gateway-identity", v);
    }
    Ok(h)
}

/// `{base}/api/v1/{path}` with the client's query re-encoded as httpx does.
pub fn upstream_url(
    base: &str,
    path: &str,
    query: &[(String, String)],
) -> Result<reqwest::Url, Fail> {
    // httpx rejects control characters in a URL (not an HTTPError: a plain 500).
    if path.chars().any(|c| c.is_control()) {
        return Err(Fail::Internal);
    }
    // httpx splits a '?' (or '#') inside the decoded path off into query/fragment and
    // then REPLACES the query with the request's own params.
    let path = path.split(['?', '#']).next().unwrap_or("");
    // A raw backslash would be rewritten to '/' by the URL parser; keep it a literal.
    let path = path.replace('\\', "%5C");
    let mut u =
        reqwest::Url::parse(&format!("{base}/api/v1/{path}")).map_err(|_| Fail::Internal)?;
    // Starlette's QueryParams as a mapping: first-seen key order, LAST value wins.
    let mut dedup: Vec<(String, String)> = Vec::new();
    for (k, v) in query {
        match dedup.iter_mut().find(|(dk, _)| dk == k) {
            Some(slot) => slot.1 = v.clone(),
            None => dedup.push((k.clone(), v.clone())),
        }
    }
    let enc = util::urlencode(&dedup);
    u.set_query(if dedup.is_empty() { None } else { Some(&enc) });
    Ok(u)
}

pub struct ProxyIn<'a> {
    pub method: &'a Method,
    pub headers: &'a HeaderMap,
    pub query: &'a [(String, String)],
    pub body: Bytes,
}

/// A response in the shape `proxy()` returns, kept inspectable so the caller can
/// read the status and (for login) the body before it is sent.
pub struct Proxied {
    pub status: u16,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
}

impl Proxied {
    pub fn into_response(self) -> Response {
        let mut r = Response::new(Body::from(self.body));
        *r.status_mut() = StatusCode::from_u16(self.status).unwrap_or(StatusCode::BAD_GATEWAY);
        for (k, v) in self.headers {
            r.headers_mut().append(k, v);
        }
        r
    }
}

pub async fn proxy(
    app: &App,
    inp: ProxyIn<'_>,
    path: &str,
    id: &Identity,
) -> Result<Proxied, Fail> {
    let segment = path.split('/').next().unwrap_or("");
    let Some(up) = service_route(segment) else {
        return Err(Fail::http(404, "not found"));
    };
    let audience = up.audience();

    let mut headers = filtered_request_headers(inp.headers);
    // httpx encodes header values as ASCII: a non-ASCII byte is a plain 500 there.
    if headers.values().any(|v| !v.as_bytes().is_ascii()) {
        return Err(Fail::Internal);
    }
    headers.insert("x-service-token", hv(&app.token_or_fail(audience)?)?);
    headers.insert("x-user-id", hv(&id.user_id)?);
    headers.insert("x-user-role", hv(&id.role)?);
    // The un-elevated role, for the few downstream resource-scoped checks.
    headers.insert(
        "x-user-real-role",
        hv(id.real_role.as_deref().unwrap_or(&id.role))?,
    );
    headers.insert("x-user-name", hv(&id.username)?);
    if let Some(k) = id.kiosk_host_id.as_deref().filter(|k| !k.is_empty()) {
        headers.insert("x-kiosk-host-id", hv(k)?);
    }
    // A PAT's scopes, so a downstream endpoint can require a specific one.
    if !id.scopes.is_empty() {
        headers.insert("x-user-scopes", hv(&id.scopes.join(","))?);
    }
    // PCI DSS JIT elevation window; only ever from the server-side lookup.
    if id.elevated_until != 0 {
        headers.insert("x-elevated-until", hv(&id.elevated_until.to_string())?);
    }
    add_gateway_identity(app, audience, &mut headers, inp.method.as_str(), &format!("/api/v1/{path}"))?;

    // httpx announces an empty body on POST/PUT/PATCH with Content-Length: 0.
    if inp.body.is_empty() && matches!(inp.method.as_str(), "POST" | "PUT" | "PATCH") {
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    let url = upstream_url(up.base(app), path, inp.query)?;
    let t0 = Instant::now();
    let sent = async {
        let resp = app
            .http
            .request(inp.method.clone(), url)
            .headers(headers)
            .body(inp.body)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let hdrs = resp.headers().clone();
        let body = resp.bytes().await?;
        Ok::<_, reqwest::Error>((status, hdrs, body))
    }
    .await;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (status, up_headers, body) = match sent {
        Ok(x) => x,
        Err(_) => {
            app.obs_record(audience, ms, true);
            tracing::error!(upstream = audience, "upstream request failed");
            return Err(Fail::http(502, format!("{audience} unreachable")));
        }
    };
    app.obs_record(audience, ms, status >= 500);

    // httpx `Headers.items()` joins a repeated header with ", ".
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for name in up_headers.keys() {
        let n = name.as_str();
        if is_hop(n) || is_identity(n) {
            continue;
        }
        let mut joined: Vec<u8> = Vec::new();
        for (i, v) in up_headers.get_all(name).iter().enumerate() {
            if i > 0 {
                joined.extend_from_slice(b", ");
            }
            joined.extend_from_slice(v.as_bytes());
        }
        if let Ok(v) = HeaderValue::from_bytes(&joined) {
            out.push((name.clone(), v));
        }
    }
    Ok(Proxied {
        status,
        headers: out,
        body,
    })
}

// ---- host visibility ---------------------------------------------------------

async fn get_json(
    app: &App,
    url: String,
    headers: HeaderMap,
    query: &[(&str, &str)],
) -> Result<Value, Fail> {
    let r = app
        .http
        .get(url)
        .headers(headers)
        .query(query)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .and_then(|r| r.error_for_status());
    match r {
        Ok(r) => r.json::<Value>().await.map_err(|_| Fail::Internal),
        Err(_) => Err(Fail::http(502, "upstream service unreachable")),
    }
}

fn token_headers(app: &App, audience: &str) -> Result<HeaderMap, Fail> {
    let mut h = HeaderMap::new();
    h.insert("x-service-token", hv(&app.token_or_fail(audience)?)?);
    Ok(h)
}

async fn all_hosts(app: &App) -> Result<Vec<Value>, Fail> {
    let hosts = get_json(
        app,
        format!("{}/api/v1/hosts", app.cfg.inventory_url),
        system_headers(app, "inventory-service", "GET", "/api/v1/hosts")?,
        &[],
    )
    .await?;
    match hosts {
        Value::Array(a) => Ok(a),
        _ => Err(Fail::Internal),
    }
}

/// The hosts this caller may see, or None when they may see every host.
async fn visible_hosts(app: &App, id: &Identity) -> Result<Option<Vec<Value>>, Fail> {
    // identity first, then inventory: the first failure is the one reported
    let authz = get_json(
        app,
        format!("{}/api/v1/internal/authz/host-ids", app.cfg.identity_url),
        token_headers(app, "identity-service")?,
        &[("user_id", id.user_id.as_str()), ("include_view", "true")],
    )
    .await
    .inspect_err(|_| tracing::error!("PAM host filter: upstream request failed"))?;
    let hosts = all_hosts(app)
        .await
        .inspect_err(|_| tracing::error!("PAM host filter: upstream request failed"))?;
    if authz.get("is_admin").is_some_and(sr_rbaccore::truthy) {
        return Ok(None);
    }
    let host_ids = util::str_list(authz.get("host_ids"));
    let group_ids = util::str_list(authz.get("host_group_ids"));
    let mut out = Vec::new();
    for h in hosts {
        let hid = h.get("id").and_then(Value::as_str).ok_or(Fail::Internal)?;
        let groups = util::str_list(h.get("group_ids"));
        if host_ids.iter().any(|x| x == hid) || groups.iter().any(|g| group_ids.contains(g)) {
            out.push(h);
        }
    }
    Ok(Some(out))
}

pub async fn filtered_hosts(app: &App, id: &Identity) -> Result<Response, Fail> {
    match visible_hosts(app, id).await? {
        Some(v) => Ok(util::json_response(200, &Value::Array(v))),
        None => Ok(util::json_response(
            200,
            &Value::Array(all_hosts(app).await?),
        )),
    }
}

pub async fn kiosk_filtered_hosts(app: &App, kiosk_host_id: &str) -> Result<Response, Fail> {
    let hosts = all_hosts(app)
        .await
        .inspect_err(|_| tracing::error!("kiosk host filter: upstream request failed"))?;
    let mut out = Vec::new();
    for h in hosts {
        let hid = h.get("id").and_then(Value::as_str).ok_or(Fail::Internal)?;
        if hid == kiosk_host_id {
            out.push(h);
        }
    }
    Ok(util::json_response(200, &Value::Array(out)))
}

/// `hosts/<id>` or `hosts/<id>/test`, optional trailing `/`; id `[0-9A-Za-z][0-9A-Za-z-]{0,63}`.
fn host_id_of(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("hosts/")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let id = rest.strip_suffix("/test").unwrap_or(rest);
    let b = id.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-');
    ok.then_some(id)
}

/// For a path under `hosts/`: Some(id) the host it acts on, Some("") for a path
/// that must be refused, None when it needs no host check.
pub fn host_path_target(path: &str) -> Option<String> {
    if path == "hosts" || !path.starts_with("hosts/") || path == "hosts/sync-from-zabbix" {
        return None;
    }
    Some(host_id_of(path).unwrap_or("").to_string())
}

pub async fn host_visible(app: &App, id: &Identity, host_id: &str) -> Result<bool, Fail> {
    if let Some(k) = id.kiosk_host_id.as_deref().filter(|k| !k.is_empty()) {
        return Ok(host_id == k);
    }
    match visible_hosts(app, id).await? {
        None => Ok(true),
        Some(v) => Ok(v
            .iter()
            .any(|h| h.get("id").and_then(Value::as_str) == Some(host_id))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_paths() {
        assert_eq!(host_path_target("hosts"), None);
        assert_eq!(host_path_target("hosts/sync-from-zabbix"), None);
        assert_eq!(host_path_target("zones/x"), None);
        assert_eq!(host_path_target("hosts/abc-1").as_deref(), Some("abc-1"));
        assert_eq!(
            host_path_target("hosts/abc-1/test/").as_deref(),
            Some("abc-1")
        );
        assert_eq!(host_path_target("hosts/abc/extra").as_deref(), Some(""));
        assert_eq!(host_path_target("hosts/").as_deref(), Some(""));
        assert_eq!(host_path_target("hosts/-a").as_deref(), Some(""));
        assert_eq!(host_path_target("hosts/a?b").as_deref(), Some(""));
        assert_eq!(
            host_path_target(&format!("hosts/{}", "a".repeat(65))).as_deref(),
            Some("")
        );
    }
    #[test]
    fn routes() {
        assert!(service_route("auth").is_some());
        assert!(service_route("internal").is_none());
        assert_eq!(
            service_route("changes").map(|u| u.audience()),
            Some("posture-service")
        );
    }
    #[test]
    fn inbound_identity_is_dropped() {
        let mut h = HeaderMap::new();
        for n in IDENTITY_HEADERS {
            h.insert(
                HeaderName::from_static(n),
                HeaderValue::from_static("forged"),
            );
        }
        h.insert("host", HeaderValue::from_static("x"));
        h.insert("x-other", HeaderValue::from_static("keep"));
        let f = filtered_request_headers(&h);
        assert_eq!(f.len(), 1);
        assert!(f.contains_key("x-other"));
    }
    #[test]
    fn url_query_reencoded() {
        let u = upstream_url("http://h:1", "a/b", &[("q".into(), "x y".into())]).unwrap();
        assert_eq!(u.as_str(), "http://h:1/api/v1/a/b?q=x+y");
    }
}

#[cfg(test)]
mod url_tests {
    use super::*;

    fn q(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn last_duplicate_query_value_wins_in_first_seen_order() {
        let u = upstream_url(
            "http://h:1",
            "zones",
            &q(&[("a", "1"), ("b", "x"), ("a", "2")]),
        )
        .unwrap();
        assert_eq!(u.as_str(), "http://h:1/api/v1/zones?a=2&b=x");
    }

    #[test]
    fn query_in_the_decoded_path_is_dropped_like_httpx() {
        let u = upstream_url("http://h:1", "zones/a?b=c", &[]).unwrap();
        assert_eq!(u.as_str(), "http://h:1/api/v1/zones/a");
    }

    #[test]
    fn control_characters_and_backslashes() {
        assert!(upstream_url("http://h:1", "zones/a\0b", &[]).is_err());
        let u = upstream_url("http://h:1", "zones/a\\b", &[]).unwrap();
        assert_eq!(u.path(), "/api/v1/zones/a%5Cb");
    }
}
