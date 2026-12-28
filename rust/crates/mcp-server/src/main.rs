//! Rust port of core/services/mcp-server: the MCP front door (streamable-HTTP, JSON-RPC 2.0
//! over `POST /mcp`) that lets AI agents operate SeyalRun with a scoped Personal Access Token.
//!
//! Same port (8110), routes, headers, status codes and JSON bodies as the FastAPI service.
//! Like the Python service it holds no secret and does no authorization of its own: the
//! caller's PAT is forwarded to api-gateway on every tool/resource call and the gateway
//! enforces scopes, role, authorization, rate limit and audit. It therefore has no
//! service token and no gateway identity either (Python has neither): it is the one
//! internet-facing service, and its image carries no signing code.

mod log;
mod pyfmt;
mod rpc;

use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{on, MethodFilter},
    Router,
};
use rpc::Rpc;
use serde_json::{json, Value};
use std::sync::Arc;

const SERVICE: &str = "mcp-server";
const ROUTES: [&str; 3] = ["/mcp", "/health", "/.well-known/oauth-protected-resource"];

struct AppState {
    rpc: Rpc,
}
type S = Arc<AppState>;

fn env(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}

// ---- responses ------------------------------------------------------------

fn raw_json(status: StatusCode, body: String) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    raw_json(
        status,
        serde_json::to_string(v).unwrap_or_else(|_| "null".into()),
    )
}

/// What uvicorn answers when the application raised.
fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        "Internal Server Error",
    )
        .into_response()
}

fn detail(status: StatusCode, msg: &'static str) -> Response {
    json_response(status, &json!({ "detail": msg }))
}

/// Header text as Python sees it (latin-1).
fn latin1(v: &HeaderValue) -> String {
    v.as_bytes().iter().map(|b| *b as char).collect()
}

/// Python `str.strip()` whitespace (`isspace`, which includes U+001C..U+001F).
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Public origin as seen by the client. MCP_PUBLIC_ORIGIN (e.g. https://seyalrun.example.com)
/// pins it so no request header can change the advertised URLs; without it, the edge's
/// forwarded headers are used (the edge sets X-Forwarded-Host itself, replacing any value the
/// client sent).
fn origin(h: &HeaderMap, pinned: &str) -> String {
    let pinned = pinned.trim_end_matches('/');
    if !pinned.is_empty() {
        return pinned.to_string();
    }
    let get = |k: &str| h.get(k).map(latin1);
    let proto = get("x-forwarded-proto").unwrap_or_else(|| "http".into());
    let host = get("x-forwarded-host")
        .filter(|v| !v.is_empty())
        .or_else(|| get("host").filter(|v| !v.is_empty()))
        .unwrap_or_default();
    format!("{proto}://{host}")
}

fn pinned_origin() -> String {
    std::env::var("MCP_PUBLIC_ORIGIN").unwrap_or_default()
}

async fn protected_resource_metadata(headers: HeaderMap) -> Response {
    let o = origin(&headers, &pinned_origin());
    json_response(
        StatusCode::OK,
        &json!({
            "resource": format!("{o}/mcp"),
            // SeyalRun is the authority: PATs are minted in Admin -> Security.
            "authorization_servers": [o],
            "bearer_methods_supported": ["header"],
        }),
    )
}

fn unauthorized(headers: &HeaderMap, pinned: &str) -> Response {
    let meta = format!(
        "{}/.well-known/oauth-protected-resource",
        origin(headers, pinned)
    );
    // Starlette encodes header text as latin-1; what it cannot encode, or h11 refuses, is a
    // server error in Python, so never a 401 without the discovery pointer here either.
    let line = format!("Bearer resource_metadata=\"{meta}\"");
    let bytes: Option<Vec<u8>> = line.chars().map(|c| u8::try_from(c as u32).ok()).collect();
    let Some(www) = bytes.and_then(|b| HeaderValue::from_bytes(&b).ok()) else {
        return internal_error();
    };
    let mut r = json_response(
        StatusCode::UNAUTHORIZED,
        &json!({"jsonrpc": "2.0", "id": null,
                "error": {"code": rpc::ERR_AUTH,
                          "message": "authentication required: send Authorization: Bearer sr_<token>"}}),
    );
    r.headers_mut().insert(header::WWW_AUTHENTICATE, www);
    r
}

/// The PAT: `Authorization: Bearer <pat>`, case-sensitive scheme, stripped; None when absent/empty.
fn bearer(h: &HeaderMap) -> Option<String> {
    let a = h.get(header::AUTHORIZATION).map(latin1)?;
    let t = a.strip_prefix("Bearer ")?.trim_matches(is_py_space);
    (!t.is_empty()).then(|| t.to_string())
}

/// Python's json.loads stops at its recursion limit (about a thousand levels) and answers 500;
/// serde_json's own limit is 128, which would refuse documents Python accepts. Nesting is
/// measured first (cheap, no allocation) and anything deeper than MAX_DEPTH is refused, so the
/// parser itself can run without a limit and never overflows the stack on hostile input.
const MAX_DEPTH: usize = 900;

fn nesting_ok(raw: &[u8]) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &b in raw {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return false;
                    }
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    true
}

fn parse_body(raw: &[u8]) -> Option<Value> {
    use serde::Deserialize;
    if !nesting_ok(raw) {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(raw);
    de.disable_recursion_limit();
    let v = Value::deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(v)
}

/// A response body as Starlette renders it: compact, UTF-8, NaN refused (-> 500).
fn render(v: &Value) -> Option<String> {
    pyfmt::dumps(v, false, false, false).ok()
}

async fn mcp_endpoint(State(s): State<S>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(pat) = bearer(&headers) else {
        return unauthorized(&headers, &pinned_origin());
    };
    // request.json(): anything that does not parse is an unhandled error (500).
    let raw: &[u8] = body.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&body);
    let Some(payload) = parse_body(raw) else {
        return internal_error();
    };
    match payload {
        Value::Array(msgs) => {
            // JSON-RPC batch, answered one after the other.
            let mut out = Vec::new();
            for m in &msgs {
                match s.rpc.handle(m, Some(&pat)).await {
                    Ok(Some(r)) => out.push(r),
                    Ok(None) => {}
                    Err(_) => return internal_error(),
                }
            }
            match render(&Value::Array(out)) {
                Some(b) => raw_json(StatusCode::OK, b),
                None => internal_error(),
            }
        }
        single => match s.rpc.handle(&single, Some(&pat)).await {
            // a notification: no response body (Starlette renders None as `null`)
            Ok(None) => raw_json(StatusCode::ACCEPTED, "null".into()),
            Ok(Some(r)) => match render(&r) {
                Some(b) => raw_json(StatusCode::OK, b),
                None => internal_error(),
            },
            Err(_) => internal_error(),
        },
    }
}

async fn health(State(s): State<S>) -> Response {
    json_response(
        StatusCode::OK,
        &json!({"status": "ok", "tools": s.rpc.tool_count()}),
    )
}

// ---- routing as FastAPI/Starlette answers it ---------------------------------

fn method_not_allowed(allow: &'static str) -> Response {
    let mut r = detail(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    r
}

/// Unknown path: Starlette's `redirect_slashes` first (307 to the path with the trailing slash
/// stripped or added when that one exists), else FastAPI's 404.
async fn not_found(req: Request) -> Response {
    let path = req.uri().path();
    let alt = if path.ends_with('/') {
        path.trim_end_matches('/').to_string()
    } else {
        format!("{path}/")
    };
    if ROUTES.contains(&alt.as_str()) {
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let loc = match req.headers().get(header::HOST).map(latin1) {
            Some(h) => format!("http://{h}{alt}{query}"),
            None => format!("{alt}{query}"),
        };
        if let Ok(v) = HeaderValue::from_str(&loc) {
            let mut r = Response::new(axum::body::Body::empty());
            *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
            r.headers_mut().insert(header::LOCATION, v);
            return r;
        }
    }
    detail(StatusCode::NOT_FOUND, "Not Found")
}

fn app(state: S) -> Router {
    Router::new()
        .route(
            "/mcp",
            on(MethodFilter::POST, mcp_endpoint).fallback(|| async { method_not_allowed("POST") }),
        )
        .route(
            "/health",
            on(MethodFilter::GET, health)
                .head(|| async { method_not_allowed("GET") })
                .fallback(|| async { method_not_allowed("GET") }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            on(MethodFilter::GET, protected_resource_metadata)
                .head(|| async { method_not_allowed("GET") })
                .fallback(|| async { method_not_allowed("GET") }),
        )
        .fallback(not_found)
        .with_state(state)
}

fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let ok = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 8110)),
        std::time::Duration::from_secs(3),
    )
    .and_then(|mut c| {
        c.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        c.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
        let mut b = String::new();
        c.read_to_string(&mut b)?;
        Ok(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
    })
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

/// Worker stack size. Request bodies may nest up to MAX_DEPTH levels and parsing, cloning, dumping
/// and dropping all recurse; the default 2 MiB stack overflows (a crash, i.e. remote DoS) at about
/// 850 levels in a debug build. Stack memory is reserved lazily, so this costs nothing at rest.
const WORKER_STACK: usize = 64 * 1024 * 1024;

fn main() {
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
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        healthcheck();
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "info").to_lowercase()))
            .with(log::JsonLines::new(SERVICE, ""))
            .init();
    }
    // GATEWAY_URL as Python reads it at import: only an unset variable falls back.
    let gateway = std::env::var("GATEWAY_URL").unwrap_or_else(|_| "http://api-gateway:8000".into());
    let state = Arc::new(AppState {
        rpc: Rpc::new(&gateway),
    });
    let listener = match tokio::net::TcpListener::bind(env("BIND", "0.0.0.0:8110")).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(target: "mcp_server", "listening, gateway {gateway}");
    if let Err(e) = axum::serve(listener, app(state)).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use tower::ServiceExt;

    /// A gateway that is not there: the policy read fails, so the defaults apply.
    fn state() -> S {
        Arc::new(AppState {
            rpc: Rpc::new("http://127.0.0.1:1"),
        })
    }

    async fn send(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, HeaderMap, String) {
        let mut b = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let resp = app(state())
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let h = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, h, String::from_utf8_lossy(&body).into_owned())
    }

    const AUTH: (&str, &str) = ("authorization", "Bearer sr_test");

    #[tokio::test]
    async fn no_bearer_token_is_401_with_the_discovery_pointer() {
        for hs in [
            vec![],
            vec![("authorization", "Basic abc")],
            vec![("authorization", "bearer sr_x")], // the scheme is case-sensitive, as in Python
            vec![("authorization", "Bearer ")],
            vec![("authorization", "Bearer    ")],
        ] {
            let mut hs = hs;
            hs.push(("host", "mcp.example.com"));
            let (c, h, b) = send("POST", "/mcp", &hs, "{}").await;
            assert_eq!(c, 401, "{hs:?}");
            assert_eq!(
                h.get("www-authenticate").unwrap(),
                "Bearer resource_metadata=\"http://mcp.example.com/.well-known/oauth-protected-resource\""
            );
            assert_eq!(
                b,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"authentication required: send Authorization: Bearer sr_<token>"}}"#
            );
        }
        // the token is checked before the body is even read
        assert_eq!(send("POST", "/mcp", &[], "not json").await.0, 401);
    }

    #[tokio::test]
    async fn json_rpc_over_post() {
        let (c, h, b) = send(
            "POST",
            "/mcp",
            &[AUTH],
            r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
        )
        .await;
        assert_eq!(
            (c, b.as_str()),
            (200, r#"{"jsonrpc":"2.0","id":7,"result":{}}"#)
        );
        assert_eq!(h.get("content-type").unwrap(), "application/json");
        // ids are echoed as Python would print them
        let (_, _, b) = send("POST", "/mcp", &[AUTH], r#"{"id":1.50,"method":"ping"}"#).await;
        assert_eq!(b, r#"{"jsonrpc":"2.0","id":1.5,"result":{}}"#);
        let (_, _, b) = send("POST", "/mcp", &[AUTH], r#"{"id":"é","method":"ping"}"#).await;
        assert_eq!(b, r#"{"jsonrpc":"2.0","id":"é","result":{}}"#);
        // notification: 202 and the JSON `null` body Starlette renders
        let (c, _, b) = send(
            "POST",
            "/mcp",
            &[AUTH],
            r#"{"method":"notifications/initialized"}"#,
        )
        .await;
        assert_eq!((c, b.as_str()), (202, "null"));
        // batch: notifications drop out, an empty batch is an empty list
        let (c, _, b) = send(
            "POST", "/mcp", &[AUTH],
            r#"[{"id":1,"method":"ping"},{"method":"notifications/cancelled"},{"id":2,"method":"nope"}]"#,
        ).await;
        assert_eq!(c, 200);
        assert_eq!(
            b,
            r#"[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"method not found: nope"}}]"#
        );
        assert_eq!(send("POST", "/mcp", &[AUTH], "[]").await.2, "[]");
    }

    #[tokio::test]
    async fn malformed_bodies_are_500_like_uvicorn() {
        for body in [
            "",
            "not json",
            "{",
            "1",
            "\"x\"",
            "null",
            "[1]",
            r#"{"id":1e999,"method":"ping"}"#,
        ] {
            let (c, h, b) = send("POST", "/mcp", &[AUTH], body).await;
            assert_eq!(c, 500, "{body}");
            assert_eq!(b, "Internal Server Error");
            assert_eq!(h.get("content-type").unwrap(), "text/plain; charset=utf-8");
        }
    }

    #[tokio::test]
    async fn health_discovery_and_routing_errors() {
        let (c, _, b) = send("GET", "/health", &[], "").await;
        assert_eq!((c, b.as_str()), (200, r#"{"status":"ok","tools":17}"#));
        let (c, _, b) = send(
            "GET",
            "/.well-known/oauth-protected-resource",
            &[
                ("host", "h.example:8443"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "mcp.example.com"),
            ],
            "",
        )
        .await;
        assert_eq!(c, 200);
        assert_eq!(
            b,
            r#"{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://mcp.example.com"],"bearer_methods_supported":["header"]}"#
        );
        let (c, h, b) = send("GET", "/mcp", &[], "").await;
        assert_eq!((c, b.as_str()), (405, r#"{"detail":"Method Not Allowed"}"#));
        assert_eq!(h.get("allow").unwrap(), "POST");
        let (c, h, _) = send("POST", "/health", &[], "").await;
        assert_eq!((c, h.get("allow").unwrap().to_str().unwrap()), (405, "GET"));
        let (c, _, b) = send("GET", "/nope", &[], "").await;
        assert_eq!((c, b.as_str()), (404, r#"{"detail":"Not Found"}"#));
        let (c, h, _) = send("POST", "/mcp/", &[("host", "h:1")], "").await;
        assert_eq!(
            (c, h.get("location").unwrap().to_str().unwrap()),
            (307, "http://h:1/mcp")
        );
        // no /metrics route here (Python has none)
        assert_eq!(send("GET", "/metrics", &[], "").await.0, 404);
    }

    #[test]
    fn pinned_origin_wins_over_every_header() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-host", "evil.example".parse().unwrap());
        h.insert("host", "evil2.example".parse().unwrap());
        assert_eq!(
            origin(&h, "https://seyalrun.example.com/"),
            "https://seyalrun.example.com"
        );
        assert_eq!(origin(&h, ""), "http://evil.example");
        h.remove("x-forwarded-host");
        assert_eq!(origin(&h, ""), "http://evil2.example");
    }

    #[test]
    fn a_header_that_cannot_be_sent_is_never_a_bare_401() {
        let h = HeaderMap::new();
        assert_eq!(
            unauthorized(&h, "https://ok.example").status(),
            StatusCode::UNAUTHORIZED
        );
        // not latin-1, or a control character: a server error, as in Python
        assert_eq!(
            unauthorized(&h, "https://ex\u{4e2d}.com").status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            unauthorized(&h, "https://ex\u{1}.com").status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
