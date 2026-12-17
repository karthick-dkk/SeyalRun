//! WebSocket reverse proxy for terminal sessions, job logs and notifications
//! (ws_proxy.py). Browsers cannot send Authorization on an upgrade, so the
//! token travels as `?token=`; it is authenticated, RBAC-checked like a GET, and
//! never forwarded. A refused upgrade is an HTTP 403 handshake (what Starlette's
//! close-before-accept becomes).

use crate::state::App;
use crate::util::{self, query_last};
use crate::{auth, rbac};
use axum::{
    extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    http::StatusCode,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, OnceLock};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, http::HeaderValue, Message as TMessage,
};

fn refuse() -> Response {
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = StatusCode::FORBIDDEN;
    r
}

/// (WS base from settings, audience, REST segment used for the RBAC check)
fn ws_route(segment: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match segment {
        "ssh" => Some(("terminal", "terminal-service", "ssh")),
        "jobs" => Some(("automation", "automation-service", "job-runs")),
        "notifications" => Some(("automation", "automation-service", "notifications")),
        _ => None,
    }
}

pub async fn handle(
    app: Arc<App>,
    ws: WebSocketUpgrade,
    path: String,
    query: Vec<(String, String)>,
) -> Response {
    // Forwarded verbatim upstream: refuse what could reach another route than the RBAC segment.
    if !path_is_plain(&path) {
        return refuse();
    }
    let segment = path.split('/').next().unwrap_or("").to_string();
    let Some((which, audience, rbac_seg)) = ws_route(&segment) else {
        return refuse();
    };
    let token = query_last(&query, "token").unwrap_or("").to_string();
    let mut id = match auth::resolve_identity_from_token(&app, &token).await {
        Ok(id) => id,
        // invalid -> 4401, could-not-check -> 1013: both are a refused handshake
        Err(_) => return refuse(),
    };
    // Zero-trust: every HTTP-side gate applies to the upgrade too (the Python gateway checks
    // only RBAC here, so a password-change/MFA-pending session or a scope-limited PAT could
    // open a terminal; Rust refuses).
    if crate::handlers::state_gates(&id, rbac_seg).is_err() {
        return refuse();
    }
    if id.is_pat && !sr_apiscopes::scope_allows(&id.scopes, rbac_seg, "GET", rbac_seg) {
        return refuse();
    }
    let roles = id.effective_roles();
    match rbac::is_authorized(&app, &roles, "GET", rbac_seg) {
        Ok(true) => {}
        _ => return refuse(),
    }
    id.role = rbac::primary_role(&roles); // forward the real role (PAM correctness)

    // Forward terminal-size hints etc.; the client's token stays here.
    // (a repeated key collapses to its last value, as Starlette's dict does)
    let mut fwd: Vec<(String, String)> = Vec::new();
    for (k, v) in query.iter().filter(|(k, _)| k != "token") {
        match fwd.iter_mut().find(|(fk, _)| fk == k) {
            Some(e) => e.1 = v.clone(),
            None => fwd.push((k.clone(), v.clone())),
        }
    }
    let mut url = format!("{}/ws/{}", app.cfg.ws_base(which), path);
    if !fwd.is_empty() {
        url.push('?');
        url.push_str(&util::urlencode(&fwd));
    }
    let Some(service_token) = app.mint(audience) else {
        return refuse();
    };
    let mut hdrs = axum::http::HeaderMap::new();
    let ok = (|| -> Option<()> {
        hdrs.insert("x-service-token", service_token.parse().ok()?);
        hdrs.insert(
            "x-user-id",
            HeaderValue::from_bytes(id.user_id.as_bytes()).ok()?,
        );
        hdrs.insert(
            "x-user-name",
            HeaderValue::from_bytes(id.username.as_bytes()).ok()?,
        );
        hdrs.insert(
            "x-user-role",
            HeaderValue::from_bytes(id.role.as_bytes()).ok()?,
        );
        if let Some(k) = id.kiosk_host_id.as_deref().filter(|k| !k.is_empty()) {
            hdrs.insert(
                "x-kiosk-host-id",
                HeaderValue::from_bytes(k.as_bytes()).ok()?,
            );
        }
        // A WebSocket upgrade is a GET of the upstream path (L-6).
        crate::proxy::add_gateway_identity(&app, audience, &mut hdrs, "GET", &format!("/ws/{path}")).ok()
    })();
    if ok.is_none() {
        return refuse();
    }
    let sid: String = path
        .rsplit('/')
        .next()
        .unwrap_or("")
        .chars()
        .take(8)
        .collect();
    ws.on_upgrade(move |socket| pump(socket, url, hdrs, sid))
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            if let Ok(f) = std::fs::File::open(path) {
                for c in rustls_pemfile::certs(&mut std::io::BufReader::new(f)).flatten() {
                    let _ = roots.add(c);
                }
            }
        }
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

async fn pump(socket: WebSocket, url: String, hdrs: axum::http::HeaderMap, sid: String) {
    let (mut c_tx, mut c_rx) = socket.split();
    let connected = async {
        let mut req = url.as_str().into_client_request().ok()?;
        for (k, v) in hdrs.iter() {
            req.headers_mut().insert(k.clone(), v.clone());
        }
        let connector = tokio_tungstenite::Connector::Rustls(tls_config());
        tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector))
            .await
            .map_err(|e| tracing::warn!(session = sid.as_str(), error = %e, "ws upstream connection failed"))
            .ok()
    }
    .await;
    if let Some((upstream, _)) = connected {
        tracing::info!(session = sid.as_str(), "ws upstream connected");
        let (mut u_tx, mut u_rx) = upstream.split();
        let from_client = async {
            // Only text frames travel client -> upstream (as `receive_text()` does).
            while let Some(Ok(m)) = c_rx.next().await {
                match m {
                    Message::Text(t) => {
                        if u_tx.send(TMessage::Text(t)).await.is_err() {
                            break;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Binary(_) | Message::Close(_) => break,
                }
            }
        };
        let from_upstream = async {
            while let Some(Ok(m)) = u_rx.next().await {
                let out = match m {
                    TMessage::Text(t) => Message::Text(t),
                    TMessage::Binary(b) => Message::Binary(b),
                    TMessage::Close(_) => break,
                    _ => continue,
                };
                if c_tx.send(out).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = from_client => tracing::info!(session = sid.as_str(), "ws pump: first task done: from_client"),
            _ = from_upstream => tracing::info!(session = sid.as_str(), "ws pump: first task done: from_upstream"),
        }
    }
    let _ = c_tx
        .send(Message::Close(Some(CloseFrame {
            code: 1000,
            reason: "".into(),
        })))
        .await;
}

/// No dot segments, `?`, `#`, backslash or control characters (the Python gateway applies the same rule).
fn path_is_plain(path: &str) -> bool {
    !path.split('/').any(|s| s == "." || s == "..")
        && !path
            .chars()
            .any(|c| matches!(c, '?' | '#' | '\\') || c.is_control())
}

#[cfg(test)]
mod path_tests {
    use super::path_is_plain;
    #[test]
    fn plain_paths_only() {
        for ok in ["ssh/abc-1", "jobs/7", "notifications"] {
            assert!(path_is_plain(ok), "{ok}");
        }
        for bad in [
            "ssh/../jobs/1",
            "./ssh",
            "ssh/..",
            "ssh?x",
            "ssh#f",
            "ssh\\x",
            "ssh/a\nb",
            "ssh/\u{7f}",
        ] {
            assert!(!path_is_plain(bad), "{bad:?}");
        }
    }
}
