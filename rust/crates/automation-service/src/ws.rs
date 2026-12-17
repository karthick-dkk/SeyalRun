//! The two WebSocket routes of main.py: `/ws/jobs/{run_id}/log` (app/api/job_runs.py
//! `ws_job_log`) and `/ws/notifications` (app/api/notifications.py `ws_notifications`).
//!
//! Handshake, as Starlette/uvicorn answer it: any other path, a bad service token
//! (`require_ws_service_token`) or no X-User-Id (rebuilt by the gateway-identity layer from
//! a signed token) closes before accept, which the client sees as an HTTP 403 with an empty
//! `text/plain` body and `Connection: close`.
//!
//! After accept, the text frames are Python's `json.dumps` (default separators, ASCII
//! escapes). Where the Python handler returns without closing (a `done` received from Redis,
//! a payload it cannot handle), uvicorn keeps the connection open and silent until the
//! client leaves; so does this port. uvicorn's own protocol keepalive (a ping every 20 s,
//! closed with 1011 "keepalive ping timeout" when no pong arrives within 20 s) runs for the
//! whole connection. An exception after accept drops the TCP connection without a close frame.

use crate::api::notifications::muted_of;
use crate::fapi::header_str;
use crate::models::{get_run, list_or_empty};
use crate::pyval::{self, dumps_db};
use crate::state::{S, SERVICE};
use axum::{
    body::Body,
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        FromRequestParts, Request,
    },
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use serde_json::{json, Map, Value};
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

/// Statuses after which a run produces no more output (`_TERMINAL`).
const TERMINAL: [&str; 5] = ["success", "failed", "error", "cancelled", "rejected"];
/// `asyncio.wait_for(..., timeout=15)` of the job log tail.
const JOB_KEEPALIVE: Duration = Duration::from_secs(15);
/// `pubsub.get_message(timeout=25)` of the notification stream.
const NOTIF_KEEPALIVE: Duration = Duration::from_secs(25);
/// uvicorn's `ws_ping_interval` / `ws_ping_timeout`.
const PROTO_PING_INTERVAL: Duration = Duration::from_secs(20);
const PROTO_PING_TIMEOUT: Duration = Duration::from_secs(20);

fn ping_text() -> String {
    dumps_db(&json!({"type": "ping"}))
}

/// Closing before accept: the handshake is refused with 403.
pub fn refuse() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FORBIDDEN;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    JobLog(String),
    Notifications,
}

/// The app's two websocket routes (Starlette: `{run_id}` is one non-empty segment).
fn target(path: &str) -> Option<Target> {
    if path == "/ws/notifications" {
        return Some(Target::Notifications);
    }
    let id = path.strip_prefix("/ws/jobs/")?.strip_suffix("/log")?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some(Target::JobLog(id.to_string()))
}

/// Entry point for every request carrying `Upgrade: websocket`.
pub async fn route(s: S, req: Request, path: &str) -> Response {
    let (mut parts, _body) = req.into_parts();
    // Without `Connection: upgrade` uvicorn treats the request as plain HTTP; no HTTP route
    // lives under /ws/.
    if !connection_upgrade(&parts.headers) {
        return crate::fapi::detail_response(404, "Not Found");
    }
    // The websockets library rejects a malformed handshake before the app sees it.
    if let Some(e) = handshake_error(&parts.headers) {
        return bad_handshake(&e);
    }
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &s).await {
        Ok(u) => u,
        Err(rej) => return rej.into_response(),
    };
    let Some(t) = target(path) else {
        return refuse();
    };
    // require_ws_service_token: the header defaults to "".
    let tok = header_str(&parts.headers, "x-service-token").unwrap_or_default();
    if sr_servicetoken::verify(&tok, SERVICE, &s.cfg.service_jwt_secret).is_err() {
        return refuse();
    }
    let user_id = header_str(&parts.headers, "x-user-id").unwrap_or_default();
    if user_id.is_empty() {
        return refuse();
    }
    // On a WebSocket the gateway forwards the caller's real role as X-User-Role.
    let role = header_str(&parts.headers, "x-user-real-role")
        .filter(|r| !r.is_empty())
        .or_else(|| header_str(&parts.headers, "x-user-role").filter(|r| !r.is_empty()));
    let mut resp = upgrade
        .max_message_size(16 * 1024 * 1024)
        .on_upgrade(move |socket| async move {
            let (tx, rx) = socket.split();
            let mut c = Conn::new(tx, rx);
            let end = match t {
                Target::JobLog(id) => job_log(&s, &mut c, &id, role.as_deref(), &user_id).await,
                Target::Notifications => notifications(&s, &mut c, &user_id).await,
            };
            match end {
                End::Closed => {}
                End::Close => c.close(1000).await,
                // uvicorn drops the TCP connection without a close frame.
                End::Error => {}
                End::Linger => c.linger().await,
            }
            c.drain().await;
        });
    // The websockets library writes `Connection: Upgrade`.
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    resp
}

/// `Connection` carries the `upgrade` token (comma-separated, case-insensitive).
fn connection_upgrade(h: &axum::http::HeaderMap) -> bool {
    h.get_all(header::CONNECTION).iter().any(|v| {
        v.to_str()
            .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
            .unwrap_or(false)
    })
}

/// websockets' `check_request` after the Connection/Upgrade checks: the text of the
/// InvalidHeader it raises for the key and the version.
fn handshake_error(h: &axum::http::HeaderMap) -> Option<String> {
    use base64::Engine;
    let one = |name: &str| -> Result<String, String> {
        let vals: Vec<_> = h.get_all(name).iter().collect();
        match vals.len() {
            0 => Err(format!(
                "missing {} header; '{}'",
                canonical(name),
                name.to_ascii_lowercase()
            )),
            1 => Ok(vals[0].as_bytes().iter().map(|b| *b as char).collect()),
            _ => Err(format!(
                "invalid {} header: more than one {} header found",
                canonical(name),
                canonical(name)
            )),
        }
    };
    let key = match one("sec-websocket-key") {
        Ok(k) => k,
        Err(e) => return Some(e),
    };
    match base64::engine::general_purpose::STANDARD.decode(key.as_bytes()) {
        Ok(raw) if raw.len() == 16 => {}
        _ => return Some(format!("invalid Sec-WebSocket-Key header: {key}")),
    }
    let version = match one("sec-websocket-version") {
        Ok(v) => v,
        Err(e) => return Some(e),
    };
    if version != "13" {
        return Some(format!("invalid Sec-WebSocket-Version header: {version}"));
    }
    None
}

fn canonical(name: &str) -> &'static str {
    match name {
        "sec-websocket-key" => "Sec-WebSocket-Key",
        _ => "Sec-WebSocket-Version",
    }
}

/// The 400 the websockets library answers a malformed handshake with.
fn bad_handshake(e: &str) -> Response {
    let mut r = Response::new(Body::from(format!(
        "Failed to open a WebSocket connection: {e}.\n"
    )));
    *r.status_mut() = StatusCode::BAD_REQUEST;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

/// How a handler ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The client is gone (or the keepalive timed out): nothing more to do.
    Closed,
    /// `await websocket.close()`.
    Close,
    /// An exception escaped the handler after accept: uvicorn drops TCP, no close frame.
    Error,
    /// The handler returned without closing: the connection stays open.
    Linger,
}

/// What the client side produced while we waited for something else.
enum Ev<T> {
    Gone,
    Item(T),
    Timeout,
}

struct Conn {
    tx: SplitSink<WebSocket, Message>,
    rx: SplitStream<WebSocket>,
    next_ping: Instant,
    pong_deadline: Option<Instant>,
    closed: bool,
    /// The client sent a close frame whose echo still has to reach the wire.
    echo_pending: bool,
}

impl Conn {
    fn new(tx: SplitSink<WebSocket, Message>, rx: SplitStream<WebSocket>) -> Self {
        Conn {
            tx,
            rx,
            next_ping: Instant::now() + PROTO_PING_INTERVAL,
            pong_deadline: None,
            closed: false,
            echo_pending: false,
        }
    }

    async fn send_text(&mut self, t: String) -> bool {
        if self.closed {
            return false;
        }
        if self.tx.send(Message::Text(t)).await.is_err() {
            self.closed = true;
            return false;
        }
        true
    }

    /// Flushes the queued close echo (tungstenite writes it on the next flush).
    async fn drain(&mut self) {
        if self.echo_pending {
            self.echo_pending = false;
            let _ = self.tx.flush().await;
            let _ = self.tx.close().await;
        }
    }

    async fn close(&mut self, code: u16) {
        if self.closed {
            return;
        }
        let _ = self
            .tx
            .send(Message::Close(Some(CloseFrame {
                code,
                reason: "".into(),
            })))
            .await;
        self.closed = true;
        // Wait (briefly) for the client's close echo, as the websockets library does.
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(Ok(m)) = self.rx.next().await {
                if matches!(m, Message::Close(_)) {
                    break;
                }
            }
        })
        .await;
    }

    /// Handles one client frame; false when the client is gone.
    fn on_client(&mut self, m: Option<Result<Message, axum::Error>>) -> bool {
        match m {
            None | Some(Err(_)) => {
                self.closed = true;
                false
            }
            Some(Ok(Message::Close(_))) => {
                // The close echo is queued by the websocket layer: flushed by `drain`.
                self.closed = true;
                self.echo_pending = true;
                false
            }
            Some(Ok(Message::Pong(_))) => {
                self.pong_deadline = None;
                true
            }
            // Text/binary from the client is never read by the Python handlers; pings are
            // answered by the websocket layer.
            Some(Ok(_)) => true,
        }
    }

    /// The protocol keepalive: ping every 20 s, give up 20 s after an unanswered one.
    async fn keepalive_due(&mut self) -> bool {
        let now = Instant::now();
        if let Some(d) = self.pong_deadline {
            if now >= d {
                return false;
            }
        }
        if now >= self.next_ping {
            let payload: [u8; 4] = rand::random();
            if self.tx.send(Message::Ping(payload.to_vec())).await.is_err() {
                self.closed = true;
                return false;
            }
            self.next_ping = now + PROTO_PING_INTERVAL;
            if self.pong_deadline.is_none() {
                self.pong_deadline = Some(now + PROTO_PING_TIMEOUT);
            }
        }
        true
    }

    fn next_timer(&self) -> Instant {
        match self.pong_deadline {
            Some(d) if d < self.next_ping => d,
            _ => self.next_ping,
        }
    }

    /// Waits for `fut` for at most `wait`, while serving the client side.
    async fn wait_for<F, T>(&mut self, fut: F, wait: Duration) -> Ev<T>
    where
        F: std::future::Future<Output = T>,
    {
        tokio::pin!(fut);
        let deadline = Instant::now() + wait;
        loop {
            if self.closed {
                return Ev::Gone;
            }
            let timer = self.next_timer();
            tokio::select! {
                v = &mut fut => return Ev::Item(v),
                m = self.rx.next() => {
                    if !self.on_client(m) {
                        return Ev::Gone;
                    }
                }
                _ = sleep_until(deadline) => return Ev::Timeout,
                _ = sleep_until(timer) => {
                    if !self.keepalive_due().await {
                        self.pong_timeout().await;
                        return Ev::Gone;
                    }
                }
            }
        }
    }

    async fn pong_timeout(&mut self) {
        // websockets: "keepalive ping timeout" fails the connection with 1011.
        if !self.closed {
            let _ = self
                .tx
                .send(Message::Close(Some(CloseFrame {
                    code: 1011,
                    reason: "keepalive ping timeout".into(),
                })))
                .await;
            self.closed = true;
        }
    }

    /// The handler has returned without closing: serve the connection until the client
    /// leaves.
    async fn linger(&mut self) {
        let never = std::future::pending::<()>();
        tokio::pin!(never);
        loop {
            match self.wait_for(&mut never, Duration::from_secs(3600)).await {
                Ev::Gone => return,
                _ => continue,
            }
        }
    }
}

fn line_frame(line: &Value) -> String {
    dumps_db(&json!({"type": "line", "line": line}))
}

fn done_frame(status: &str, exit_code: Option<i32>) -> String {
    dumps_db(&json!({"type": "done", "status": status, "exit_code": exit_code}))
}

/// Subscribes a fresh pub/sub connection (`aioredis.from_url(...).pubsub()`).
async fn subscribe(s: &S, channels: &[String]) -> Option<redis::aio::PubSub> {
    let client = s.redis.client()?;
    let mut ps = tokio::time::timeout(Duration::from_secs(10), client.get_async_pubsub())
        .await
        .ok()?
        .ok()?;
    for ch in channels {
        ps.subscribe(ch).await.ok()?;
    }
    Some(ps)
}

/// `ws_job_log`: replay what was captured, then tail Redis until `done`.
async fn job_log(s: &S, c: &mut Conn, run_id: &str, role: Option<&str>, user_id: &str) -> End {
    let mut run = match get_run(&s.db, run_id).await {
        Ok(r) => r,
        Err(_) => return End::Error,
    };
    // The log is the run's output: the same people as GET /job-runs/{id} (M-2). A run the
    // caller may not see, or whose visibility cannot be checked, ends like an unknown one.
    if let Some(r) = &run {
        let tmpl = if r.job_template_id.is_empty() {
            None
        } else {
            match crate::models::get_template(&s.db, &r.job_template_id).await {
                Ok(t) => t,
                Err(_) => return End::Error,
            }
        };
        let asked = [(r.triggered_by.clone(), crate::run_authz::run_targets(&r.params, tmpl.as_ref().map(|t| &t.target_host_ids)))];
        let seen = crate::run_authz::visible_runs(s, role, user_id, &asked).await.unwrap_or_else(|_| vec![false]);
        if !seen[0] {
            run = None;
        }
    }
    let Some(run) = run else {
        if !c.send_text(done_frame("error", None)).await {
            return End::Closed;
        }
        return End::Close;
    };
    let lines = list_or_empty(&run.output_lines);
    let mut sent = 0usize;
    for l in &lines {
        if !c.send_text(line_frame(l)).await {
            return End::Closed;
        }
        sent += 1;
    }
    if TERMINAL.contains(&run.status.as_str()) {
        if !c.send_text(done_frame(&run.status, run.exit_code)).await {
            return End::Closed;
        }
        return End::Close;
    }

    let channel = format!("job:{run_id}:log");
    let Some(mut ps) = subscribe(s, std::slice::from_ref(&channel)).await else {
        return End::Error;
    };
    // The run may have finished during replay: re-check and flush the delta.
    let again = match get_run(&s.db, run_id).await {
        Ok(r) => r,
        Err(_) => return End::Error,
    };
    if let Some(run) = again {
        if TERMINAL.contains(&run.status.as_str()) {
            for l in list_or_empty(&run.output_lines).iter().skip(sent) {
                if !c.send_text(line_frame(l)).await {
                    return End::Closed;
                }
            }
            if !c.send_text(done_frame(&run.status, run.exit_code)).await {
                return End::Closed;
            }
            let _ = ps.unsubscribe(&channel).await;
            return End::Close;
        }
    }
    let end = {
        let mut stream = ps.on_message();
        loop {
            match c.wait_for(stream.next(), JOB_KEEPALIVE).await {
                Ev::Gone => break End::Closed,
                Ev::Timeout => {
                    // keepalive: don't close on quiet periods
                    if !c.send_text(ping_text()).await {
                        break End::Closed;
                    }
                }
                Ev::Item(None) => break End::Linger,
                Ev::Item(Some(msg)) => {
                    // decode_responses=True: a payload that is not UTF-8 raises.
                    let Ok(data) = msg.get_payload::<String>() else {
                        break End::Linger;
                    };
                    if !c.send_text(data.clone()).await {
                        break End::Closed;
                    }
                    // `json.loads(data).get("type") == "done"`: any failure ends the tail.
                    match pyval::loads(data.as_bytes()) {
                        Ok(Value::Object(m)) => {
                            if m.get("type") == Some(&json!("done")) {
                                break End::Linger;
                            }
                        }
                        _ => break End::Linger,
                    }
                }
            }
        }
    };
    let _ = ps.unsubscribe(&channel).await;
    end
}

/// `payload.get("severity") in muted`; Err when Python raises (unhashable severity).
fn is_muted(severity: Option<&Value>, muted: &[Value]) -> Result<bool, ()> {
    let sev = severity.unwrap_or(&Value::Null);
    if matches!(sev, Value::Array(_) | Value::Object(_)) {
        return Err(());
    }
    Ok(muted.iter().any(|m| py_eq(m, sev)))
}

/// Python `==` between two hashable JSON scalars (1 == 1.0 == True).
fn py_eq(a: &Value, b: &Value) -> bool {
    fn num(v: &Value) -> Option<f64> {
        match v {
            Value::Bool(b) => Some(*b as i64 as f64),
            Value::Number(n) => n.as_f64(),
            _ => None,
        }
    }
    match (num(a), num(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn notification_frame(payload: &Map<String, Value>) -> String {
    let mut m = Map::new();
    m.insert("type".into(), json!("notification"));
    for (k, v) in payload {
        m.insert(k.clone(), v.clone());
    }
    dumps_db(&Value::Object(m))
}

/// `ws_notifications`: the caller's own channel and the broadcast one, minus muted severities.
async fn notifications(s: &S, c: &mut Conn, user_id: &str) -> End {
    let muted: Vec<Value> = match muted_of(&s.db, user_id).await {
        Ok(Some(v)) => match v {
            // set(...) of a stored list; a list holding a list/dict is unhashable.
            Value::Array(a) => {
                if a.iter().any(|x| matches!(x, Value::Array(_) | Value::Object(_))) {
                    return End::Error;
                }
                a
            }
            Value::Object(m) => m.keys().map(|k| json!(k)).collect(),
            Value::String(st) => st.chars().map(|ch| json!(ch.to_string())).collect(),
            _ => return End::Error,
        },
        Ok(None) => vec![],
        Err(_) => return End::Error,
    };
    let channels = vec![
        format!("notifications:{user_id}"),
        "notifications:broadcast".to_string(),
    ];
    let Some(mut ps) = subscribe(s, &channels).await else {
        return End::Error;
    };
    // Python reads each subscribe confirmation as "no message" and answers it with a ping.
    for _ in &channels {
        if !c.send_text(ping_text()).await {
            return End::Closed;
        }
    }
    let mut stream = ps.on_message();
    loop {
        match c.wait_for(stream.next(), NOTIF_KEEPALIVE).await {
            Ev::Gone => return End::Closed,
            Ev::Timeout => {
                if !c.send_text(ping_text()).await {
                    return End::Closed;
                }
            }
            Ev::Item(None) => return End::Linger,
            Ev::Item(Some(msg)) => {
                let Ok(data) = msg.get_payload::<String>() else {
                    return End::Linger;
                };
                let payload = match pyval::loads(data.as_bytes()) {
                    Ok(Value::Object(m)) => m,
                    _ => return End::Linger,
                };
                // "critical" is never mutable: this only ever drops info/medium.
                match is_muted(payload.get("severity"), &muted) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(()) => return End::Linger,
                }
                if !c.send_text(notification_frame(&payload)).await {
                    return End::Closed;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(target("/ws/notifications"), Some(Target::Notifications));
        assert_eq!(target("/ws/jobs/abc/log"), Some(Target::JobLog("abc".into())));
        assert_eq!(target("/ws/jobs//log"), None);
        assert_eq!(target("/ws/jobs/a/b/log"), None);
        assert_eq!(target("/ws/notifications/"), None);
        assert_eq!(target("/ws/jobs/abc/log/"), None);
        assert_eq!(target("/api/v1/notifications"), None);
    }

    #[test]
    fn frames_are_python_json_dumps() {
        assert_eq!(ping_text(), r#"{"type": "ping"}"#);
        assert_eq!(line_frame(&json!("\u{e9}")), r#"{"type": "line", "line": "\u00e9"}"#);
        assert_eq!(
            done_frame("error", None),
            r#"{"type": "done", "status": "error", "exit_code": null}"#
        );
        let p = match pyval::loads(br#"{"id": "n1", "type": "x", "severity": "critical", "x": 1.0}"#).unwrap() {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        assert_eq!(
            notification_frame(&p),
            r#"{"type": "x", "id": "n1", "severity": "critical", "x": 1.0}"#
        );
    }

    #[test]
    fn muting_matches_python_membership() {
        let muted = vec![json!("info"), json!(1)];
        assert_eq!(is_muted(Some(&json!("info")), &muted), Ok(true));
        assert_eq!(is_muted(Some(&json!("critical")), &muted), Ok(false));
        assert_eq!(is_muted(None, &muted), Ok(false));
        assert_eq!(is_muted(Some(&json!(true)), &muted), Ok(true));
        assert_eq!(is_muted(Some(&json!(["info"])), &muted), Err(()));
    }

    #[test]
    fn handshake_errors_read_like_websockets() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("keep-alive, Upgrade"));
        assert!(connection_upgrade(&h));
        assert_eq!(
            handshake_error(&h).unwrap(),
            "missing Sec-WebSocket-Key header; 'sec-websocket-key'"
        );
        h.insert("sec-websocket-key", HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(
            handshake_error(&h).unwrap(),
            "missing Sec-WebSocket-Version header; 'sec-websocket-version'"
        );
        h.insert("sec-websocket-version", HeaderValue::from_static("8"));
        assert_eq!(
            handshake_error(&h).unwrap(),
            "invalid Sec-WebSocket-Version header: 8"
        );
        h.insert("sec-websocket-version", HeaderValue::from_static("13"));
        assert_eq!(handshake_error(&h), None);
        h.insert("sec-websocket-key", HeaderValue::from_static("AAAA"));
        assert_eq!(
            handshake_error(&h).unwrap(),
            "invalid Sec-WebSocket-Key header: AAAA"
        );
        let mut n = HeaderMap::new();
        n.insert("connection", HeaderValue::from_static("keep-alive"));
        assert!(!connection_upgrade(&n));
        assert_eq!(
            bad_handshake("x").headers()[header::CONTENT_TYPE],
            "text/plain"
        );
    }

    #[test]
    fn refusal_is_an_empty_403() {
        let r = refuse();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/plain");
        assert_eq!(r.headers()[header::CONNECTION], "close");
    }
}
