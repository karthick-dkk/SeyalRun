//! The interactive terminal: `/ws/ssh/{session_id}` (ws/terminal.py).
//!
//! Message protocol (JSON text frames):
//!   client -> server  {"type":"input","data":..} {"type":"resize","rows":N,"cols":N} {"type":"ping"}
//!                     {"type":"confirm","allow":bool}
//!   server -> client  {"type":"output","data":..} {"type":"pong"} {"type":"error","message":..}
//!                     {"type":"confirm_required","command":..,"filter":..,"filter_id":..}

use crate::db::{self, Sess};
use crate::expiry::{self, AccessDeadline, Answer, Need, Verdict};
use crate::pyval::{self, py_str, truthy};
use crate::rest::{pget, py_in};
use crate::ssh::{self, Auth, Conn};
use crate::up::{self, identity_get, inventory_get, safe_path_id};
use crate::{refuse_ws, Event, S};
use axum::{
    extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Utc};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use russh::{client::Msg, Channel, ChannelMsg, ChannelWriteHalf};
use serde_json::{json, Map, Value};
use std::{
    collections::VecDeque,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};

/// Supervision handles into one live session (supervision.py's SessionControl).
pub struct Control {
    pub owner_id: String,
    pub owner_name: String,
    pub controller: Mutex<Option<(String, String)>>,
    writer: Arc<ChannelWriteHalf<Msg>>,
    out: Arc<WsOut>,
}

impl Control {
    pub fn taken(&self) -> bool {
        self.controller.lock().unwrap().is_some()
    }
    pub fn controller_id(&self) -> Option<String> {
        self.controller.lock().unwrap().as_ref().map(|c| c.0.clone())
    }
    pub fn controller_name(&self) -> String {
        self.controller
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.1.clone())
            .unwrap_or_default()
    }
    /// Push input through the SAME path a keystroke takes.
    pub async fn write(&self, data: &str) -> bool {
        self.writer.data_bytes(data.as_bytes().to_vec()).await.is_ok()
    }
    /// Write a line into the operator's own terminal.
    pub async fn notify(&self, text: &str) {
        let _ = self.out.out(text).await;
    }
    /// Drop control if this user holds it, and say under which name it was held
    /// (`supervision.release_all_of`, one session's share of it).
    pub fn release_named(&self, user_id: &str) -> Option<String> {
        let mut g = self.controller.lock().unwrap();
        if g.as_ref().is_some_and(|c| c.0 == user_id) {
            return g.take().map(|c| c.1);
        }
        None
    }
    /// Drop control if this user holds it (a dropped supervisor socket must not leave the session seized).
    pub fn release_if_controller(&self, user_id: &str) -> bool {
        let mut g = self.controller.lock().unwrap();
        if g.as_ref().is_some_and(|c| c.0 == user_id) {
            *g = None;
            return true;
        }
        false
    }
}

/// The primary WebSocket, teeing "output" frames to the session's spectators.
pub struct WsOut {
    sink: tokio::sync::Mutex<SplitSink<WebSocket, Message>>,
    s: S,
    sid: String,
}

impl WsOut {
    /// `json.dumps(frame)` of Python's default settings, sent as a text frame.
    pub async fn frame(&self, v: &Value) -> bool {
        let text = pyval::dumps_db(v);
        if self.sink.lock().await.send(Message::Text(text.clone())).await.is_err() {
            return false;
        }
        if v.get("type").and_then(Value::as_str) == Some("output") {
            let subs: Vec<_> = self
                .s
                .spectators
                .lock()
                .unwrap()
                .get(&self.sid)
                .map(|v| v.iter().map(|(_, tx)| tx.clone()).collect())
                .unwrap_or_default();
            for tx in subs {
                let _ = tx.send(text.clone());
            }
        }
        true
    }
    pub async fn out(&self, data: &str) -> bool {
        self.frame(&json!({"type": "output", "data": data})).await
    }
    pub async fn err(&self, message: &str) -> bool {
        self.frame(&json!({"type": "error", "message": message})).await
    }
    pub async fn close(&self, code: u16) {
        let _ = self
            .sink
            .lock()
            .await
            .send(Message::Close(Some(CloseFrame {
                code,
                reason: "".into(),
            })))
            .await;
    }
}

/// The handshake-time checks (service token, user id) happen before accept(): a failure is a
/// refused handshake, which is what the Python service's close-before-accept looks like.
pub fn route(
    s: S,
    upgrade: WebSocketUpgrade,
    headers: HeaderMap,
    query: Vec<(String, String)>,
    sid: String,
) -> Response {
    let tok = fapi_h(&headers, "x-service-token");
    if crate::pyjwt::decode_hs256(
        &tok,
        crate::SERVICE,
        &s.cfg.service_jwt_secret,
        Utc::now().timestamp() as i128,
    )
    .is_err()
    {
        return refuse_ws();
    }
    let user_id = fapi_h(&headers, "x-user-id");
    if user_id.is_empty() {
        return refuse_ws();
    }
    let username = fapi_h(&headers, "x-user-name");
    upgrade.on_upgrade(move |ws| async move {
        handle(s, ws, sid, user_id, username, query).await;
    })
}

fn fapi_h(h: &HeaderMap, name: &str) -> String {
    crate::fapi::header_str(h, name).unwrap_or_default()
}

/// Python's `round()` (half to even).
fn round_half_even(x: f64) -> i64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 && (r as i64) % 2 != 0 {
        return r as i64 - x.signum() as i64;
    }
    r as i64
}

/// `int(query.get(name, default))`; Err where Python raises ValueError.
fn query_int(query: &[(String, String)], name: &str, default: i128) -> Result<i128, ()> {
    match query.iter().rev().find(|(k, _)| k == name) {
        None => Ok(default),
        Some((_, v)) => pyval::int_from_str(v).ok_or(()),
    }
}

// ANSI escapes stripped before a command line is judged.
fn ansi_re() -> &'static fancy_regex::Regex {
    static R: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| fancy_regex::Regex::new(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])").unwrap())
}

/// `str.isprintable` for one character.
fn printable(c: char) -> bool {
    use unicode_general_category::{get_general_category as g, GeneralCategory as C};
    if c == ' ' {
        return true;
    }
    !matches!(
        g(c),
        C::Control
            | C::Format
            | C::Surrogate
            | C::PrivateUse
            | C::Unassigned
            | C::LineSeparator
            | C::ParagraphSeparator
            | C::SpaceSeparator
    )
}

fn strip_control(text: &str) -> String {
    let t = ansi_re().replace_all(text, "");
    t.chars().filter(|c| printable(*c) || *c == '\t').collect()
}

enum Ev {
    Terminate,
    SshEnded,
    Ws(Option<Result<Message, axum::Error>>),
    Timeout,
}

/// A step that ends the session through Python's generic `except Exception` path.
struct Boom;

async fn handle(
    s: S,
    ws: WebSocket,
    sid: String,
    user_id: String,
    username: String,
    query: Vec<(String, String)>,
) {
    let (sink, mut stream) = ws.split();
    let out = Arc::new(WsOut {
        sink: tokio::sync::Mutex::new(sink),
        s: s.clone(),
        sid: sid.clone(),
    });
    // Anything Python lets escape the handler (exception after accept) ends the socket with no
    // close frame: dropping both halves does the same.
    let _ = session(&s, &out, &mut stream, &sid, &user_id, &username, &query).await;
}

struct Abrupt;

/// The longest one step of ending a session may wait for the browser or the host. The four of
/// them and the 15 s recording upload fit into the 25 s a stopping service allows (main).
const TEARDOWN_STEP: Duration = Duration::from_secs(2);

/// The most one recording may take on its way to recording-service, which accepts 96 MiB (its
/// RECORDING_BODY_LIMIT). Past it the oldest output goes: a trimmed recording, never a refused one.
const RECORDING_MAX_BYTES: usize = 64 * 1024 * 1024;

/// A session's output for the recording, within a number of frames and of bytes.
struct Frames {
    kept: VecDeque<(f64, String)>,
    bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl Frames {
    fn new(max_frames: usize, max_bytes: usize) -> Self {
        Frames { kept: VecDeque::new(), bytes: 0, max_frames, max_bytes }
    }

    /// What a frame adds to the request: its text as JSON (an escape character is 6 bytes) and
    /// the rest of the object.
    fn size(data: &str) -> usize {
        serde_json::to_string(data).map_or(data.len() * 6, |j| j.len()) + 40
    }

    fn push(&mut self, t: f64, data: String) {
        self.bytes += Self::size(&data);
        self.kept.push_back((t, data));
        while self.kept.len() > self.max_frames || self.bytes > self.max_bytes {
            let Some((_, old)) = self.kept.pop_front() else { break };
            self.bytes -= Self::size(&old);
        }
    }
}

/// The session loop turns at least every 15 s; its longest turn is the 30 s confirm wait and a
/// few identity requests. A longer one is stuck on a browser or a host that stopped reading, and
/// a stuck loop checks neither the end of access nor idleness: the session is ended.
const LOOP_STUCK: Duration = Duration::from_secs(90);

/// Returns when the loop has to be left wherever it is: a moment after a termination, or when
/// it has not turned for `stuck`.
async fn loop_overdue(terminate: &Event, turned: &Mutex<Instant>, stuck: Duration) {
    loop {
        tokio::select! {
            _ = terminate.wait() => {
                tokio::time::sleep(TEARDOWN_STEP).await;
                return;
            }
            _ = tokio::time::sleep(stuck / 18) => {
                if turned.lock().unwrap().elapsed() > stuck {
                    tracing::warn!("session ended: the browser or the host stopped reading");
                    return;
                }
            }
        }
    }
}

/// Counts a terminal handler from its start until it has ended AND its recording was sent;
/// the service does not exit before that (main::save_and_end).
struct Unsaved(S);

impl Unsaved {
    fn new(s: &S) -> Arc<Self> {
        s.unsaved.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Arc::new(Unsaved(s.clone()))
    }
}

impl Drop for Unsaved {
    fn drop(&mut self) {
        self.0.unsaved.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `_claim_terminate_event` / `_release_terminate_event`: the handler's hold on its session's
/// terminate event, taken BEFORE the session row is read and given back when the handler ends,
/// however it ends. A second connection to the same session shares the first one's event rather
/// than replacing it (a replaced event is one the kill no longer reaches).
struct EventHold {
    s: S,
    sid: String,
    event: Arc<Event>,
    left: bool,
}

impl EventHold {
    fn claim(s: &S, sid: &str) -> Self {
        let mut events = s.terminate_events.lock().unwrap();
        let event = events.entry(sid.to_string()).or_insert_with(Event::new).clone();
        *s.terminate_holders.lock().unwrap().entry(sid.to_string()).or_insert(0) += 1;
        EventHold { s: s.clone(), sid: sid.to_string(), event, left: false }
    }

    /// Give the hold back, once. `true` for the LAST holder of the session: only that handler
    /// writes the session's end to the row (while another socket of the session is open, the
    /// session has not ended). Called at the point the handler would write, so "am I the last"
    /// and "I am gone" are one step.
    fn leave(&mut self) -> bool {
        if self.left {
            return false;
        }
        self.left = true;
        let mut events = self.s.terminate_events.lock().unwrap();
        let mut holders = self.s.terminate_holders.lock().unwrap();
        let left = holders.get(&self.sid).copied().unwrap_or(0).saturating_sub(1);
        if left > 0 {
            holders.insert(self.sid.clone(), left);
            return false;
        }
        holders.remove(&self.sid);
        self.s.terminate_owners.lock().unwrap().remove(&self.sid);
        if events.get(&self.sid).is_some_and(|e| Arc::ptr_eq(e, &self.event)) {
            events.remove(&self.sid);
        }
        true
    }
}

impl Drop for EventHold {
    fn drop(&mut self) {
        self.leave();
    }
}

/// `live_sessions_of`: ids of the sessions of this user that have a handler alive right now.
pub fn live_sessions_of(s: &S, user_id: &str) -> Vec<String> {
    let owners = s.terminate_owners.lock().unwrap();
    owners.iter().filter(|(_, o)| o.as_str() == user_id).map(|(sid, _)| sid.clone()).collect()
}

/// `_user_is_active`: is this account active RIGHT NOW, asked of identity-service. Only an
/// explicit yes counts: unknown, disabled, an id that is not an id, any other answer and no
/// answer are all "no".
pub(crate) async fn user_is_active(s: &S, user_id: &str) -> bool {
    if !safe_path_id(user_id) {
        return false;
    }
    match identity_get(s, &format!("/internal/users/{user_id}/roles"), &[]).await {
        Ok(Value::Object(m)) => {
            m.get("is_active") == Some(&Value::Bool(true)) && m.get("known") == Some(&Value::Bool(true))
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn session(
    s: &S,
    out: &Arc<WsOut>,
    stream: &mut SplitStream<WebSocket>,
    sid: &str,
    user_id: &str,
    username: &str,
    query: &[(String, String)],
) -> Result<(), Abrupt> {
    let cfg = &s.cfg;
    // The terminate event is registered HERE, before the session row is even read: a terminate
    // (DELETE, terminate-by-user on deactivation) that lands at any point of the connect finds an
    // event to set. Registered only once the shell was about to start, such a kill found nothing,
    // and the handler then wrote status back to "active" over it.
    let unsaved = Unsaved::new(s);
    let mut hold = EventHold::claim(s, sid);
    let terminate_event = hold.event.clone();
    let mut sess: Sess = match db::get(&s.db, sid).await {
        Ok(Some(r)) if r.user_id == user_id => r,
        Ok(_) => {
            out.err("session not found").await;
            out.close(4404).await;
            return Ok(());
        }
        Err(e) => {
            tracing::error!("session lookup failed: {e}");
            return Err(Abrupt);
        }
    };
    if sess.status != "pending" && sess.status != "active" {
        out.err(&format!("session is {}", sess.status)).await;
        out.close(4400).await;
        return Ok(());
    }
    // The session is this user's: its terminate event now answers to their name.
    s.terminate_owners.lock().unwrap().insert(sid.to_string(), user_id.to_string());

    // Initial terminal size from the query string (the client sends it after fitting).
    let (cols0, rows0) = match (query_int(query, "cols", 80), query_int(query, "rows", 24)) {
        (Ok(c), Ok(r)) => (c.max(20), r.max(5)),
        // Python parses this AFTER connecting and dies there with the connection registered and
        // the row never activated (it was left stuck "active" before the conditional activation);
        // here nothing was started yet.
        _ => return Err(Abrupt),
    };

    // host + credential
    if !safe_path_id(&sess.host_id) || !safe_path_id(&sess.credential_id) {
        out.err("failed to fetch host/credential").await;
        out.close(4500).await;
        return Ok(());
    }
    let fetched = async {
        let host = inventory_get(s, &format!("/hosts/{}", sess.host_id), None).await?;
        let secret = inventory_get(
            s,
            &format!("/internal/credentials/{}/secret", sess.credential_id),
            Some(user_id),
        )
        .await?;
        Ok::<_, up::UpErr>((host, secret))
    }
    .await;
    let (host, cred_secret) = match fetched {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("credential fetch failed: {e:?}");
            out.err("failed to fetch host/credential").await;
            out.close(4500).await;
            return Ok(());
        }
    };
    // From here Python's code raises KeyError/AttributeError/ValueError on malformed upstream data,
    // outside any handler: the socket just dies. WHERE it dies is kept (a host without an address is
    // only noticed when the connection is set up, after the policy and access lookups).
    let host_ip_raw: Option<Value> = pget(&host, "ip").map_err(|_| Abrupt)?.cloned();
    let host_port_raw = port_of(pget(&host, "port").map_err(|_| Abrupt)?);

    // ProxyJump chain: each ancestor zone contributes at most one hop, root first.
    let mut hops: Vec<russh::client::Handle<ssh::Client>> = vec![];
    let zone_id = pget(&host, "zone_id").map_err(|_| Abrupt)?;
    if let Some(z) = zone_id.filter(|z| truthy(z)) {
        let zid = py_str(z);
        let chain_data = if safe_path_id(&zid) {
            inventory_get(s, &format!("/internal/zones/{zid}/gateway-chain"), None)
                .await
                .unwrap_or_else(|_| json!({"chain": []}))
        } else {
            out.err("failed to fetch host/credential").await;
            out.close(4500).await;
            return Ok(());
        };
        // `(host.get("ip") or "").strip().lower(), int(host.get("port") or 22)`
        let target_ip = match &host_ip_raw {
            Some(Value::String(x)) => x.clone(),
            Some(v) if truthy(v) => return Err(Abrupt),
            _ => String::new(),
        };
        let target = (target_ip.trim().to_lowercase(), host_port_raw.map_err(|_| Abrupt)?);
        let chain = match pget(&chain_data, "chain").map_err(|_| Abrupt)? {
            Some(Value::Array(a)) => a.clone(),
            None => vec![],
            Some(_) => return Err(Abrupt),
        };
        let mut chosen = vec![];
        for hop in chain {
            let hh = match pget(&hop, "host").map_err(|_| Abrupt)? {
                Some(v) if truthy(v) => py_str(v),
                _ => String::new(),
            };
            let hp = port_of(pget(&hop, "port").map_err(|_| Abrupt)?).map_err(|_| Abrupt)?;
            if (hh.trim().to_lowercase(), hp) == target {
                tracing::warn!(
                    host = hh.as_str(),
                    "gateway hop skipped — it is the target host itself"
                );
                continue;
            }
            chosen.push(hop);
        }
        for hop in chosen {
            match connect_hop(s, user_id, &hop, hops.last()).await {
                Ok(h) => hops.push(h),
                Err(exc) => {
                    let label = match pget(&hop, "zone_name") {
                        Ok(Some(z)) => py_str(z),
                        _ => match pget(&hop, "host") {
                            Ok(Some(h)) => py_str(h),
                            _ => "None".into(),
                        },
                    };
                    out.err(&format!("gateway '{label}' connection failed: {exc}")).await;
                    out.close(4502).await;
                    return Ok(());
                }
            }
        }
    }

    // initial command filters (always stamp the fetch time, even on failure)
    let mut filters: Vec<Value> = vec![];
    let mut default_deny = false;
    if let Ok(fr) = identity_get(
        s,
        "/internal/command-filters",
        &[("user_id", user_id), ("host_id", &sess.host_id)],
    )
    .await
    {
        match &fr {
            Value::Object(m) => {
                filters = m.get("filters").and_then(|f| f.as_array().cloned()).unwrap_or_default();
                default_deny = m.get("default_deny").is_some_and(truthy);
            }
            Value::Array(a) => filters = a.clone(),
            _ => {}
        }
    }
    let mut filters_fetched_at = Instant::now();

    // time-boxed grants end the session with them
    let host_id = sess.host_id.clone();
    let credential_id = sess.credential_id.clone();
    let access_answer = || async {
        match identity_get(
            s,
            "/internal/authz/resolve",
            &[
                ("user_id", user_id),
                ("host_id", &host_id),
                ("credential_id", &credential_id),
            ],
        )
        .await
        {
            Ok(r) => expiry::answer_from_resolve(&r, &credential_id),
            Err(_) => Answer::Unknown,
        }
    };
    let mut deadline: Option<AccessDeadline> = None;
    let mut deadline_tried_at;
    macro_rules! load_deadline {
        () => {{
            deadline_tried_at = Instant::now();
            if sess.elevation_used {
                deadline = Some(AccessDeadline::new(None));
            } else {
                match access_answer().await {
                    Answer::Unknown => {}
                    Answer::Gone => deadline = Some(AccessDeadline::new(Some(Utc::now()))),
                    Answer::Forever => deadline = Some(AccessDeadline::new(None)),
                    Answer::At(d) => deadline = Some(AccessDeadline::new(Some(d))),
                }
            }
        }};
    }
    load_deadline!();

    // connect to the target
    let host_ip = match host_ip_raw {
        Some(Value::String(x)) => x,
        _ => return Err(Abrupt),
    };
    let host_port = host_port_raw.map_err(|_| Abrupt)?;
    let auth = {
        let secret_type = cred_secret.get("secret_type").map(py_str).unwrap_or("password".into());
        let secret_data = cred_secret.get("secret").cloned().unwrap_or(json!({}));
        match secret_type.as_str() {
            "password" => Auth::Password(
                secret_data
                    .get("password")
                    .map(py_str)
                    .unwrap_or_default(),
            ),
            "ssh_key" => {
                let pem = secret_data.get("private_key").map(py_str).unwrap_or_default();
                let pass = secret_data
                    .get("passphrase")
                    .filter(|p| truthy(p))
                    .map(py_str);
                match russh::keys::decode_secret_key(&pem, pass.as_deref()) {
                    Ok(k) => Auth::Key(Arc::new(k)),
                    Err(_) => return Err(Abrupt),
                }
            }
            _ => Auth::Nothing,
        }
    };
    let cred_user = match cred_secret.get("username") {
        Some(Value::String(u)) => u.clone(),
        _ => return Err(Abrupt),
    };
    let conn = match ssh::connect(
        cfg.ssh_known_hosts_path.trim(),
        hops.last(),
        &host_ip,
        host_port,
        &cred_user,
        &auth,
        Some((Some(15), 20)),
    )
    .await
    {
        Ok(h) => h,
        Err(detail) => {
            let detail = if detail.trim().is_empty() {
                "ConnectionError (no further detail from the SSH server)".to_string()
            } else {
                detail
            };
            let name = match host.get("name") {
                Some(n) if truthy(n) => py_str(n),
                _ => host_ip.clone(),
            };
            out.frame(&json!({
                "type": "error",
                "message": format!("SSH connection failed: {detail}"),
                "detail": detail, "user": cred_user, "host": name,
                "address": host_ip, "port": host_port,
            }))
            .await;
            out.close(4502).await;
            // Only when no other socket of this session is open: a second socket that failed
            // to connect must not end the row under the first one.
            if hold.leave() {
                sess.status = "error".into();
                let ended = Utc::now();
                sess.ended_at = Some(ended);
                sess.error_message = detail.clone();
                let _ = db::save_end(&s.db, &sess.id, "error", Some(ended), Some(&detail)).await;
            }
            for h in &hops {
                let _ = h
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
            }
            return Ok(());
        }
    };
    drop(auth);
    let conn = Arc::new(Conn { handle: conn, hops });

    // Publish the connection so SFTP rides it instead of authenticating again.
    s.conns.lock().unwrap().insert(sid.to_string(), conn.clone());

    // The shell. Everything from here runs under the teardown below.
    let t0 = Instant::now();
    let frames = Arc::new(Mutex::new(Frames::new(cfg.recording_max_frames, RECORDING_MAX_BYTES)));
    let mut total_frames_seen: usize;
    let mut registered_control = false;

    let mut channel_for_close: Option<Arc<ChannelWriteHalf<Msg>>> = None;
    let mut reader: Option<tokio::task::JoinHandle<()>> = None;

    let run = async {
        // pending -> active with a conditional UPDATE, never from the copy read at the top: a
        // terminate that landed during the connect must stand. No row matched, or the terminate
        // event already set: no shell.
        let activated = match db::activate(&s.db, &sess.id).await {
            Ok(a) => a,
            Err(_) => return, // an exception: Python's generic handler, teardown follows
        };
        if activated {
            sess.status = "active".into();
        } else {
            match db::get(&s.db, sid).await {
                Ok(Some(cur)) => {
                    sess.status = cur.status;
                    sess.ended_at = cur.ended_at;
                }
                _ => return,
            }
        }
        if !activated || terminate_event.is_set() {
            let state = if terminate_event.is_set() { "terminated".to_string() } else { sess.status.clone() };
            out.err(&format!("session is {state}")).await;
            out.close(4400).await;
            return;
        }
        // ... and only for an account that is active now (see user_is_active).
        if !user_is_active(s, user_id).await {
            terminate_event.set();
            out.err("account is disabled").await;
            out.close(4403).await;
            return;
        }
        if terminate_event.is_set() {
            // a terminate that landed while identity was asked
            out.err("session is terminated").await;
            out.close(4400).await;
            return;
        }

        tracing::info!(session = &sid[..sid.len().min(8)], cols = cols0 as i64, rows = rows0 as i64, "create_process starting");
        let created = tokio::time::timeout(
            Duration::from_secs_f64(cfg.ssh_shell_timeout.max(0.0)),
            open_shell(&conn, cols0 as u32, rows0 as u32),
        )
        .await;
        let (rd, wr) = match created {
            Err(_) => {
                tracing::error!("create_process timed out — SSH server did not reply to shell request");
                sess.status = "error".into();
                sess.error_message = format!(
                    "SSH shell did not start within {}s (server did not reply to PTY/shell request)",
                    pyval::py_str(&json!(cfg.ssh_shell_timeout))
                );
                sess.ended_at = Some(Utc::now());
                out.err(&format!(
                    "SSH shell did not start within {}s — the server may be busy or require PTY allocation. Try reconnecting.",
                    cfg.ssh_shell_timeout as i64
                ))
                .await;
                return;
            }
            Ok(Err(_)) => return, // an exception: Python's generic handler, teardown follows
            Ok(Ok(x)) => x,
        };
        let wr = Arc::new(wr);
        channel_for_close = Some(wr.clone());

        // supervision handles
        s.controls.lock().unwrap().insert(
            sid.to_string(),
            Arc::new(Control {
                owner_id: user_id.to_string(),
                owner_name: username.to_string(),
                controller: Mutex::new(None),
                writer: wr.clone(),
                out: out.clone(),
            }),
        );
        registered_control = true;

        let ws_send_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        reader = Some(tokio::spawn(from_ssh(
            s.clone(),
            rd,
            wr.clone(),
            out.clone(),
            frames.clone(),
            t0,
            ws_send_failed.clone(),
            sid.to_string(),
            user_id.to_string(),
            username.to_string(),
            sess.host_id.clone(),
        )));
        let mut reader_h = reader.take().unwrap();

        let mut pty = (cols0 as u32, rows0 as u32);
        let mut cmd_buf = String::new();
        let mut last_input = Instant::now();
        let idle_limit = cfg.idle_timeout_seconds;

        let turned = Mutex::new(Instant::now());
        let serve = async {
            loop {
                *turned.lock().unwrap() = Instant::now();
                let ev = tokio::select! {
                    biased;
                    _ = terminate_event.wait() => Ev::Terminate,
                    _ = &mut reader_h => Ev::SshEnded,
                    m = stream.next() => Ev::Ws(m),
                    _ = tokio::time::sleep(Duration::from_secs(15)) => Ev::Timeout,
                };

                if deadline.is_none() && deadline_tried_at.elapsed() > Duration::from_secs(60) {
                    load_deadline!();
                }
                if let Some(d) = deadline.as_mut().filter(|d| d.active()) {
                    let now = Utc::now();
                    let need = d.need(now);
                    let fresh = if need == Need::Nothing { Answer::Unknown } else { access_answer().await };
                    match d.finish(need, fresh, now) {
                        Some(Verdict::Warn) if d.until.is_some() => {
                            let until = d.until.unwrap();
                            let left = round_half_even((until - Utc::now()).num_milliseconds() as f64 / 1000.0 / 60.0).max(1);
                            let _ = out.out(&format!(
                                "\r\n\x1b[33m── Your access to this host ends at {} UTC (in {} min). Save your work: the session will close then. ──\x1b[0m\r\n",
                                until.format("%H:%M"), left
                            )).await;
                            tracing::info!(until = db::iso(&until).as_str(), "session access ending soon");
                        }
                        Some(Verdict::Expire) => {
                            sess.status = "expired".into();
                            tracing::info!("session access expired");
                            let _ = tokio::time::timeout(TEARDOWN_STEP, out.out("\r\n\x1b[33m── Your access to this host has ended. Session closed. ──\x1b[0m\r\n")).await;
                            reader_h.abort();
                            return Ok(());
                        }
                        _ => {}
                    }
                }

                match ev {
                    Ev::Timeout => {
                        if idle_limit != 0 && last_input.elapsed().as_secs_f64() > idle_limit as f64 {
                            let _ = tokio::time::timeout(TEARDOWN_STEP, out.out(&format!(
                                "\r\n\x1b[33m── Disconnected after {} min of inactivity ──\x1b[0m\r\n",
                                idle_limit.div_euclid(60)
                            ))).await;
                            tracing::info!(idle_s = idle_limit, "session idle-timeout");
                            reader_h.abort();
                            return Ok(());
                        }
                        continue;
                    }
                    Ev::Terminate => {
                        reader_h.abort();
                        return Ok(());
                    }
                    Ev::SshEnded => return Ok(()),
                    Ev::Ws(None) | Ev::Ws(Some(Err(_))) => {
                        reader_h.abort();
                        return Ok(());
                    }
                    Ev::Ws(Some(Ok(Message::Text(raw)))) => {
                        // ---- one client frame
                        let msg = match pyval::loads(raw.as_bytes()) {
                            Ok(m) => m,
                            Err(pyval::LoadErr::Json(_)) => continue,
                            Err(pyval::LoadErr::Decode) => return Err(Boom),
                        };
                        let Value::Object(msg) = msg else { return Err(Boom) };
                        let kind = msg.get("type");
                        match kind.and_then(Value::as_str) {
                            Some("ping") => {
                                if !out.frame(&json!({"type": "pong"})).await {
                                    return Err(Boom);
                                }
                            }
                            Some("resize") => {
                                let rows = pyval::py_int(msg.get("rows").unwrap_or(&json!(24))).map_err(|_| Boom)?;
                                let cols = pyval::py_int(msg.get("cols").unwrap_or(&json!(80))).map_err(|_| Boom)?;
                                let changed = (cols, rows) != (pty.0 as i128, pty.1 as i128);
                                tracing::info!(new = format!("{cols}x{rows}").as_str(), changed = changed, "resize");
                                if changed {
                                    if let (Ok(c), Ok(r)) = (u32::try_from(cols), u32::try_from(rows)) {
                                        if wr.window_change(c, r, 0, 0).await.is_ok() {
                                            pty = (c, r);
                                        }
                                    }
                                }
                            }
                            Some("confirm") => {
                                // Python answers a confirm_required by waiting on a future that only
                                // THIS loop could resolve, so a reply never lands; nothing is pending.
                            }
                            Some("input") => {
                                let data = match msg.get("data") {
                                    None => continue,
                                    Some(d) if !truthy(d) => continue,
                                    Some(Value::String(d)) => d.clone(),
                                    Some(_) => return Err(Boom),
                                };
                                last_input = Instant::now();
                                cmd_buf.push_str(&data);
                                if data.contains('\r') || data.contains('\n') {
                                    let command = pyval::py_strip(&strip_control(&cmd_buf)).to_string();
                                    cmd_buf.clear();

                                    // check_filters(): refresh the policy when stale
                                    if filters_fetched_at.elapsed().as_secs_f64() > cfg.policy_refresh_seconds {
                                        if let Ok(resp) = identity_get(
                                            s,
                                            "/internal/command-filters",
                                            &[("user_id", user_id), ("host_id", &sess.host_id)],
                                        )
                                        .await
                                        {
                                            match &resp {
                                                Value::Object(m) => {
                                                    filters = m.get("filters").and_then(|f| f.as_array().cloned()).unwrap_or_default();
                                                    default_deny = m.get("default_deny").is_some_and(truthy);
                                                }
                                                Value::Array(a) => filters = a.clone(),
                                                _ => {}
                                            }
                                            filters_fetched_at = Instant::now();
                                        }
                                    }
                                    let mut matched: Option<&Value> = None;
                                    for f in &filters {
                                        let Value::Object(fm) = f else { return Err(Boom) };
                                        let mt = fm.get("match_type").cloned().unwrap_or(json!("regex"));
                                        // only the regex matcher exists; an unknown type matches nothing
                                        if mt.as_str() != Some("regex") {
                                            continue;
                                        }
                                        let pats = fm.get("patterns").cloned().unwrap_or(json!([]));
                                        let Value::Array(pats) = pats else { return Err(Boom) };
                                        let mut hit = false;
                                        for p in &pats {
                                            let Value::String(p) = p else { return Err(Boom) };
                                            match crate::regexpy::search(p, &command) {
                                                Ok(true) => {
                                                    hit = true;
                                                    break;
                                                }
                                                Ok(false) => {}
                                                Err(e) => {
                                                    tracing::error!("command filter pattern failed ({e}): ending the session");
                                                    return Err(Boom);
                                                }
                                            }
                                        }
                                        if hit {
                                            matched = Some(f);
                                            break;
                                        }
                                    }
                                    if let Some(f) = matched {
                                        let action = f.get("action").cloned().unwrap_or(json!("deny"));
                                        let fname = f.get("name").map(py_str).unwrap_or_default();
                                        let fid = f.get("id").cloned().unwrap_or(json!(""));
                                        let fid_opt = if truthy(&fid) { Some(py_str(&fid)) } else { None };
                                        // a filter id that is not text fails the insert in Python (the
                                        // row is lost, the command log line is still written)
                                        let storable = !truthy(&fid) || fid.is_string();
                                        spawn_audit_command(s, sid, &command, fid_opt.as_deref(), &py_str(&action), storable);
                                        let action_s = action.as_str().map(str::to_string);
                                        if action_s.as_deref() == Some("deny") {
                                            clear_line(&wr).await;
                                            if !out.out(&format!("\r\n[blocked by policy: {fname}]\r\n")).await {
                                                return Err(Boom);
                                            }
                                            continue;
                                        }
                                        if action_s.as_deref() == Some("confirm") {
                                            if !out.frame(&json!({"type": "confirm_required", "command": command,
                                                                  "filter": fname, "filter_id": fid})).await {
                                                return Err(Boom);
                                            }
                                            // Python waits here for a reply that this very loop would
                                            // have to read: it always times out after 30 s => denied.
                                            tokio::time::sleep(Duration::from_secs(30)).await;
                                            clear_line(&wr).await;
                                            if !out.out("\r\n[blocked by user decision]\r\n").await {
                                                return Err(Boom);
                                            }
                                            continue;
                                        }
                                    } else if !command.is_empty() {
                                        if default_deny {
                                            clear_line(&wr).await;
                                            spawn_audit_command(s, sid, &command, None, "denied_by_default", true);
                                            if !out.out("\r\n[blocked by default policy]\r\n").await {
                                                return Err(Boom);
                                            }
                                            continue;
                                        }
                                        spawn_audit_command(s, sid, &command, None, "logged", true);
                                    }
                                }
                                if wr.data_bytes(data.into_bytes()).await.is_err() {
                                    return Ok(());
                                }
                            }
                            _ => {}
                        }
                    }
                    // a close frame ends receive_text with a disconnect; control frames are handled below the API
                    Ev::Ws(Some(Ok(Message::Close(_)))) => {
                        reader_h.abort();
                        return Ok(());
                    }
                    Ev::Ws(Some(Ok(Message::Binary(_)))) => {
                        // receive_text() on a binary frame is a KeyError: the generic handler ends the session
                        reader_h.abort();
                        return Ok(());
                    }
                    Ev::Ws(Some(Ok(_))) => continue,
                }
            }
        };
        // The loop sees a termination only between two frames. A browser that stopped reading, or
        // the 30 s confirm wait, would hold it back, and with it the recording of a service that
        // is stopping: after a moment the loop is left wherever it is.
        let end: Result<(), Boom> = tokio::select! {
            r = serve => r,
            _ = loop_overdue(&terminate_event, &turned, LOOP_STUCK) => Ok(()),
        };
        reader_h.abort();
        if end.is_err() {
            tracing::error!(session_id = sid, "terminal handler error");
        }
    };
    run.await;
    total_frames_seen = frames.lock().unwrap().kept.len();
    let _ = &mut total_frames_seen;

    // ---- teardown (the `finally` of the Python handler)
    s.conns.lock().unwrap().remove(sid);
    if registered_control {
        s.controls.lock().unwrap().remove(sid);
    }
    if let Some(r) = reader.take() {
        r.abort();
    }
    if let Some(w) = channel_for_close.take() {
        let _ = tokio::time::timeout(TEARDOWN_STEP, w.close()).await;
    }
    // Neither the host nor the browser can hold the teardown back.
    // (the disconnect itself goes on in its own task when it takes longer).
    let closing = tokio::spawn({
        let conn = conn.clone();
        async move { conn.close().await }
    });
    let _ = tokio::time::timeout(TEARDOWN_STEP, closing).await;
    let _ = tokio::time::timeout(TEARDOWN_STEP, out.close(1000)).await;

    let duration = t0.elapsed().as_secs_f64();
    let terminated = terminate_event.is_set();
    // The row is ended by the LAST socket of the session only. A second socket shares the
    // terminate event; when one of the two left and wrote "closed", the row said closed while
    // the other was still a live shell.
    let last = hold.leave();
    let mut error_changed = None;
    if !matches!(sess.status.as_str(), "error" | "terminated" | "expired") {
        sess.status = if !terminated { "closed" } else { "terminated" }.into();
    }
    if sess.status == "error" && !sess.error_message.is_empty() {
        error_changed = Some(sess.error_message.clone());
    }
    let now = Utc::now();
    if sess.ended_at.is_none() {
        sess.ended_at = Some(now);
    }
    let recorded: Vec<(f64, String)> = frames.lock().unwrap().kept.iter().cloned().collect();
    if !recorded.is_empty() {
        let s2 = s.clone();
        let (sid2, info) = (sid.to_string(), sess.info());
        let rec = recorded.clone();
        let unsaved = unsaved.clone();
        tokio::spawn(async move {
            post_recording(&s2, &sid2, &rec, duration, info).await;
            drop(unsaved);
        });
    }
    if last {
        let _ = db::save_end(&s.db, &sess.id, &sess.status, sess.ended_at, error_changed.as_deref()).await;
    }
    let access_until = if sess.status == "expired" {
        deadline.as_ref().and_then(|d| d.until).map(|u| db::iso(&u))
    } else {
        None
    };
    let reason = if terminated { "terminated".to_string() } else { sess.status.clone() };
    let _ = up::log_action(
        s,
        Some(user_id),
        username,
        "session.end",
        "ssh_session",
        sid,
        json!({
            "reason": reason, "access_until": access_until,
            "duration_seconds": (duration * 1000.0).round() / 1000.0,
            "host_id": sess.host_id, "recorded_frames": recorded.len(),
        }),
        "",
        Some(sid),
        Some(&sess.status),
        false,
    )
    .await;
    Ok(())
}

/// `int(x.get("port") or 22)`.
fn port_of(v: Option<&Value>) -> Result<u16, ()> {
    let n = match v {
        Some(x) if truthy(x) => pyval::py_int(x)?,
        _ => 22,
    };
    u16::try_from(n).map_err(|_| ())
}

async fn connect_hop(
    s: &S,
    user_id: &str,
    hop: &Value,
    via: Option<&russh::client::Handle<ssh::Client>>,
) -> Result<russh::client::Handle<ssh::Client>, String> {
    let gw_cred_id = hop.get("credential_id").filter(|c| truthy(c)).map(py_str);
    let (username, auth) = if let Some(cid) = gw_cred_id {
        if !safe_path_id(&cid) {
            return Err("invalid credential id".into());
        }
        let path = format!("/internal/credentials/{cid}/secret");
        let d = inventory_get(s, &path, Some(user_id)).await.map_err(|e| match e {
            // str() of the httpx.HTTPStatusError that raise_for_status() raises
            up::UpErr::Status(code, _) => {
                let reason = axum::http::StatusCode::from_u16(code)
                    .ok()
                    .and_then(|c| c.canonical_reason())
                    .unwrap_or("");
                let kind = if code >= 500 { "Server error" } else { "Client error" };
                format!(
                    "{kind} '{code} {reason}' for url '{}/api/v1{path}'\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/{code}",
                    s.cfg.inventory_url
                )
            }
            up::UpErr::Transport(t) => t,
        })?;
        let user = d
            .get("username")
            .map(py_str)
            .ok_or_else(|| "'username'".to_string())?;
        let st = d.get("secret_type").map(py_str).unwrap_or_default();
        let secret = d.get("secret").cloned().unwrap_or(json!({}));
        let auth = match st.as_str() {
            "password" => match secret.get("password") {
                Some(p) if truthy(p) || p.is_string() => Auth::Password(py_str(p)),
                _ => Auth::Nothing,
            },
            "ssh_key" => {
                let pem = secret
                    .get("private_key")
                    .map(py_str)
                    .ok_or_else(|| "'private_key'".to_string())?;
                let k = russh::keys::decode_secret_key(&pem, None).map_err(|e| e.to_string())?;
                Auth::Key(Arc::new(k))
            }
            _ => Auth::Nothing,
        };
        (user, auth)
    } else {
        (
            hop.get("username").map(py_str).unwrap_or_default(),
            Auth::Nothing,
        )
    };
    let host = hop
        .get("host")
        .map(py_str)
        .ok_or_else(|| "'host'".to_string())?;
    // `int(hop.get("port", 22))`: only an ABSENT port defaults; null is a TypeError
    let port = match hop.get("port") {
        None => 22,
        Some(Value::Null) => {
            return Err("int() argument must be a string, a bytes-like object or a real number, not 'NoneType'".into())
        }
        Some(v @ (Value::Array(_) | Value::Object(_))) => {
            return Err(format!(
                "int() argument must be a string, a bytes-like object or a real number, not '{}'",
                if v.is_array() { "list" } else { "dict" }
            ))
        }
        Some(v) => match pyval::py_int(v).ok().and_then(|n| u16::try_from(n).ok()) {
            Some(p) => p,
            None => match v {
                Value::String(_) => return Err(format!("invalid literal for int() with base 10: {}", pyval::py_repr(v))),
                _ => return Err("invalid port".into()),
            },
        },
    };
    ssh::connect(
        s.cfg.ssh_known_hosts_path.trim(),
        via,
        &host,
        port,
        &username,
        &auth,
        Some((None, 120)),
    )
    .await
}

/// PTY + shell, waiting for the server's replies. Returns the read half and the write half.
async fn open_shell(
    conn: &Conn,
    cols: u32,
    rows: u32,
) -> Result<(russh::ChannelReadHalf, ChannelWriteHalf<Msg>), String> {
    let mut ch: Channel<Msg> = conn.handle.channel_open_session().await.map_err(|e| e.to_string())?;
    ch.request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
        .await
        .map_err(|e| e.to_string())?;
    wait_reply(&mut ch).await?;
    ch.request_shell(true).await.map_err(|e| e.to_string())?;
    wait_reply(&mut ch).await?;
    Ok(ch.split())
}

async fn wait_reply(ch: &mut Channel<Msg>) -> Result<(), String> {
    loop {
        match ch.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => return Err("request refused".into()),
            Some(ChannelMsg::Close) | None => return Err("channel closed".into()),
            Some(_) => {}
        }
    }
}

async fn clear_line(wr: &ChannelWriteHalf<Msg>) {
    // Ctrl-U: discard what the client already typed into the remote line (ws/_lineguard.py).
    let _ = wr.data_bytes(vec![0x15u8]).await;
}

fn spawn_audit_command(s: &S, sid: &str, command: &str, filter_id: Option<&str>, action: &str, store: bool) {
    let (s, sid, command, filter_id, action) = (
        s.clone(),
        sid.to_string(),
        command.to_string(),
        filter_id.map(str::to_string),
        action.to_string(),
    );
    tokio::spawn(async move {
        if store {
            let _ = db::add_command(&s.db, &sid, &command, filter_id.as_deref(), &action).await;
        }
        // the categorized line a log shipper routes on (logger name = routing category)
        tracing::info!(target: "seyalrun.command", category = "command", session_id = sid.as_str(),
            command = command.as_str(), action = action.as_str(),
            filter_id = filter_id.as_deref().unwrap_or("\u{0}null"), "{}", command);
    });
}

async fn post_recording(s: &S, sid: &str, frames: &[(f64, String)], duration: f64, info: Value) {
    let fr: Vec<Value> = frames
        .iter()
        .map(|(t, d)| json!({"t": t, "d": d}))
        .collect();
    let body = json!({"session_id": sid, "frames": fr,
                      "duration_seconds": (duration * 100.0).round() / 100.0, "session": info});
    let mut rb = s
        .http
        .post(format!("{}/api/v1/internal/recordings", s.cfg.recording_url))
        .timeout(Duration::from_secs(15))
        .header("X-Service-Token", up::service_token(s, "recording-service", None))
        .json(&body);
    if let Ok(Some((k, v))) =
        sr_servicetoken::reader::read_header(crate::SERVICE, "recording-service", &s.cfg.terminal_signing_key, None)
    {
        rb = rb.header(k, v);
    }
    match rb.send().await {
        Ok(r) if r.status().as_u16() >= 400 => {
            tracing::error!(session_id = sid, status = r.status().as_u16(), "recording was refused");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(session_id = sid, error = %e, "recording post failed"),
    }
}

/// SSH output -> browser (from_ssh): decode, tidy zsh redraws, refuse ZMODEM, record, send.
#[allow(clippy::too_many_arguments)]
async fn from_ssh(
    s: S,
    mut rd: russh::ChannelReadHalf,
    wr: Arc<ChannelWriteHalf<Msg>>,
    out: Arc<WsOut>,
    frames: Arc<Mutex<Frames>>,
    t0: Instant,
    ws_send_failed: Arc<std::sync::atomic::AtomicBool>,
    sid: String,
    user_id: String,
    username: String,
    host_id: String,
) {
    let mut carry: Vec<u8> = vec![];
    // the last characters of the previous chunk, so a ZMODEM header split across reads is still seen
    let mut tail = String::new();
    let mut clean_end = false;
    while let Some(msg) = rd.wait().await {
        let bytes: Vec<u8> = match msg {
            ChannelMsg::Data { data } => data.to_vec(),
            ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. } => {
                clean_end = true;
                continue;
            }
            _ => continue,
        };
        // 4096-byte reads, as the Python reader does
        for piece in bytes.chunks(4096) {
            let text = decode_utf8(&mut carry, piece);
            if text.is_empty() {
                continue;
            }
            let mut data = text.replace(
                "\x1b[?2004h\x1b[?2004l\r\r\n",
                "\x1b[?2004h\x1b[?2004l\r",
            );
            let window = format!("{tail}{data}");
            if crate::zmodem::detect(&window) {
                let (s2, sid2, u2, n2, h2) = (s.clone(), sid.clone(), user_id.clone(), username.clone(), host_id.clone());
                tokio::spawn(async move {
                    let _ = up::log_action(
                        &s2, Some(&u2), &n2, "terminal.zmodem_blocked", "host", &h2,
                        json!({"channel": "zmodem", "reason": "blocked — use the Files panel (SFTP)"}),
                        "", Some(&sid2), Some("failure"), false,
                    ).await;
                });
                let _ = wr.data_bytes(crate::zmodem::cancel_bytes()).await;
                data = crate::zmodem::notice();
            }
            tail = window.chars().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect();
            {
                let t = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
                frames.lock().unwrap().push(t, data.clone());
            }
            if !out.out(&data).await {
                tracing::error!(session = &sid[..sid.len().min(8)], "from_ssh: WS send failed — browser connection likely dropped");
                ws_send_failed.store(true, Ordering::Relaxed);
                return;
            }
        }
    }
    if !clean_end {
        let _ = out.err("SSH disconnected: Connection lost").await;
    }
}

/// Incremental `bytes.decode("utf-8", errors="replace")`: an incomplete sequence at the end of a
/// read is carried into the next one instead of becoming U+FFFD (the Python reader splits it).
fn decode_utf8(carry: &mut Vec<u8>, chunk: &[u8]) -> String {
    carry.extend_from_slice(chunk);
    let mut out = String::new();
    let mut rest: &[u8] = carry;
    loop {
        match std::str::from_utf8(rest) {
            Ok(t) => {
                out.push_str(t);
                rest = &[];
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or(""));
                match e.error_len() {
                    Some(n) => {
                        out.push('\u{FFFD}');
                        rest = &bad[n..];
                    }
                    None => {
                        rest = bad;
                        break;
                    }
                }
            }
        }
    }
    let keep = rest.to_vec();
    *carry = keep;
    out
}

#[allow(dead_code)]
fn _types(_: Map<String, Value>, _: DateTime<Utc>, _: &dyn Fn(&Value) -> bool) {
    let _ = py_in;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stuck_loop_is_left_and_a_turning_one_is_not() {
        let (ev, turned) = (Event::new(), Mutex::new(Instant::now()));
        let ms = Duration::from_millis;
        let beat = async {
            for _ in 0..20 {
                tokio::time::sleep(ms(50)).await;
                *turned.lock().unwrap() = Instant::now();
            }
        };
        tokio::select! {
            biased;
            _ = beat => {}
            _ = loop_overdue(&ev, &turned, ms(500)) => panic!("a turning loop was left"),
        }
        // no more turns: nobody terminates it, and it is left all the same
        tokio::time::timeout(ms(3000), loop_overdue(&ev, &turned, ms(500))).await.expect("stuck");
        // a termination does not wait for `stuck`
        ev.set();
        tokio::time::timeout(ms(4000), loop_overdue(&ev, &turned, Duration::from_secs(900))).await.expect("terminated");
    }

    #[test]
    fn a_recording_past_its_budget_loses_the_oldest_output_only() {
        let mut f = Frames::new(1000, 10_000);
        for i in 0..50 {
            f.push(i as f64, "\u{1b}".repeat(100)); // 600 bytes each as JSON
        }
        let sent: Vec<Value> = f.kept.iter().map(|(t, d)| json!({"t": t, "d": d})).collect();
        let size = Value::Array(sent).to_string().len();
        assert!(size <= 10_000 && size > 8_000, "{size}");
        assert_eq!(f.kept.back().unwrap().0, 49.0);
        let mut f = Frames::new(3, 10_000);
        (0..5).for_each(|i| f.push(i as f64, "x".into()));
        assert_eq!(f.kept.iter().map(|k| k.0).collect::<Vec<_>>(), [2.0, 3.0, 4.0]);
        assert_eq!(f.bytes, 3 * Frames::size("x"));
    }

    fn src() -> &'static str {
        let s = include_str!("term.rs");
        &s[..s.find("#[cfg(test)]").unwrap()]
    }

    fn in_order(b: &str, marks: &[&str]) {
        let mut at = 0;
        for m in marks {
            let p = b[at..].find(m).unwrap_or_else(|| panic!("{m:?} missing or out of order"));
            at += p + m.len();
        }
    }

    #[test]
    fn the_terminate_event_is_held_before_the_row_is_read_and_the_row_activated_conditionally() {
        let s = src();
        let sess = &s[s.find("async fn session(").unwrap()..];
        in_order(sess, &[
            "EventHold::claim(s, sid)",
            "db::get(&s.db, sid)",
            "sess.status != \"pending\" && sess.status != \"active\"",
            "let run = async {",
            "db::activate(&s.db, &sess.id)",
            "if !activated || terminate_event.is_set()",
            "if !user_is_active(s, user_id).await",
            "if terminate_event.is_set()",
            "open_shell(&conn,",
        ]);
        // the handler makes no event of its own, never writes "active" unconditionally and never
        // drops the registry entry by hand (EventHold does, with its last holder)
        assert_eq!(s.matches("Event::new").count(), 1);
        assert!(!s.contains("set_active") && !s.contains("terminate_events.lock().unwrap().remove("));
        assert!(!s.contains(".insert(sid.to_string(), terminate_event"));
        let db = include_str!("db.rs");
        assert!(db.contains("SET status = 'active' WHERE id = $1 AND status IN ('pending', 'active')"));
        assert!(!db.contains("SET status = 'active' WHERE id = $1\""));
    }

    #[test]
    fn the_row_is_ended_by_the_last_holder_only_and_the_event_answers_to_its_owner() {
        let s = src();
        let leave = &s[s.find("fn leave(&mut self) -> bool").unwrap()..];
        let leave = &leave[..leave.find("\n    }\n").unwrap()];
        in_order(leave, &["if self.left", "return false", "self.left = true", "if left > 0", "return false",
                          "holders.remove(&self.sid)", "terminate_owners.lock().unwrap().remove(&self.sid)",
                          "events.remove(&self.sid)", "true"]);
        let sess = &s[s.find("async fn session(").unwrap()..];
        in_order(sess, &[
            "let mut hold = EventHold::claim(s, sid)",
            "Ok(Some(r)) if r.user_id == user_id => r",
            "s.terminate_owners.lock().unwrap().insert(sid.to_string(), user_id.to_string())",
            "if hold.leave() {",
            "db::save_end(&s.db, &sess.id, \"error\"",
            "run.await;",
            "let last = hold.leave();",
            "if last {",
            "db::save_end(&s.db, &sess.id, &sess.status",
        ]);
        // every write of a session's end is behind the last-holder answer
        assert_eq!(sess.matches("db::save_end(").count(), 2);
        assert_eq!(sess.matches("hold.leave()").count(), 2);
    }

    #[test]
    fn terminate_by_user_goes_by_what_is_live_not_by_the_row() {
        let r = include_str!("rest.rs");
        let f = &r[r.find("pub async fn terminate_by_user(").unwrap()..];
        let f = &f[..f.find("\npub async fn ").unwrap()];
        in_order(f, &[
            "live_sessions_of(s, &target)",
            "set_event(id)",
            "crate::spectate::kick_user(s, &target)",
            "release_named(&target)",
            "db::live_of_user(&s.db, &target)",       // the rows come AFTER everything live was ended
            "db::terminate_many(",
            "disconnected; control released.",
            "db::by_ids(&s.db, &extra)",
            "\"terminated\": ended.len()",
        ]);
    }

    #[test]
    fn a_spectator_is_registered_then_asked_about_and_asked_again_before_it_acts() {
        let sp = include_str!("spectate.rs");
        let h = &sp[sp.find("async fn handle(").unwrap()..];
        in_order(h, &[
            "s.watchers.lock().unwrap().entry(user_id.clone()).or_default().push((my_id, kick.clone()))",
            "if !crate::term::user_is_active(&s, &user_id).await || kick.is_set()",
            "refuse_disabled(&sink).await",
            "\"session.join\"",
            "_ = kick.wait() =>",
            "\"takeover\" =>",
            "if !still_active(&s, &sink, &kick, &user_id).await",
            "*ctl.controller.lock().unwrap() = Some(",
            "\"input\" =>",
            "if !still_active(&s, &sink, &kick, &user_id).await",
            "ctl.write(d).await",
            "\"terminate\" =>",
            "if !still_active(&s, &sink, &kick, &user_id).await",
            "s.terminate_events.lock().unwrap().get(&sid)",
        ]);
        let f = &sp[sp.find("async fn still_active(").unwrap()..];
        in_order(f, &["user_is_active(s, user_id).await", "if kick.is_set() || !active", "refuse_disabled(sink).await", "return false"]);
        assert!(sp.contains("code: 4403"));
    }

    #[test]
    fn a_control_is_released_by_name_only_for_its_holder() {
        let s = src();
        let f = &s[s.find("pub fn release_named(").unwrap()..];
        in_order(f, &["is_some_and(|c| c.0 == user_id)", "g.take().map(|c| c.1)", "None"]);
    }

    #[test]
    fn an_account_counts_as_active_only_on_an_explicit_yes() {
        let s = src();
        let f = &s[s.find("async fn user_is_active(").unwrap()..];
        let f = &f[..f.find("\n}\n").unwrap()];
        in_order(f, &["if !safe_path_id(user_id)", "return false", "/internal/users/{user_id}/roles",
                      "Some(&Value::Bool(true))", "Some(&Value::Bool(true))", "_ => false"]);
    }
}
