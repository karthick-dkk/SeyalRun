//! `/ws/ssh/{session_id}/spectate` (ws/spectate.py): live view of a session for its owner or an
//! admin, plus supervision (takeover, release, input, terminate) for admins. Every refusal is
//! decided before accept(), so the client sees a rejected handshake (403), as with Python.

use crate::pyval::{self, truthy};
use crate::rest::is_admin;
use crate::up::log_action;
use crate::{db, refuse_ws, Event, S};
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::HeaderMap,
    response::Response,
};
use chrono::Utc;
use futures_util::{stream::SplitSink, SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::{atomic::Ordering, Arc};
use tokio::sync::{mpsc, Mutex};

fn h(headers: &HeaderMap, name: &str) -> Option<String> {
    crate::fapi::header_str(headers, name)
}

pub async fn route(
    s: S,
    upgrade: WebSocketUpgrade,
    headers: HeaderMap,
    sid: String,
) -> Response {
    let tok = h(&headers, "x-service-token").unwrap_or_default();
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
    let user_id = h(&headers, "x-user-id").unwrap_or_default();
    let username = h(&headers, "x-user-name").unwrap_or_default();
    let role = h(&headers, "x-user-role").filter(|r| !r.is_empty()).unwrap_or_else(|| "user".into());
    if user_id.is_empty() {
        return refuse_ws();
    }
    let Ok(Some(sess)) = db::get(&s.db, &sid).await else {
        return refuse_ws();
    };
    if !is_admin(&role) && sess.user_id != user_id {
        return refuse_ws();
    }
    if sess.status != "active" {
        return refuse_ws();
    }
    upgrade.on_upgrade(move |ws| async move {
        handle(s, ws, sid, sess, user_id, username, role).await;
    })
}

type Sink = Arc<Mutex<SplitSink<WebSocket, Message>>>;

/// `kick_user`: close every spectate socket this user has open (watching or driving, on whoever's
/// session). terminate-by-user calls it: a deactivated account stops watching and stops typing,
/// not just its own shells.
pub fn kick_user(s: &S, user_id: &str) -> usize {
    let g = s.watchers.lock().unwrap();
    let kicks = g.get(user_id).map(Vec::as_slice).unwrap_or(&[]);
    for (_, kick) in kicks {
        kick.set();
    }
    kicks.len()
}

/// The error frame and the 4403 close of a socket whose account is no longer active.
async fn refuse_disabled(sink: &Sink) {
    send(sink, json!({"type": "error", "message": "account is disabled"})).await;
    let _ = sink
        .lock()
        .await
        .send(Message::Close(Some(axum::extract::ws::CloseFrame { code: 4403, reason: "".into() })))
        .await;
}

/// Asked again before every frame that ACTS on the session; a no ends the socket. The kick is
/// read AFTER the answer: it may have landed meanwhile.
async fn still_active(s: &S, sink: &Sink, kick: &Event, user_id: &str) -> bool {
    let active = crate::term::user_is_active(s, user_id).await;
    if kick.is_set() || !active {
        refuse_disabled(sink).await;
        return false;
    }
    true
}

async fn send(sink: &Sink, v: Value) {
    let _ = sink.lock().await.send(Message::Text(pyval::dumps_db(&v))).await;
}

async fn handle(
    s: S,
    ws: WebSocket,
    sid: String,
    sess: db::Sess,
    user_id: String,
    username: String,
    role: String,
) {
    let (sink, mut stream) = ws.split();
    let sink: Sink = Arc::new(Mutex::new(sink));
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let my_id = s.next_id.fetch_add(1, Ordering::Relaxed);
    s.spectators
        .lock()
        .unwrap()
        .entry(sid.clone())
        .or_default()
        .push((my_id, tx));
    let kick = Event::new();
    s.watchers.lock().unwrap().entry(user_id.clone()).or_default().push((my_id, kick.clone()));
    tracing::info!(session_id = sid.as_str(), spectator_user_id = user_id.as_str(), "spectator joined");

    // the primary's output, copied to this socket
    let fwd_sink = sink.clone();
    let forwarder = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            let _ = fwd_sink.lock().await.send(Message::Text(text)).await;
        }
    });

    let cleanup = |s: &S| {
        let mut g = s.spectators.lock().unwrap();
        if let Some(v) = g.get_mut(&sid) {
            v.retain(|(i, _)| *i != my_id);
            if v.is_empty() {
                g.remove(&sid);
            }
        }
        drop(g);
        let mut w = s.watchers.lock().unwrap();
        if let Some(v) = w.get_mut(&user_id) {
            v.retain(|(i, _)| *i != my_id);
            if v.is_empty() {
                w.remove(&user_id);
            }
        }
    };

    // Only an account that is active NOW may watch. Asked once the socket is in the registry, so
    // a deactivation lands either on this answer or on the registry: there is no moment in
    // between. Anything but an explicit yes is a no.
    if !crate::term::user_is_active(&s, &user_id).await || kick.is_set() {
        refuse_disabled(&sink).await;
        cleanup(&s);
        forwarder.abort();
        return;
    }

    // Joining is the event supervision exists to record: if the row cannot be written, the join
    // does not proceed.
    let joined = log_action(
        &s,
        Some(&user_id),
        &username,
        "session.join",
        "session",
        &sid,
        json!({"target_user": sess.username, "host_name": sess.host_name, "mode": "read-only"}),
        "",
        None,
        Some("success"),
        true,
    )
    .await;
    if joined.is_err() {
        let _ = sink
            .lock()
            .await
            .send(Message::Close(Some(axum::extract::ws::CloseFrame { code: 4500, reason: "".into() })))
            .await;
        cleanup(&s);
        forwarder.abort();
        return;
    }

    let mut abrupt = false;
    'rx: loop {
        // the next frame, or the account being deactivated — whichever comes first
        let m = tokio::select! {
            biased;
            _ = kick.wait() => {
                refuse_disabled(&sink).await;
                abrupt = true;
                break;
            }
            m = stream.next() => m,
        };
        let Some(m) = m else { break };
        let raw = match m {
            Ok(Message::Text(t)) => t,
            // receive_text() on a binary frame is a KeyError that escapes the handler
            Ok(Message::Binary(_)) => {
                abrupt = true;
                break;
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        let Ok(frame) = pyval::loads(raw.as_bytes()) else { continue };
        let Value::Object(frame) = frame else { continue };
        let kind = frame.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        let ctl = s.controls.lock().unwrap().get(&sid).cloned();

        if matches!(kind.as_str(), "takeover" | "release" | "input" | "terminate") && !is_admin(&role) {
            send(&sink, json!({"type": "denied", "message": "supervision actions require admin"})).await;
            continue;
        }
        match kind.as_str() {
            "takeover" => {
                let Some(ctl) = ctl else {
                    send(&sink, json!({"type": "denied", "message": "session is no longer live"})).await;
                    continue;
                };
                if ctl.taken() && ctl.controller_id().as_deref() != Some(&user_id) {
                    send(&sink, json!({"type": "denied", "message": format!("{} already has control", ctl.controller_name())})).await;
                    continue;
                }
                if !still_active(&s, &sink, &kick, &user_id).await {
                    abrupt = true;
                    break 'rx;
                }
                *ctl.controller.lock().unwrap() = Some((user_id.clone(), username.clone()));
                let audited = log_action(
                    &s,
                    Some(&user_id),
                    &username,
                    "session.takeover",
                    "session",
                    &sid,
                    json!({"target_user": sess.username, "host_name": sess.host_name}),
                    "",
                    None,
                    Some("success"),
                    true,
                )
                .await;
                if audited.is_err() {
                    abrupt = true;
                    break 'rx;
                }
                // The operator is told, in their own terminal.
                ctl.notify(&format!(
                    "\r\n\x1b[33m[SeyalRun]\x1b[0m {username} (admin) has taken control of this session.\r\n"
                ))
                .await;
                send(&sink, json!({"type": "control", "controller": username})).await;
            }
            "release" => {
                if let Some(ctl) = ctl {
                    if ctl.release_if_controller(&user_id) {
                        let _ = log_action(
                            &s,
                            Some(&user_id),
                            &username,
                            "session.takeover_release",
                            "session",
                            &sid,
                            json!({"target_user": sess.username}),
                            "",
                            None,
                            Some("success"),
                            false,
                        )
                        .await;
                        ctl.notify(&format!("\r\n\x1b[33m[SeyalRun]\x1b[0m {username} released control.\r\n")).await;
                    }
                }
                send(&sink, json!({"type": "control", "controller": null})).await;
            }
            "input" => {
                // Only the current controller may type, through the same stdin path as a keystroke.
                let Some(ctl) = ctl else { continue };
                if ctl.controller_id().as_deref() != Some(&user_id) {
                    continue;
                }
                if let Some(d) = frame.get("data").filter(|d| truthy(d)) {
                    if !still_active(&s, &sink, &kick, &user_id).await {
                        abrupt = true;
                        break 'rx;
                    }
                    if let Value::String(d) = d {
                        ctl.write(d).await;
                    }
                }
            }
            "terminate" => {
                if !still_active(&s, &sink, &kick, &user_id).await {
                    abrupt = true;
                    break 'rx;
                }
                let ev = s.terminate_events.lock().unwrap().get(&sid).cloned();
                let audited = log_action(
                    &s,
                    Some(&user_id),
                    &username,
                    "session.terminate",
                    "session",
                    &sid,
                    json!({"target_user": sess.username, "host_name": sess.host_name, "source": "supervision"}),
                    "",
                    None,
                    Some(if ev.is_some() { "success" } else { "failure" }),
                    true,
                )
                .await;
                if audited.is_err() {
                    abrupt = true;
                    break 'rx;
                }
                if let Some(ev) = ev {
                    ev.set();
                    send(&sink, json!({"type": "terminated"})).await;
                }
            }
            // Any other frame from a spectator is dropped: read-only by default.
            _ => {}
        }
    }

    // A dropped supervisor socket must not leave the session seized forever.
    let ctl = s.controls.lock().unwrap().get(&sid).cloned();
    if let Some(ctl) = ctl {
        if ctl.release_if_controller(&user_id) {
            ctl.notify(&format!(
                "\r\n\x1b[33m[SeyalRun]\x1b[0m {username} disconnected; control released.\r\n"
            ))
            .await;
        }
    }
    // Unregistering drops the only sender: the forwarder drains what is queued (the release notice
    // is teed to this socket too, as in Python) and ends.
    cleanup(&s);
    let mut forwarder = forwarder;
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut forwarder).await.is_err() {
        forwarder.abort();
    }
    tracing::info!(session_id = sid.as_str(), spectator_user_id = user_id.as_str(), "spectator left");
    if !abrupt {
        let _ = sink.lock().await.close().await;
    }
}
