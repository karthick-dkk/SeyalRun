//! Caller identity: an opaque server-side session (Redis) or a Personal Access
//! Token (`sr_` prefix, verified by identity-service). Port of security.py.
//! Nothing is decoded from the bearer string itself, and every failure to
//! CHECK a credential is a refusal, never an allow.

use crate::settings;
use crate::state::{App, Identity};
use crate::util::{py_int, py_strip, str_list, Fail};
use serde_json::{json, Value};
use sr_rbaccore::truthy;
use std::time::{Duration, Instant};

pub const SESSION_PREFIX: &str = "session:";
pub const USER_SESSION_PREFIX: &str = "user_session:";
pub const ELEVATED_PREFIX: &str = "elevated:";
/// Same string as identity-service's: the unix second at which everything a user held was
/// revoked (deactivate / deprovision / delete). A session created at or before it is refused.
pub const REVOKED_BEFORE_PREFIX: &str = "revoked_before:";
/// Same string as identity-service's: a per-user counter `revoke_user` INCRements. A session
/// carries the value it was minted under ("gen"); one whose gen is not the current value is
/// refused. Exact where the second-resolution marker is not.
pub const REVOKED_GEN_PREFIX: &str = "revoked_gen:";
pub const SESSION_COOKIE_NAME: &str = "sr_session";
const ROLE_TTL: Duration = Duration::from_secs(30);

pub enum AuthErr {
    /// -> 401 with the message as `detail`
    Invalid(&'static str),
    /// -> 503 + Retry-After: 2 (the credential could not be CHECKED right now)
    Unavailable(String),
    /// -> 500
    Internal,
}

impl AuthErr {
    /// For handlers whose only auth failure is 401 (Python `except AuthError`).
    pub fn into_fail(self) -> Fail {
        match self {
            AuthErr::Invalid(m) => Fail::http(401, m),
            AuthErr::Unavailable(what) => Fail::Http {
                status: 503,
                detail: format!("Sign-in could not be checked right now ({what}). Try again."),
                headers: vec![("retry-after", "2".to_string())],
            },
            AuthErr::Internal => Fail::Internal,
        }
    }
}

type AResult<T> = Result<T, AuthErr>;

async fn live_roles(app: &App, user_id: &str, fallback: &[String]) -> AResult<Vec<String>> {
    if let Ok(g) = app.role_cache.lock() {
        if let Some((roles, exp)) = g.get(user_id) {
            if *exp > Instant::now() {
                return Ok(roles.clone());
            }
        }
    }
    let Some(token) = app.mint("identity-service") else {
        return Err(AuthErr::Internal);
    };
    let resp = app
        .http
        .get(format!(
            "{}/api/v1/internal/users/{user_id}/roles",
            app.cfg.identity_url
        ))
        .header("X-Service-Token", token)
        .timeout(Duration::from_secs(3))
        .send()
        .await;
    let Ok(resp) = resp else {
        return Ok(fallback.to_vec());
    };
    if resp.status().as_u16() != 200 {
        return Ok(fallback.to_vec());
    }
    let Ok(body) = resp.json::<Value>().await else {
        return Err(AuthErr::Internal);
    };
    if !body.is_object() {
        return Err(AuthErr::Internal);
    }
    // Defence in depth behind the session store's own revocation: identity says the account is
    // disabled (is_active false) or does not exist (known false). Never cached.
    if body.get("is_active") == Some(&Value::Bool(false)) || body.get("known") == Some(&Value::Bool(false)) {
        return Err(AuthErr::Invalid("invalid or expired session"));
    }
    // known=true: identity answered authoritatively (even with an empty list).
    let listed = str_list(body.get("roles"));
    let roles = if body.get("known") == Some(&Value::Bool(true)) || !listed.is_empty() {
        listed
    } else {
        fallback.to_vec()
    };
    if let Ok(mut g) = app.role_cache.lock() {
        g.insert(
            user_id.to_string(),
            (roles.clone(), Instant::now() + ROLE_TTL),
        );
    }
    Ok(roles)
}

/// 0 when there is no active window (fails closed on an unreachable store).
async fn elevated_until(app: &App, user_id: &str) -> AResult<i64> {
    let Ok(raw) = app.redis_get(&format!("{ELEVATED_PREFIX}{user_id}")).await else {
        return Ok(0);
    };
    let Some(raw) = raw.filter(|r| !r.is_empty()) else {
        return Ok(0);
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(o)) => Ok(o.get("until").map_or(Some(0), py_int).unwrap_or(0)),
        Ok(_) => Err(AuthErr::Internal),
        Err(_) => Ok(0),
    }
}

async fn with_live_roles(app: &App, mut id: Identity) -> AResult<Identity> {
    let roles = live_roles(app, &id.user_id, &id.roles).await?;
    id.roles = roles;
    if let Some(first) = id.roles.first() {
        id.role = first.clone();
    }
    id.elevated_until = elevated_until(app, &id.user_id).await?;
    Ok(id)
}

/// A session outlives a revoked-before marker only if it was created strictly after it.
/// A marker that is not a whole number (Python `int(str)`) refuses the session.
fn session_survives_marker(created_at: i64, marker: &str) -> bool {
    match py_int(&Value::String(marker.to_string())) {
        Some(revoked_before) => created_at > revoked_before,
        None => false,
    }
}

/// A session minted under generation `gen` is live only while the user's counter still reads
/// that value (no counter yet = 0). `gen` must be a JSON integer (Python `type(gen) is int`:
/// not a bool, a float or a string) and the counter a whole number (Python `int(str)`).
fn session_is_current_gen(gen: &Value, counter: Option<&str>) -> bool {
    let Some(gen) = gen.as_i64().filter(|_| gen.is_i64() || gen.is_u64()) else {
        return false;
    };
    let current = match counter {
        None => Some(0),
        Some(c) => py_int(&Value::String(c.to_string())),
    };
    current == Some(gen)
}

pub async fn lookup_session(app: &App, token: &str) -> AResult<Identity> {
    let key = format!("{SESSION_PREFIX}{token}");
    let raw = app
        .redis_get(&key)
        .await
        .map_err(|_| AuthErr::Unavailable("session store unreachable".into()))?;
    let Some(raw) = raw else {
        return Err(AuthErr::Invalid("invalid or expired session"));
    };
    let mut blob: Value =
        serde_json::from_str(&raw).map_err(|_| AuthErr::Invalid("corrupt session"))?;
    let Some(obj) = blob.as_object_mut() else {
        return Err(AuthErr::Internal);
    };

    let now = crate::util::now_secs();
    let created_at = obj.get("created_at").map_or(Some(now), py_int);
    let Some(created_at) = created_at else {
        return Err(AuthErr::Internal);
    };
    let absolute_deadline = created_at + settings::session_absolute_hours(app) * 3600;
    if now >= absolute_deadline {
        app.redis_del(&key).await.map_err(|_| AuthErr::Internal)?;
        return Err(AuthErr::Invalid("session expired"));
    }
    // Revoked account: identity-service bumps revoked_gen:<uid> and stamps revoked_before:<uid>
    // before it deletes the user's sessions, so a session it missed (or one an in-flight request
    // re-created) is void even though its key is present. A session that carries "gen" lives only
    // while that is the current generation; one minted before "gen" existed is void if created at
    // or before the marker's second. Anything unreadable refuses.
    if let Some(uid) = obj.get("user_id").and_then(Value::as_str) {
        let revoked = if let Some(gen) = obj.get("gen") {
            let current = app
                .redis_get(&format!("{REVOKED_GEN_PREFIX}{uid}"))
                .await
                .map_err(|_| AuthErr::Internal)?;
            !session_is_current_gen(gen, current.as_deref())
        } else {
            let marker = app
                .redis_get(&format!("{REVOKED_BEFORE_PREFIX}{uid}"))
                .await
                .map_err(|_| AuthErr::Internal)?;
            marker.is_some_and(|m| !session_survives_marker(created_at, &m))
        };
        if revoked {
            app.redis_del(&key).await.map_err(|_| AuthErr::Internal)?;
            return Err(AuthErr::Invalid("invalid or expired session"));
        }
    }
    let new_expires_at = (now + settings::session_idle_minutes(app) * 60).min(absolute_deadline);
    obj.insert("last_seen_at".into(), json!(now));
    // XX: slide the expiry only if the key is still there. Without it, a session deleted between
    // the GET above and this write (logout, revoke_user) would be written back.
    let slid = app
        .redis_set_ex_xx(
            &key,
            &crate::util::py_dumps(&blob),
            (new_expires_at - now).max(1),
        )
        .await
        .map_err(|_| AuthErr::Internal)?;
    if !slid {
        return Err(AuthErr::Invalid("invalid or expired session"));
    }

    let obj = blob.as_object().ok_or(AuthErr::Internal)?;
    let user_id = obj
        .get("user_id")
        .and_then(Value::as_str)
        .ok_or(AuthErr::Internal)?
        .to_string();
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("user")
        .to_string();
    let mut roles = str_list(obj.get("roles"));
    if roles.is_empty() {
        roles = vec![role.clone()];
    }
    let flag = |k: &str| obj.get(k).is_some_and(truthy);
    Ok(Identity {
        user_id,
        username: obj
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        role,
        roles,
        pwc: flag("pwc"),
        mfa_pending: flag("mfa_pending"),
        mfa_setup_required: flag("mfa_setup_required"),
        kiosk_host_id: if flag("kiosk") {
            obj.get("kiosk_host_id")
                .and_then(Value::as_str)
                .map(String::from)
        } else {
            None
        },
        ..Identity::default()
    })
}

pub async fn verify_pat(app: &App, token: &str) -> AResult<Identity> {
    let st = app.mint("identity-service").ok_or(AuthErr::Internal)?;
    let resp = app
        .http
        .post(format!(
            "{}/api/v1/internal/tokens/verify",
            app.cfg.identity_url
        ))
        .header("X-Service-Token", st)
        .header("content-type", "application/json")
        // the caller's address: a token is held to its owner's login IP restrictions
        .body(json!({ "token": token, "client_ip": crate::clientip::current() }).to_string())
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|_| AuthErr::Unavailable("identity-service did not answer".into()))?;
    let code = resp.status().as_u16();
    if code >= 500 {
        return Err(AuthErr::Unavailable(format!(
            "identity-service answered {code}"
        )));
    }
    if code != 200 {
        return Err(AuthErr::Invalid("token verification failed"));
    }
    let data: Value = resp.json().await.map_err(|_| AuthErr::Internal)?;
    if !data.get("valid").is_some_and(truthy) {
        return Err(AuthErr::Invalid("invalid or revoked token"));
    }
    let user_id = data
        .get("user_id")
        .and_then(Value::as_str)
        .ok_or(AuthErr::Internal)?
        .to_string();
    let s = |k: &str| {
        data.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let role = data
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("user")
        .to_string();
    let mut roles = str_list(data.get("roles"));
    if roles.is_empty() {
        roles = vec![role.clone()];
    }
    Ok(Identity {
        user_id,
        username: s("username"),
        role,
        roles,
        scopes: str_list(data.get("scopes")),
        token_id: s("token_id"),
        token_name: s("token_name"),
        is_pat: true,
        ..Identity::default()
    })
}

pub async fn resolve_identity(app: &App, authorization: Option<&str>) -> AResult<Identity> {
    let Some(a) = authorization.filter(|a| a.starts_with("Bearer ")) else {
        return Err(AuthErr::Invalid("missing bearer token"));
    };
    let token = py_strip(&a["Bearer ".len()..]);
    if token.starts_with("sr_") {
        return verify_pat(app, token).await;
    }
    let id = lookup_session(app, token).await?;
    with_live_roles(app, id).await
}

/// ONLY for GET /auth/session: the one place the sr_session cookie is consulted.
pub async fn resolve_identity_from_bearer_or_cookie(
    app: &App,
    authorization: Option<&str>,
    cookie_token: Option<&str>,
) -> AResult<Identity> {
    if let Some(a) = authorization.filter(|a| !a.is_empty()) {
        return resolve_identity(app, Some(a)).await;
    }
    let Some(c) = cookie_token.filter(|c| !c.is_empty()) else {
        return Err(AuthErr::Invalid("missing bearer token"));
    };
    let id = lookup_session(app, c).await?;
    with_live_roles(app, id).await
}

/// The WS proxy: a raw token (browsers cannot send Authorization on upgrade).
pub async fn resolve_identity_from_token(app: &App, token: &str) -> AResult<Identity> {
    if token.is_empty() {
        return Err(AuthErr::Invalid("missing token"));
    }
    if token.starts_with("sr_") {
        return verify_pat(app, token).await;
    }
    let id = lookup_session(app, token).await?;
    with_live_roles(app, id).await
}

#[cfg(test)]
mod session_revocation_tests {
    //! `lookup_session` against an in-process RESP server (GET / SET [EX] [XX] / DEL), so the
    //! interleaving "the key is deleted between the gateway's GET and its sliding write" is
    //! produced on purpose instead of hoped for.
    use super::*;
    use crate::state::{Cfg, Redis};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[derive(Default)]
    struct Store {
        data: HashMap<String, String>,
        /// Deleted right after it is next read: a revoke_user / logout landing mid-request.
        vanish_after_get: Option<String>,
        sets: Vec<Vec<String>>,
    }
    type Shared = Arc<Mutex<Store>>;

    fn answer(st: &Shared, a: &[String]) -> String {
        let mut g = st.lock().unwrap();
        match a.first().map(|c| c.to_ascii_uppercase()).as_deref() {
            Some("GET") => {
                let out = match g.data.get(&a[1]) {
                    Some(v) => format!("${}\r\n{}\r\n", v.len(), v),
                    None => "$-1\r\n".into(),
                };
                if g.vanish_after_get.as_deref() == Some(a[1].as_str()) {
                    g.data.remove(&a[1]);
                    g.vanish_after_get = None;
                }
                out
            }
            Some("SET") => {
                g.sets.push(a.to_vec());
                let xx = a[3..].iter().any(|x| x.eq_ignore_ascii_case("XX"));
                if xx && !g.data.contains_key(&a[1]) {
                    return "$-1\r\n".into();
                }
                g.data.insert(a[1].clone(), a[2].clone());
                "+OK\r\n".into()
            }
            Some("DEL") => {
                let n = a[1..].iter().filter(|k| g.data.remove(*k).is_some()).count();
                format!(":{n}\r\n")
            }
            _ => "+OK\r\n".into(),
        }
    }

    async fn serve(st: Shared) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = l.accept().await else { return };
                let st = st.clone();
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut r = BufReader::new(r);
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let n: usize = line.trim().trim_start_matches('*').parse().unwrap_or(0);
                        let mut args = Vec::with_capacity(n);
                        for _ in 0..n {
                            let mut len = String::new();
                            if r.read_line(&mut len).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let len: usize = len.trim().trim_start_matches('$').parse().unwrap_or(0);
                            let mut buf = vec![0u8; len + 2];
                            if r.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
                        }
                        if w.write_all(answer(&st, &args).as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        url
    }

    async fn app_with(st: &Shared) -> App {
        let url = serve(st.clone()).await;
        std::env::set_var("SERVICE_JWT_SECRET", "gateway-session-test-secret-0123456789abcdef");
        let cfg = Cfg::from_env().expect("cfg");
        App::new(cfg, reqwest::Client::new(), Redis::new(&url).expect("redis url"))
    }

    fn blob(uid: &str, created_at: i64) -> String {
        json!({"user_id": uid, "username": "u", "role": "admin", "roles": ["admin"], "created_at": created_at})
            .to_string()
    }

    fn refused(r: &AResult<Identity>) -> bool {
        matches!(r, Err(AuthErr::Invalid("invalid or expired session")))
    }

    #[tokio::test]
    async fn a_session_deleted_mid_request_is_refused_and_not_written_back() {
        let st: Shared = Default::default();
        let now = crate::util::now_secs();
        {
            let mut g = st.lock().unwrap();
            g.data.insert("session:live".into(), blob("u1", now));
            g.data.insert("session:gone".into(), blob("u1", now));
            g.vanish_after_get = Some("session:gone".into());
        }
        let app = app_with(&st).await;
        // untouched session: accepted, slid with a key-must-exist write
        let ok = lookup_session(&app, "live").await;
        assert!(matches!(&ok, Ok(i) if i.user_id == "u1"));
        // revoked between the GET and the sliding write: 401, and the key stays gone
        let r = lookup_session(&app, "gone").await;
        assert!(refused(&r));
        let g = st.lock().unwrap();
        assert!(!g.data.contains_key("session:gone"), "the sliding write re-created a revoked session");
        assert!(g.data["session:live"].contains("last_seen_at"));
        assert_eq!(g.sets.len(), 2);
        for s in &g.sets {
            assert_eq!(s[3].to_ascii_uppercase(), "EX");
            assert_eq!(s.last().map(|x| x.to_ascii_uppercase()).as_deref(), Some("XX"), "{s:?}");
        }
    }

    #[tokio::test]
    async fn a_session_created_at_or_before_the_revocation_marker_is_refused() {
        let st: Shared = Default::default();
        let now = crate::util::now_secs();
        {
            let mut g = st.lock().unwrap();
            for (tok, uid, created) in [
                ("before", "u-before", now - 60),
                ("same", "u-same", now - 5),
                ("after", "u-after", now),
                ("junk", "u-junk", now),
                ("other", "u-other", now - 60),
            ] {
                g.data.insert(format!("session:{tok}"), blob(uid, created));
            }
            g.data.insert("revoked_before:u-before".into(), now.to_string());
            g.data.insert("revoked_before:u-same".into(), (now - 5).to_string());
            g.data.insert("revoked_before:u-after".into(), (now - 60).to_string());
            g.data.insert("revoked_before:u-junk".into(), "junk".into());
            g.data.insert("revoked_before:someone-else".into(), now.to_string());
        }
        let app = app_with(&st).await;
        for tok in ["before", "same", "junk"] {
            let r = lookup_session(&app, tok).await;
            assert!(refused(&r), "{tok}");
            assert!(!st.lock().unwrap().data.contains_key(&format!("session:{tok}")), "{tok} kept");
        }
        for tok in ["after", "other"] {
            assert!(lookup_session(&app, tok).await.is_ok(), "{tok}");
            assert!(st.lock().unwrap().data.contains_key(&format!("session:{tok}")));
        }
        assert!(session_survives_marker(11, "10") && session_survives_marker(11, " 10 "));
        assert!(!session_survives_marker(10, "10") && !session_survives_marker(9, "10"));
        assert!(!session_survives_marker(10, "") && !session_survives_marker(10, "1.5"));
    }
    #[tokio::test]
    async fn a_session_lives_only_under_its_own_revocation_generation() {
        let st: Shared = Default::default();
        let now = crate::util::now_secs();
        // token: (gen in the blob, counter, survives)
        let cases: Vec<(&str, Value, Option<&str>, bool)> = vec![
            ("g0-none", json!(0), None, true),
            ("g0-0", json!(0), Some("0"), true),
            ("g2-2", json!(2), Some("2"), true),
            ("pad", json!(2), Some(" 2 "), true),
            ("stale", json!(1), Some("2"), false),
            ("ahead", json!(3), Some("2"), false),
            ("g0-1", json!(0), Some("1"), false),
            ("junk-counter", json!(1), Some("junk"), false),
            ("str-gen", json!("1"), Some("1"), false),
            ("float-gen", json!(1.0), Some("1"), false),
            ("bool-gen", json!(true), Some("1"), false),
            ("null-gen", Value::Null, None, false),
        ];
        {
            let mut g = st.lock().unwrap();
            for (tok, gen, counter, _) in &cases {
                let uid = format!("u-{tok}");
                let blob = json!({"user_id": uid, "username": "u", "role": "admin", "roles": ["admin"],
                                  "created_at": now, "gen": gen});
                g.data.insert(format!("session:{tok}"), blob.to_string());
                if let Some(c) = counter {
                    g.data.insert(format!("revoked_gen:{uid}"), c.to_string());
                }
                // ignored once a session carries gen: the same-second login is not refused by the clock
                g.data.insert(format!("revoked_before:{uid}"), (now + 60).to_string());
            }
        }
        let app = app_with(&st).await;
        for (tok, gen, _, survives) in &cases {
            let r = lookup_session(&app, tok).await;
            let g = st.lock().unwrap();
            if *survives {
                assert!(r.is_ok(), "{tok}");
                let kept: Value = serde_json::from_str(&g.data[&format!("session:{tok}")]).unwrap();
                assert_eq!(&kept["gen"], gen, "{tok}: gen lost by the sliding write");
            } else {
                assert!(refused(&r), "{tok}");
                assert!(!g.data.contains_key(&format!("session:{tok}")), "{tok} kept");
            }
        }
        assert!(session_is_current_gen(&json!(0), None) && session_is_current_gen(&json!(5), Some("5")));
        assert!(!session_is_current_gen(&json!(5), Some("6")) && !session_is_current_gen(&json!(5), None));
        assert!(!session_is_current_gen(&json!(1.0), Some("1")) && !session_is_current_gen(&json!("1"), Some("1")));
        assert_eq!(REVOKED_GEN_PREFIX, "revoked_gen:");
    }

    /// identity's roles endpoint, answering per user id (the last path segment but one).
    async fn identity_stub() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                    let uid = path.rsplit('/').nth(1).unwrap_or("");
                    let body = match uid {
                        "ok" => r#"{"roles":["admin"],"known":true,"is_active":true}"#,
                        "legacy" => r#"{"roles":["admin"],"known":true}"#,
                        "off" => r#"{"roles":["admin"],"known":true,"is_active":false}"#,
                        "gone" => r#"{"roles":[],"known":false,"is_active":false}"#,
                        _ => r#"{"roles":["admin"],"known":false}"#,
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        url
    }

    #[tokio::test]
    async fn a_session_identity_calls_disabled_or_unknown_is_refused() {
        let st: Shared = Default::default();
        let url = serve(st.clone()).await;
        std::env::set_var("SERVICE_JWT_SECRET", "gateway-session-test-secret-0123456789abcdef");
        let mut cfg = Cfg::from_env().expect("cfg");
        cfg.identity_url = identity_stub().await;
        let app = App::new(cfg, reqwest::Client::new(), Redis::new(&url).expect("redis url"));
        let fallback = vec!["user".to_string()];
        for uid in ["ok", "legacy"] {
            let r = live_roles(&app, uid, &fallback).await;
            assert!(matches!(&r, Ok(v) if v == &vec!["admin".to_string()]), "{uid}");
        }
        for uid in ["off", "gone", "unknown"] {
            let r = live_roles(&app, uid, &["admin".to_string()]).await;
            assert!(matches!(r, Err(AuthErr::Invalid("invalid or expired session"))), "{uid}");
            // a refusal is asked again, never cached
            assert!(!app.role_cache.lock().unwrap().contains_key(uid), "{uid} cached");
        }
    }
}
