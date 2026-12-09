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
    let new_expires_at = (now + settings::session_idle_minutes(app) * 60).min(absolute_deadline);
    obj.insert("last_seen_at".into(), json!(now));
    app.redis_set_ex(
        &key,
        &crate::util::py_dumps(&blob),
        (new_expires_at - now).max(1),
    )
    .await
    .map_err(|_| AuthErr::Internal)?;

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
        .body(json!({ "token": token }).to_string())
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
