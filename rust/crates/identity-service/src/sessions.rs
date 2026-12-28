//! app/sessions.py: server-side session store in Redis. api-gateway reads these keys
//! (`session:<id>`, `user_session:<uid>`, `elevated:<uid>`), so the names and JSON must match.

use crate::{fapi::Res, util, S};
use redis::AsyncCommands;
use serde_json::{json, Value};

pub const SESSION_PREFIX: &str = "session:";
pub const USER_SESSION_PREFIX: &str = "user_session:";
pub const ELEVATED_PREFIX: &str = "elevated:";
/// Per-user "everything minted at or before this second is void" marker, written by `revoke_user`
/// BEFORE it walks the sessions; api-gateway's `lookup_session` reads it and refuses any session
/// whose `created_at` is <= the stored unix second (a decimal string).
pub const REVOKED_BEFORE_PREFIX: &str = "revoked_before:";
/// As long as the longest absolute session lifetime an admin can configure
/// (`session_absolute_hours` is clamped to 168).
pub const REVOKED_BEFORE_TTL_SECONDS: u64 = 168 * 3600;
/// Per-user revocation generation: a counter `revoke_user` INCRements, never a clock. Every
/// session carries the value it was minted under ("gen") and api-gateway refuses a session whose
/// gen is not the current one. Exact inside one second, where the marker above is not. NO expiry:
/// were the counter to lapse and restart, an old session's gen could come to equal it again.
pub const REVOKED_GEN_PREFIX: &str = "revoked_gen:";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub async fn conn(s: &S) -> Result<redis::aio::ConnectionManager, redis::RedisError> {
    s.rconn
        .get_or_try_init(|| async { redis::aio::ConnectionManager::new(s.redis.clone()).await })
        .await
        .cloned()
}

pub async fn ping(s: &S) -> bool {
    match conn(s).await {
        Ok(mut c) => redis::cmd("PING").query_async::<String>(&mut c).await.is_ok(),
        Err(_) => false,
    }
}

/// Redis handle for route code (`?` turns failures into the unhandled 500 Python gives).
pub async fn redis(s: &S) -> Res<redis::aio::ConnectionManager> {
    Ok(conn(s).await?)
}

pub struct NewSession<'a> {
    pub user_id: &'a str,
    pub username: &'a str,
    pub role: &'a str,
    pub roles: &'a [String],
    pub kiosk_host_id: Option<&'a str>,
    pub pwc: bool,
    pub mfa_pending: bool,
    pub mfa_setup_required: bool,
    pub single_session_enabled: bool,
}

/// `create_session`: mint an opaque session id with a fresh blob; TTL is the idle window.
///
/// Fails closed against a concurrent deactivation: AFTER the session key is written, `is_active`
/// is read again from the database (a query of its own, so the row as committed now), and a
/// disabled or deleted account gets the key deleted and `Ok(None)`. The caller's own check came
/// first and can be stale: a login that passed it could otherwise mint after `revoke_user`'s walk.
/// Mint reads gen, writes the key, re-reads is_active; a deactivation commits is_active=false,
/// then `revoke_user` bumps gen and walks. So either the re-read sees the account disabled, or the
/// key was written before the bump: the walk finds it and its gen is stale at the gateway.
pub async fn create_session(s: &S, n: NewSession<'_>) -> Res<Option<String>> {
    let mut c = redis(s).await?;
    let sid = crate::security::token_urlsafe(32);
    let t = now();
    // A counter that cannot be read as a number is an error: no session is minted.
    let gen: Option<String> = c.get(format!("{REVOKED_GEN_PREFIX}{}", n.user_id)).await?;
    let gen: i64 = match gen.filter(|g| !g.is_empty()) {
        None => 0,
        Some(g) => g.trim().parse().map_err(|_| crate::fapi::Fail::Unhandled)?,
    };
    let blob = json!({
        "user_id": n.user_id, "username": n.username, "role": n.role, "roles": n.roles,
        "kiosk": n.kiosk_host_id.map(|k| !k.is_empty()).unwrap_or(false),
        "kiosk_host_id": n.kiosk_host_id,
        "pwc": n.pwc, "mfa_pending": n.mfa_pending, "mfa_setup_required": n.mfa_setup_required,
        "created_at": t, "last_seen_at": t, "gen": gen,
    });
    let ttl = (s.cfg.session_idle_minutes * 60) as u64;
    if n.single_session_enabled {
        let prior: Option<String> = c.get(format!("{USER_SESSION_PREFIX}{}", n.user_id)).await?;
        if let Some(p) = prior.filter(|p| !p.is_empty()) {
            let _: () = c.del(format!("{SESSION_PREFIX}{p}")).await?;
        }
        let _: () = c
            .set_ex(format!("{USER_SESSION_PREFIX}{}", n.user_id), &sid, ttl)
            .await?;
    }
    let key = format!("{SESSION_PREFIX}{sid}");
    let _: () = c.set_ex(&key, util::json_text(&blob), ttl).await?;
    let active = sqlx::query_scalar::<_, bool>("SELECT is_active FROM za_users WHERE id = $1")
        .bind(n.user_id)
        .fetch_optional(&s.db)
        .await;
    match active {
        Ok(Some(true)) => Ok(Some(sid)),
        Ok(_) => {
            let _: () = c.del(&key).await?;
            if n.single_session_enabled {
                let _: () = c.del(format!("{USER_SESSION_PREFIX}{}", n.user_id)).await?;
            }
            Ok(None)
        }
        Err(e) => {
            // could not be checked: no session
            let _: Result<(), _> = c.del(&key).await;
            Err(e.into())
        }
    }
}

/// `elevate`: grant the user a time-boxed elevated window; returns the unix expiry.
pub async fn elevate(s: &S, user_id: &str, minutes: i64, reason: &str) -> Res<i64> {
    let mut c = redis(s).await?;
    let until = now() + minutes * 60;
    let v: Value = json!({"until": until, "reason": reason});
    let _: () = c
        .set_ex(
            format!("{ELEVATED_PREFIX}{user_id}"),
            util::json_text(&v),
            (minutes * 60).max(0) as u64,
        )
        .await?;
    Ok(until)
}

/// `revoke_user`: end everything this user holds in Redis: every session (api-gateway reads only
/// the blob, it does not ask whether the account is still active), the single-session pointer and
/// any elevation window. Returns the number of sessions dropped. Sessions are keyed by their own
/// id, so this walks `session:*` with SCAN.
///
/// The revoked-before marker goes in FIRST: the walk is not atomic and api-gateway slides a
/// session's expiry with a write of its own. That write is key-must-exist (SET ... XX) and the
/// gateway refuses a session created at or before the marker, so neither a request in flight
/// during the walk nor a key the walk never saw leaves the account a working session.
pub async fn revoke_user(s: &S, user_id: &str) -> Res<i64> {
    let mut c = redis(s).await?;
    let _: () = c
        .set_ex(
            format!("{REVOKED_BEFORE_PREFIX}{user_id}"),
            now().to_string(),
            REVOKED_BEFORE_TTL_SECONDS,
        )
        .await?;
    // ... and the generation every session of this user was minted under stops being current.
    let _: i64 = c.incr(format!("{REVOKED_GEN_PREFIX}{user_id}"), 1).await?;
    let mut dropped = 0i64;
    let mut cursor: u64 = 0;
    loop {
        let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(format!("{SESSION_PREFIX}*"))
            .arg("COUNT")
            .arg(500)
            .query_async(&mut c)
            .await?;
        for key in keys {
            let raw: Option<String> = c.get(&key).await?;
            let Some(blob) = raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()) else {
                continue;
            };
            if blob.is_object() && blob.get("user_id").and_then(Value::as_str) == Some(user_id) {
                let n: i64 = c.del(&key).await?;
                dropped += n;
            }
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    let _: i64 = redis::cmd("DEL")
        .arg(format!("{USER_SESSION_PREFIX}{user_id}"))
        .arg(format!("{ELEVATED_PREFIX}{user_id}"))
        .query_async(&mut c)
        .await?;
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    fn body(name: &str) -> &'static str {
        let src = include_str!("sessions.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        let start = src.find(&format!("pub async fn {name}(")).unwrap_or_else(|| panic!("{name}"));
        let rest = &src[start..];
        &rest[..rest.find("\n}\n").unwrap()]
    }

    fn in_order(b: &str, marks: &[&str]) {
        let mut at = 0;
        for m in marks {
            let p = b[at..].find(m).unwrap_or_else(|| panic!("{m:?} missing or out of order"));
            at += p + m.len();
        }
    }

    #[test]
    fn minting_reads_gen_writes_the_key_then_re_reads_is_active_and_deletes_on_no() {
        let c = body("create_session");
        in_order(c, &["REVOKED_GEN_PREFIX", "\"gen\": gen", "c.set_ex(&key,", "SELECT is_active FROM za_users WHERE id = $1",
                      ".fetch_optional(&s.db)", "Ok(Some(true)) => Ok(Some(sid))", "Ok(_) =>", "c.del(&key)", "Ok(None)",
                      "Err(e) =>", "c.del(&key)"]);
        // the only way out with a session id is the explicit yes
        assert_eq!(c.matches("Ok(Some(sid))").count(), 1);
    }

    #[test]
    fn revoking_stamps_the_marker_bumps_the_generation_then_walks() {
        let r = body("revoke_user");
        in_order(r, &["REVOKED_BEFORE_PREFIX", "REVOKED_BEFORE_TTL_SECONDS", "c.incr(format!(\"{REVOKED_GEN_PREFIX}{user_id}\"), 1)",
                      "redis::cmd(\"SCAN\")", "redis::cmd(\"DEL\")"]);
        assert_eq!(super::REVOKED_GEN_PREFIX, "revoked_gen:");
        // the counter never expires: no EXPIRE / SETEX on it anywhere
        let src = include_str!("sessions.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(src.matches("REVOKED_GEN_PREFIX}").count(), 2);
    }
}
