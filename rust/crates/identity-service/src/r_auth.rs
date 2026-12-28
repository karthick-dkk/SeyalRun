//! api/auth.py + api/my_access.py + plugins/idp/*: login, change-password, SSO, MFA, elevation,
//! setup wizard, deep-link tokens, "my access".

use crate::{
    alerts, audit, authdeps, fapi, lockout, mailer, pyval, rbac, security, sessions, store, util,
    vault, HResult, Req, Router, S,
};
use fapi::{Body_, Fail, Fields, Res};
use hmac::{Hmac, Mac};
use redis::AsyncCommands;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use sqlx::Row;
use std::time::Duration;
use store::UserRow;
use subtle::ConstantTimeEq;

// Highest-privilege first: picks the session's primary `role`.
const ROLE_PRECEDENCE: [&str; 7] = ["superadmin", "admin", "automation", "support", "audit", "guest", "user"];

const MFA_OTP_TTL: i64 = 300;
const MFA_OTP_MAX_ATTEMPTS: i64 = 5;
const MFA_OTP_RESEND_COOLDOWN: i64 = 30;

pub fn register_auth(r: &mut Router) {
    r.post("/api/v1/auth/login", login);
    r.post("/api/v1/auth/change-password", change_password);
    r.post("/api/v1/auth/zbx-sso-init", zbx_sso_init);
    r.post("/api/v1/auth/sso-exchange", sso_exchange);
    r.post("/api/v1/auth/jumpserver-login", jumpserver_login);
    r.get("/api/v1/auth/mfa/status", mfa_status);
    r.post("/api/v1/auth/mfa/setup", mfa_setup);
    r.post("/api/v1/auth/mfa/setup-email", mfa_setup_email);
    r.post("/api/v1/auth/mfa/enable", mfa_enable);
    r.post("/api/v1/auth/mfa/disable/request-code", mfa_disable_request_code);
    r.post("/api/v1/auth/mfa/disable", mfa_disable);
    r.post("/api/v1/auth/mfa/verify-login", mfa_verify_login);
    r.post("/api/v1/auth/mfa/resend", mfa_resend);
    r.post("/api/v1/auth/mfa/reveal/request-code", mfa_reveal_request_code);
    r.post("/api/v1/auth/mfa/verify", mfa_verify);
    r.post("/api/v1/auth/elevate/request-code", elevate_request_code);
    r.post("/api/v1/auth/elevate/verify", elevate_verify);
    r.post("/api/v1/auth/setup/complete", setup_complete);
    r.post("/api/v1/auth/link-token", link_token);
}

pub fn register_my_access(r: &mut Router) {
    r.get("/api/v1/auth/my-access", my_access);
}

// ------------------------------------------------------------------ helpers

/// `_client_ip`: X-Real-IP (set by edge-proxy), else the raw peer.
fn client_ip(r: &Req) -> String {
    match r.header("x-real-ip").filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => r.peer.clone(),
    }
}

/// `_require_user`.
async fn require_user(s: &S, r: &Req) -> Res<UserRow> {
    let id = r.header("x-user-id").filter(|v| !v.is_empty());
    let Some(id) = id else {
        return fapi::http(401, "not authenticated");
    };
    let Some(u) = store::user_by_id(s, &id).await? else {
        return fapi::http(404, "user not found");
    };
    // A deactivated account is refused here (403 + audit row), so no MFA, elevation, reveal or
    // re-mint path can forget the check.
    refuse_disabled(s, &u, &client_ip(r)).await?;
    Ok(u)
}

fn primary_of(names: &[String]) -> String {
    for p in ROLE_PRECEDENCE {
        if names.iter().any(|n| n == p) {
            return p.to_string();
        }
    }
    names.first().cloned().unwrap_or_else(|| "user".into())
}

/// `_resolve_roles`: (effective role names, primary role). A role-less user gets [].
async fn resolve_roles(s: &S, user_id: &str) -> Res<(Vec<String>, String)> {
    let names = rbac::effective_roles(s, user_id).await?;
    let primary = primary_of(&names);
    Ok((names, primary))
}

/// `_user_out` as the `UserOut` response model serialises it.
async fn user_out(s: &S, u: &UserRow, kiosk_host_id: Option<&str>) -> Res<Value> {
    let role_name: Option<String> = match &u.role_id {
        Some(rid) if !rid.is_empty() => {
            sqlx::query_scalar("SELECT name FROM za_roles WHERE id = $1")
                .bind(rid)
                .fetch_optional(&s.db)
                .await?
        }
        _ => None,
    };
    let eff = rbac::effective_roles(s, &u.id).await?;
    let rn = eff.first().cloned().or(role_name);
    Ok(json!({
        "id": u.id, "username": u.username, "display_name": u.display_name, "email": u.email,
        "zabbix_userid": null, "role_id": u.role_id, "role_name": rn, "roles": eff, "role_ids": [],
        "is_active": u.is_active, "totp_enabled": u.totp_enabled, "mfa_method": u.mfa_method,
        "allowed_ips": u.allowed_ips_list(), "is_service_account": false, "account_type": "human",
        "ip_restriction_enabled": u.ip_restriction_enabled,
        "single_session_enabled": u.single_session_enabled,
        "must_change_password": u.must_change_password,
        "created_at": util::iso_z_opt(u.created_at),
        "kiosk": kiosk_host_id.map(|k| !k.is_empty()).unwrap_or(false),
        "kiosk_host_id": kiosk_host_id,
    }))
}

fn token_response(
    token: &str,
    user: Value,
    mfa_required: bool,
    mfa_method: Option<&str>,
    mfa_setup_required: bool,
    needs_setup_wizard: bool,
) -> Value {
    json!({
        "access_token": token, "token_type": "bearer", "user": user,
        "mfa_required": mfa_required, "mfa_method": mfa_method,
        "mfa_setup_required": mfa_setup_required, "needs_setup_wizard": needs_setup_wizard,
    })
}

/// `_resolve_kiosk_host`: never raises; any failure is None.
async fn resolve_kiosk_host(s: &S, target: Option<&str>) -> Option<String> {
    let target = target.filter(|t| !t.is_empty())?;
    let tok = sr_servicetoken::mint(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.service_jwt_secret,
        sr_servicetoken::DEFAULT_TTL_SECONDS,
        None,
    )
    .ok()?;
    let mut rb = s
        .http
        .get(format!("{}/api/v1/hosts", s.cfg.inventory_service_url))
        .timeout(Duration::from_secs(5))
        .header("X-Service-Token", tok);
    if let Ok(Some((k, v))) = sr_servicetoken::reader::read_header(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.identity_signing_key,
        None,
    ) {
        rb = rb.header(k, v);
    }
    let resp = rb.send().await.ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    for h in v.as_array()? {
        let id = h.get("id").and_then(Value::as_str);
        let zid = match h.get("zabbix_hostid") {
            None | Some(Value::Null) => String::new(),
            Some(x) => {
                if pyval::truthy(x) {
                    pyval::py_str(x)
                } else {
                    String::new()
                }
            }
        };
        if id == Some(target) || zid == target {
            return h.get("id").and_then(Value::as_str).map(str::to_string);
        }
    }
    None
}

// ---- email OTP store (Redis)

fn otp_key(user_id: &str, purpose: &str) -> String {
    format!("mfa_otp:{purpose}:{user_id}")
}

async fn issue_otp(s: &S, user: &UserRow, purpose: &str) -> Res<()> {
    if user.email.is_empty() {
        return fapi::http(400, "add an email address to your account before using Email OTP");
    }
    let code = format!("{:06}", rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..1_000_000u32));
    let now = sessions::now();
    let blob = json!({"code": code, "expires_at": now + MFA_OTP_TTL, "attempts": 0, "sent_at": now});
    let mut c = sessions::redis(s).await?;
    let _: () = c
        .set_ex(otp_key(&user.id, purpose), util::json_text(&blob), MFA_OTP_TTL as u64)
        .await?;
    let body = format!("Your verification code is {code}. It expires in 5 minutes.");
    if let Err(e) = mailer::send_mail(s, &user.email, "Your SeyalRun verification code", &body, None, None).await {
        return fapi::http(502, format!("failed to send verification email: {e}"));
    }
    Ok(())
}

fn blob_i64(b: &Value, k: &str) -> i64 {
    match b.get(k) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        _ => 0,
    }
}

async fn consume_otp(s: &S, user_id: &str, code: &str, purpose: &str) -> Res<()> {
    let key = otp_key(user_id, purpose);
    let mut c = sessions::redis(s).await?;
    let raw: Option<String> = c.get(&key).await?;
    let Some(raw) = raw.filter(|r| !r.is_empty()) else {
        return fapi::http(401, "no verification code pending \u{2014} request a new one");
    };
    let mut blob: Value = pyval::loads(raw.as_bytes()).map_err(|_| Fail::Unhandled)?;
    let now = sessions::now();
    if now > blob_i64(&blob, "expires_at") {
        let _: () = c.del(&key).await?;
        return fapi::http(401, "verification code expired");
    }
    if blob_i64(&blob, "attempts") >= MFA_OTP_MAX_ATTEMPTS {
        let _: () = c.del(&key).await?;
        return fapi::http(429, "too many attempts \u{2014} request a new code");
    }
    let stored = blob.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    // hmac.compare_digest(str, str) raises TypeError for non-ASCII text: an unhandled 500.
    let matches = if code.is_empty() {
        false
    } else {
        if !code.is_ascii() || !stored.is_ascii() {
            return Err(Fail::Unhandled);
        }
        bool::from(code.as_bytes().ct_eq(stored.as_bytes()))
    };
    if !matches {
        let attempts = blob_i64(&blob, "attempts") + 1;
        blob["attempts"] = json!(attempts);
        let ttl = (blob_i64(&blob, "expires_at") - now).max(1);
        let _: () = c.set_ex(&key, util::json_text(&blob), ttl as u64).await?;
        return fapi::http(401, "invalid code");
    }
    let _: () = c.del(&key).await?;
    Ok(())
}

// ---- TOTP (pyotp)

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn random_base32() -> String {
    (0..32)
        .map(|_| B32[rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..32usize)] as char)
        .collect()
}

fn totp_at(secret: &str, counter: i64) -> Option<String> {
    let mut sec = secret.to_ascii_uppercase();
    while sec.len() % 8 != 0 {
        sec.push('=');
    }
    let key = base32::decode(base32::Alphabet::Rfc4648 { padding: true }, &sec)?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).ok()?;
    mac.update(&(counter as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0xf) as usize;
    let code = ((h[off] as u32 & 0x7f) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | (h[off + 3] as u32);
    Some(format!("{:06}", code % 1_000_000))
}

/// `pyotp.TOTP(secret).verify(code, valid_window=1)` at time step `t`, incl. the NFKC-normalised
/// comparison; answers WHICH step matched (the replay guard spends it).
fn totp_match(secret: &str, code: &str, t: i64) -> Result<Option<i64>, Fail> {
    use unicode_normalization::UnicodeNormalization;
    let want: String = code.nfkc().collect();
    for i in -1..=1 {
        let Some(c) = totp_at(secret, t + i) else {
            return Err(Fail::Unhandled); // binascii.Error in Python
        };
        if bool::from(want.as_bytes().ct_eq(c.as_bytes())) {
            return Ok(Some(t + i));
        }
    }
    Ok(None)
}

// ---- TOTP brute-force and replay guard (app/_totpguard.py; Redis is shared with Python, so the
// key names, values and TTLs are the same)

/// A step's code is accepted for up to 90s; remember it for longer.
const TOTP_USED_TTL: i64 = 120;

fn totp_fail_key(user_id: &str) -> String {
    format!("totp_fail:{user_id}")
}

fn totp_lock_key(user_id: &str) -> String {
    format!("totp_lock:{user_id}")
}

fn totp_used_key(user_id: &str, step: i64) -> String {
    format!("totp_used:{user_id}:{step}")
}

/// Same wording as the password-login lockout.
fn totp_locked_detail(seconds: i64) -> String {
    format!("too many failed attempts; try again in {seconds}s")
}

/// `admin_clear`: admin Unlock lifts the TOTP lock and forgets the failures
/// (r_users::unlock_login_lockout). The spent time steps (totp_used) stay: a code that was already
/// accepted is still refused after an unlock.
pub(crate) async fn totp_admin_clear(s: &S, user_id: &str) -> Res<()> {
    let mut c = sessions::redis(s).await?;
    let _: i64 = redis::cmd("DEL")
        .arg(totp_fail_key(user_id))
        .arg(totp_lock_key(user_id))
        .query_async(&mut c)
        .await?;
    Ok(())
}

/// `RESERVE_LUA` (app/_totpguard.py, verbatim): one attempt is reserved, atomically, BEFORE its
/// code is looked at. -> {0, seconds left} locked | {n, 0} attempt n | {n, 1} attempt n is the
/// last one: the lock is set now, the counter dropped.
const TOTP_RESERVE_LUA: &str = "
local left = redis.call('TTL', KEYS[2])
if left > 0 then return {0, left} end
if left == -1 then redis.call('EXPIRE', KEYS[2], ARGV[2]); return {0, tonumber(ARGV[2])} end
local n = redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
if n >= tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], '1', 'EX', ARGV[2])
  redis.call('DEL', KEYS[1])
  return {n, 1}
end
return {n, 0}
";

/// `reserve_attempt` -> (locked seconds, locks). (Some(s), false): locked, the code must not be
/// looked at. (None, false): an attempt is reserved. (None, true): the last attempt is reserved
/// and the lock already set; a right code lifts it.
async fn totp_reserve_attempt(s: &S, user_id: &str) -> Res<(Option<i64>, bool)> {
    let mut c = sessions::redis(s).await?;
    let (n, flag): (i64, i64) = redis::cmd("EVAL")
        .arg(TOTP_RESERVE_LUA)
        .arg(2)
        .arg(totp_fail_key(user_id))
        .arg(totp_lock_key(user_id))
        .arg(s.cfg.login_max_failures)
        .arg(s.cfg.login_lockout_seconds)
        .arg(s.cfg.login_attempt_window_seconds)
        .query_async(&mut c)
        .await?;
    if n == 0 {
        return Ok((Some(flag), false));
    }
    Ok((None, flag != 0))
}

fn py_quote(s: &str, safe_slash: bool) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || "_.-~".contains(c) || (safe_slash && c == '/') {
            o.push(c);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn provisioning_uri(secret: &str, name: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}",
        py_quote(issuer, true),
        py_quote(name, true),
        py_quote(secret, false),
        py_quote(issuer, false)
    )
}

/// `_verify_totp`: the one place a TOTP code is checked (enable, disable, verify-login, the reveal
/// gate, elevation). Locked => 429 without looking at the code; a wrong code or one whose time step
/// was already accepted (replay) => `invalid_status` "invalid code", counted and audited; success
/// spends the step and resets the counter.
async fn verify_totp_for(s: &S, user: &UserRow, code: &str, ip: &str, invalid_status: u16) -> Res<()> {
    let mut c = sessions::redis(s).await?;
    // The attempt is taken before the code is compared, in one Redis step: concurrent guesses
    // cannot all slip past a lock check that none of them has been counted for yet.
    let (locked, locks) = totp_reserve_attempt(s, &user.id).await?;
    if let Some(left) = locked {
        return fapi::http(429, totp_locked_detail(left));
    }
    let mut step = None;
    if !user.totp_secret.is_empty() {
        let secret = vault::open_field(s, &user.totp_secret, user.totp_secret_dek.as_deref()).await?;
        step = totp_match(&secret, code, sessions::now() / 30)?;
    }
    let reason = match step {
        None => "invalid_code",
        Some(step) => {
            let claimed: Option<String> = redis::cmd("SET")
                .arg(totp_used_key(&user.id, step))
                .arg("1")
                .arg("EX")
                .arg(TOTP_USED_TTL)
                .arg("NX")
                .query_async(&mut c)
                .await?;
            if claimed.is_some() {
                // clear_failures(unlock=locks): lift the lock only if this attempt set it.
                let mut del = redis::cmd("DEL");
                del.arg(totp_fail_key(&user.id));
                if locks {
                    del.arg(totp_lock_key(&user.id));
                }
                let _: i64 = del.query_async(&mut c).await?;
                return Ok(());
            }
            "reused_code"
        }
    };
    audit::log_action(
        s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "mfa.totp_failed",
            resource_type: "user",
            resource_id: &user.id,
            ip_address: ip,
            details: Some(json!({"reason": reason, "locked": locks})),
            result: Some("failure"),
            ..Default::default()
        },
    )
    .await?;
    fapi::http(invalid_status, "invalid code")
}

/// `_refuse_disabled`: a deactivated account gets no session, whatever proved its identity.
/// Called by mint_session and before every clean_session.
async fn refuse_disabled(s: &S, user: &UserRow, ip: &str) -> Res<()> {
    if user.is_active {
        return Ok(());
    }
    audit::log_action(
        s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "login_denied_disabled",
            resource_type: "session",
            ip_address: ip,
            result: Some("failure"),
            ..Default::default()
        },
    )
    .await?;
    fapi::http(403, "account is disabled")
}

// ---- session minting

struct Minted {
    token: String,
    mfa_pending: bool,
    mfa_setup_required: bool,
    needs_setup_wizard: bool,
}

/// `_mint_session`: the single place every login path turns an identity into a session.
async fn mint_session(
    s: &S,
    user: &UserRow,
    roles: &[String],
    primary: &str,
    kiosk_host_id: Option<&str>,
    pwc: bool,
    ip: &str,
) -> Res<Minted> {
    refuse_disabled(s, user, ip).await?;
    let mfa_pending = user.mfa_method.as_deref().is_some_and(|m| !m.is_empty());
    let pol = rbac::effective_group_policies(s, &user.id).await?;
    let mfa_setup_required = pol.mfa_enforced && !mfa_pending;
    let needs_setup_wizard = pol.setup_wizard && !user.setup_completed;
    let single = user.single_session_enabled || pol.single_session_enabled;
    let token = sessions::create_session(
        s,
        sessions::NewSession {
            user_id: &user.id,
            username: &user.username,
            role: primary,
            roles,
            kiosk_host_id,
            pwc,
            mfa_pending,
            mfa_setup_required,
            single_session_enabled: single,
        },
    )
    .await?;
    let token = minted_or_refused(s, user, ip, token).await?;
    if mfa_pending && user.mfa_method.as_deref() == Some("email") {
        issue_otp(s, user, "login").await?;
    }
    Ok(Minted { token, mfa_pending, mfa_setup_required, needs_setup_wizard })
}

/// A clean session re-mint (no mfa/pwc claims) used after MFA enable / verify-login.
async fn clean_session(s: &S, user: &UserRow, roles: &[String], primary: &str, ip: &str) -> Res<(String, bool)> {
    let pol = rbac::effective_group_policies(s, &user.id).await?;
    let needs_setup_wizard = pol.setup_wizard && !user.setup_completed;
    let single = user.single_session_enabled || pol.single_session_enabled;
    let token = sessions::create_session(
        s,
        sessions::NewSession {
            user_id: &user.id,
            username: &user.username,
            role: primary,
            roles,
            kiosk_host_id: None,
            pwc: false,
            mfa_pending: false,
            mfa_setup_required: false,
            single_session_enabled: single,
        },
    )
    .await?;
    let token = minted_or_refused(s, user, ip, token).await?;
    Ok((token, needs_setup_wizard))
}

/// `_create_session_checked`'s refusal: `create_session` minted nothing because the account was
/// disabled or deleted by the time the session key was written. Same answer as `refuse_disabled`.
async fn minted_or_refused(s: &S, user: &UserRow, ip: &str, token: Option<String>) -> Res<String> {
    if let Some(t) = token {
        return Ok(t);
    }
    audit::log_action(
        s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "login_denied_disabled",
            resource_type: "session",
            ip_address: ip,
            result: Some("failure"),
            ..Default::default()
        },
    )
    .await?;
    fapi::http(403, "account is disabled")
}

async fn reload_user(s: &S, id: &str) -> Res<UserRow> {
    store::user_by_id(s, id).await?.ok_or(Fail::Unhandled)
}

async fn ip_allowed(s: &S, user: &UserRow, ip: &str) -> Res<bool> {
    rbac::ip_login_allowed(s, &user.id, user.ip_restriction_enabled, &user.allowed_ips_list(), ip).await
}

/// Parse a body-model request: JSON decode first, then the service token, then the fields.
macro_rules! model {
    ($s:expr, $r:expr, $body:ident, $f:ident) => {
        let $body = fapi::read_body(&$r.headers, &$r.body)?;
        authdeps::require_service_token(&$s, &$r)?;
        let mut $f = Fields::new(fapi::body_object(&$body)?);
    };
}

// ------------------------------------------------------------------ POST /auth/login

async fn login(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let username = f.req_str("username", None, None);
    let password = f.req_str("password", None, None);
    let kiosk_target = f.opt_str("kiosk_target");
    f.done()?;
    let (username, password, kiosk_target) = (username.unwrap(), password.unwrap(), kiosk_target.unwrap());
    let _ = &body;

    vault::require_vault_open(&s).await?;
    let ip = client_ip(&r);
    let key = lockout::attempt_key(&username, &ip);
    if let Some(left) = lockout::check_locked(&s, &key).await? {
        return fapi::http(429, format!("too many failed attempts; try again in {left}s"));
    }

    // LocalIdentityProvider.authenticate
    let user = store::user_by_username(&s, &username).await?;
    let ok_user = match user {
        Some(u) if u.is_active && security::verify_password(&password, &u.password_hash).await => Some(u),
        _ => None,
    };
    let Some(user) = ok_user else {
        lockout::record_failure(&s, &key).await?;
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: Some(""),
                username: &username,
                action: "login_failed",
                resource_type: "session",
                ip_address: &ip,
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await?;
        let spike = lockout::distinct_username_failures(&s, &ip, s.cfg.login_attempt_window_seconds).await?;
        if spike >= s.cfg.login_spike_threshold {
            alerts::fire_security_alert(
                &s,
                "critical",
                &format!("Login spike from {ip}"),
                &format!("{spike} distinct accounts failed login from this IP within the attempt window."),
                "login_spike",
                Some(&ip),
            )
            .await;
        }
        return fapi::http(401, "invalid username or password");
    };

    lockout::clear(&s, &key).await?;

    if !ip_allowed(&s, &user, &ip).await? {
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: Some(&user.id),
                username: &user.username,
                action: "login_denied_ip",
                resource_type: "session",
                ip_address: &ip,
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await?;
        return fapi::http(403, "login not permitted from this IP");
    }

    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let kiosk = resolve_kiosk_host(&s, kiosk_target.as_deref()).await;
    let m = mint_session(&s, &user, &roles, &primary, kiosk.as_deref(), user.must_change_password, &ip).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: if m.mfa_pending || m.mfa_setup_required { "login_mfa_pending" } else { "login" },
            resource_type: "session",
            ip_address: &ip,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let uo = user_out(&s, &user, kiosk.as_deref()).await?;
    util::ok(
        200,
        &token_response(
            &m.token,
            uo,
            m.mfa_pending,
            if m.mfa_pending { user.mfa_method.as_deref() } else { None },
            m.mfa_setup_required,
            m.needs_setup_wizard,
        ),
    )
}

// ------------------------------------------------------------------ POST /auth/change-password

const MIN_LENGTH: usize = 8;

/// `_pwpolicy.validate_new_password`.
fn validate_new_password(username: &str, current: &str, new: &str) -> Option<String> {
    if new.chars().count() < MIN_LENGTH {
        return Some(format!("new password must be at least {MIN_LENGTH} characters"));
    }
    if new == current {
        return Some("new password must differ from the current password".into());
    }
    let lowered = new.to_lowercase();
    if lowered == "seyalrun" {
        return Some("new password must not be the shipped default".into());
    }
    if !username.is_empty() && lowered == username.to_lowercase() {
        return Some("new password must not be the username".into());
    }
    None
}

async fn change_password(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let current = f.req_str("current_password", None, None);
    let new_pw = f.req_str("new_password", None, None);
    let kiosk_target = f.opt_str("kiosk_target");
    f.done()?;
    let (current, new_pw, kiosk_target) = (current.unwrap(), new_pw.unwrap(), kiosk_target.unwrap());
    let _ = &body;

    let user = require_user(&s, &r).await?;
    if !security::verify_password(&current, &user.password_hash).await {
        return fapi::http(401, "current password is incorrect");
    }
    if let Some(reason) = validate_new_password(&user.username, &current, &new_pw) {
        return fapi::http(400, reason);
    }
    let hash = security::hash_password(&new_pw).await;
    sqlx::query("UPDATE za_users SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id = $1")
        .bind(&user.id)
        .bind(&hash)
        .execute(&s.db)
        .await?;
    // Whoever else is signed in as this user is signed out; this browser gets the session
    // minted below. Before the mint: that one carries the new generation.
    crate::sessions::revoke_user(&s, &user.id).await?;
    let user = reload_user(&s, &user.id).await?;
    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let kiosk = resolve_kiosk_host(&s, kiosk_target.as_deref()).await;
    let m = mint_session(&s, &user, &roles, &primary, kiosk.as_deref(), false, &client_ip(&r)).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "password_change",
            resource_type: "user",
            ip_address: &client_ip(&r),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let uo = user_out(&s, &user, kiosk.as_deref()).await?;
    util::ok(
        200,
        &token_response(
            &m.token,
            uo,
            m.mfa_pending,
            if m.mfa_pending { user.mfa_method.as_deref() } else { None },
            m.mfa_setup_required,
            m.needs_setup_wizard,
        ),
    )
}

// ------------------------------------------------------------------ Zabbix SSO

const SSO_TTL: f64 = 120.0;

fn now_f() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn init_sso(s: &S, username: &str, ztype: i64) -> String {
    let mut g = s.sso_codes.lock().unwrap();
    let now = now_f();
    g.retain(|_, v| v.2 >= now);
    let code = security::token_urlsafe(24);
    g.insert(code.clone(), (username.to_string(), ztype, now + SSO_TTL));
    code
}

// /auth/sso-init is gone (4.2 security review C-1): it trusted the peer address (127.0.0.1),
// which the api-gateway itself has on a bare-metal install. The Zabbix module calls
// /auth/zbx-sso-init, authenticated by the module HMAC. The peer address is never an
// authentication signal.
async fn zbx_sso_init(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let secret = &s.cfg.zabbix_module_secret;
    if secret.is_empty() {
        return fapi::http(503, "Zabbix module integration is not configured");
    }
    let sig = r.header("x-zabbix-module-signature").unwrap_or_default();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| Fail::Unhandled)?;
    mac.update(&r.body);
    let expected = hex::encode(mac.finalize().into_bytes());
    if !sig.is_ascii() {
        return Err(Fail::Unhandled); // compare_digest(str, str) with non-ASCII raises
    }
    if !bool::from(sig.as_bytes().ct_eq(expected.as_bytes())) {
        return fapi::http(401, "invalid module signature");
    }
    let bad = || fapi::http(400, "invalid payload");
    let Ok(Value::Object(o)) = pyval::loads(&r.body) else {
        return bad();
    };
    let mut f = Fields::new(&o);
    let username = f.req_str("username", None, None);
    let zt = f.def_int("zabbix_user_type", 1);
    if !f.errs.is_empty() {
        return bad();
    }
    let code = init_sso(&s, &username.unwrap(), zt.unwrap() as i64);
    util::ok(200, &json!({"sso_code": code}))
}

/// `_require_idp_enabled`: refuse a delegated login whose IdP an admin switched off.
async fn require_idp_enabled(s: &S, name: &str) -> Res<()> {
    if name == "local" {
        return Ok(());
    }
    let st = store::integration_state(s).await?;
    let off = st
        .get("disabled")
        .and_then(|d| d.get("idp"))
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|x| x.as_str() == Some(name)))
        .unwrap_or(false);
    if off {
        return fapi::http(403, format!("identity provider '{name}' is disabled"));
    }
    Ok(())
}

/// Create-or-sync the SSO user and keep za_user_roles in step with the mapped role.
async fn provision_idp_user(
    s: &S,
    username: &str,
    display_name: &str,
    zabbix_userid: Option<&str>,
    role_name: &str,
) -> Res<String> {
    let mut tx = s.db.begin().await?;
    let user: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT id, role_id FROM za_users WHERE username = $1")
            .bind(username)
            .fetch_optional(&mut *tx)
            .await?;
    let role_id: Option<String> = sqlx::query_scalar("SELECT id FROM za_roles WHERE name = $1")
        .bind(role_name)
        .fetch_optional(&mut *tx)
        .await?;
    let is_new = user.is_none();
    let uid = match user {
        None => {
            let id = util::new_id();
            sqlx::query(
                "INSERT INTO za_users (id, username, display_name, email, zabbix_userid, role_id, password_hash, must_change_password, is_active, totp_secret, totp_enabled, setup_completed, allowed_ips, ip_restriction_enabled, single_session_enabled, is_service_account, account_type, created_at, updated_at) \
                 VALUES ($1,$2,$3,'',$4,$5,'',false,true,'',false,false,'[]'::text::json,false,false,false,'human',now(),now())",
            )
            .bind(&id)
            .bind(username)
            .bind(display_name)
            .bind(zabbix_userid)
            .bind(&role_id)
            .execute(&mut *tx)
            .await?;
            id
        }
        Some((id, cur_role)) => {
            if let Some(rid) = &role_id {
                if cur_role.as_deref() != Some(rid.as_str()) {
                    sqlx::query("UPDATE za_users SET role_id = $2, updated_at = now() WHERE id = $1")
                        .bind(&id)
                        .bind(rid)
                        .execute(&mut *tx)
                        .await?;
                }
            }
            id
        }
    };
    if let Some(rid) = &role_id {
        let links: Vec<String> = sqlx::query_scalar("SELECT role_id FROM za_user_roles WHERE user_id = $1")
            .bind(&uid)
            .fetch_all(&mut *tx)
            .await?;
        if is_new || !links.iter().any(|l| l == rid) {
            sqlx::query("DELETE FROM za_user_roles WHERE user_id = $1")
                .bind(&uid)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO za_user_roles (user_id, role_id) VALUES ($1, $2)")
                .bind(&uid)
                .bind(rid)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(uid)
}

async fn sso_exchange(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let code = f.req_str("sso_code", None, None);
    f.done()?;
    let _ = &body;
    require_idp_enabled(&s, "zabbix_sso").await?;
    let entry = {
        let mut g = s.sso_codes.lock().unwrap();
        let now = now_f();
        g.retain(|_, v| v.2 >= now);
        g.remove(&code.unwrap())
    };
    let Some((username, ztype, _)) = entry else {
        return fapi::http(401, "invalid or expired sso_code");
    };
    let role_name = match ztype {
        2 => "admin",
        3 => "superadmin",
        _ => "user",
    };
    let uid = provision_idp_user(&s, &username, &username, Some(&username), role_name).await?;
    let user = reload_user(&s, &uid).await?;
    let ip = client_ip(&r);
    if !ip_allowed(&s, &user, &ip).await? {
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: Some(&user.id),
                username: &user.username,
                action: "login_denied_ip",
                resource_type: "session",
                ip_address: &ip,
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await?;
        return fapi::http(403, "login not permitted from this IP");
    }
    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let m = mint_session(&s, &user, &roles, &primary, None, user.must_change_password, &ip).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: if m.mfa_pending || m.mfa_setup_required { "login_sso_mfa_pending" } else { "login_sso" },
            resource_type: "session",
            ip_address: &ip,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let uo = user_out(&s, &user, None).await?;
    util::ok(
        200,
        &token_response(
            &m.token,
            uo,
            m.mfa_pending,
            if m.mfa_pending { user.mfa_method.as_deref() } else { None },
            m.mfa_setup_required,
            m.needs_setup_wizard,
        ),
    )
}

// ------------------------------------------------------------------ JumpServer

/// Python iteration over a JSON value (`for r in roles`), as far as `role_for_profile` needs.
fn py_iter(v: &Value) -> Result<Vec<Value>, Fail> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::Object(o) => Ok(o.keys().map(|k| Value::String(k.clone())).collect()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        _ => Err(Fail::Unhandled), // TypeError: not iterable
    }
}

/// `role_for_profile`: JumpServer superuser -> superadmin; admin -> admin; else user.
fn role_for_profile(p: &Map<String, Value>) -> Result<&'static str, Fail> {
    if p.get("is_superuser").is_some_and(pyval::truthy) {
        return Ok("superadmin");
    }
    let roles = match p.get("system_roles").filter(|v| pyval::truthy(v)) {
        Some(v) => v.clone(),
        None => match p.get("roles").filter(|v| pyval::truthy(v)) {
            Some(v) => v.clone(),
            None => json!([]),
        },
    };
    let mut names = Vec::new();
    for item in py_iter(&roles)? {
        names.push(match &item {
            Value::Object(o) => pyval::py_str(o.get("name").unwrap_or(&json!(""))),
            other => pyval::py_str(other),
        });
    }
    let joined = names.join(" ").to_lowercase();
    if p.get("is_org_admin").is_some_and(pyval::truthy) || joined.contains("admin") {
        return Ok("admin");
    }
    Ok("user")
}

async fn jumpserver_profile(s: &S, token: &str) -> Res<Option<Map<String, Value>>> {
    let base = s.cfg.jumpserver_api_url.trim_end_matches('/').to_string();
    if base.is_empty() || token.is_empty() {
        return Ok(None);
    }
    let mut cb = reqwest::Client::builder().timeout(Duration::from_secs(8));
    if !s.cfg.jumpserver_ca_bundle.is_empty() {
        if let Ok(pem) = std::fs::read(&s.cfg.jumpserver_ca_bundle) {
            if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
                cb = cb.add_root_certificate(cert);
            }
        }
    }
    let Ok(client) = cb.build() else { return Ok(None) };
    let Ok(resp) = client
        .get(format!("{base}/api/v1/users/profile/"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
    else {
        return Ok(None);
    };
    if resp.status().as_u16() != 200 {
        return Ok(None);
    }
    let Ok(bytes) = resp.bytes().await else { return Ok(None) };
    let Ok(data) = pyval::loads(&bytes) else { return Ok(None) };
    match data {
        Value::Object(o) => Ok(o.get("username").is_some_and(pyval::truthy).then_some(o)),
        _ => Err(Fail::Unhandled), // data.get on a non-dict: AttributeError
    }
}

async fn jumpserver_login(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let jms = f.req_str("jms_token", None, None);
    f.done()?;
    let _ = &body;
    require_idp_enabled(&s, "jumpserver").await?;
    if !store::module_enabled(&s, "jumpserver").await? {
        return fapi::http(404, "JumpServer sign-in is switched off.");
    }
    let jms = jms.unwrap();
    let bad = || fapi::http(401, "invalid JumpServer token or JumpServer login not configured");
    if jms.is_empty() {
        return bad();
    }
    let Some(profile) = jumpserver_profile(&s, &jms).await? else {
        return bad();
    };
    let username = pyval::py_str(&profile["username"]);
    let role_name = role_for_profile(&profile)?;
    let display = match profile.get("name") {
        Some(v) if pyval::truthy(v) => pyval::py_str(v),
        _ => username.clone(),
    };
    let uid = provision_idp_user(&s, &username, &display, None, role_name).await?;
    let user = reload_user(&s, &uid).await?;
    let ip = client_ip(&r);
    if !ip_allowed(&s, &user, &ip).await? {
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: Some(&user.id),
                username: &user.username,
                action: "login_denied_ip",
                resource_type: "session",
                ip_address: &ip,
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await?;
        return fapi::http(403, "login not permitted from this IP");
    }
    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let m = mint_session(&s, &user, &roles, &primary, None, user.must_change_password, &ip).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: if m.mfa_pending || m.mfa_setup_required { "login_jumpserver_mfa_pending" } else { "login_jumpserver" },
            resource_type: "session",
            ip_address: &ip,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let uo = user_out(&s, &user, None).await?;
    util::ok(
        200,
        &token_response(
            &m.token,
            uo,
            m.mfa_pending,
            if m.mfa_pending { user.mfa_method.as_deref() } else { None },
            m.mfa_setup_required,
            m.needs_setup_wizard,
        ),
    )
}

// ------------------------------------------------------------------ MFA

async fn mfa_status(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    util::ok(
        200,
        &json!({"enabled": u.mfa_method.as_deref().is_some_and(|m| !m.is_empty()), "method": u.mfa_method}),
    )
}

fn has_mfa(u: &UserRow) -> bool {
    u.mfa_method.as_deref().is_some_and(|m| !m.is_empty())
}

async fn mfa_setup(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if has_mfa(&u) {
        return fapi::http(400, "MFA is already enabled \u{2014} disable it first to switch methods");
    }
    let secret = random_base32();
    let (ct, dek) = vault::seal_field(&s, &secret).await?;
    sqlx::query("UPDATE za_users SET totp_secret=$2, totp_secret_dek=$3, totp_enabled=false, updated_at=now() WHERE id=$1")
        .bind(&u.id)
        .bind(&ct)
        .bind(&dek)
        .execute(&s.db)
        .await?;
    let uri = provisioning_uri(&secret, &u.username, "SeyalRun");
    util::ok(200, &json!({"secret": secret, "otpauth_uri": uri}))
}

async fn mfa_setup_email(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if has_mfa(&u) {
        return fapi::http(400, "MFA is already enabled \u{2014} disable it first to switch methods");
    }
    issue_otp(&s, &u, "enroll").await?;
    util::ok(200, &json!({"sent": true}))
}

/// `MfaCodeRequest`: totp_code, method, credential_id (all default "").
fn mfa_code_request(f: &mut Fields) -> (Option<String>, Option<String>, Option<String>) {
    (
        f.def_str("totp_code", "", None),
        f.def_str("method", "totp", None),
        f.def_str("credential_id", "", None),
    )
}

async fn mfa_enable(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let (code, method, _cid) = mfa_code_request(&mut f);
    f.done()?;
    let _ = &body;
    let (code, method) = (code.unwrap(), method.unwrap());
    let user = require_user(&s, &r).await?;
    if has_mfa(&user) {
        return fapi::http(400, "MFA is already enabled");
    }
    let new_method;
    if method == "email" {
        consume_otp(&s, &user.id, &code, "enroll").await?;
        new_method = "email";
        sqlx::query("UPDATE za_users SET mfa_method='email', updated_at=now() WHERE id=$1")
            .bind(&user.id)
            .execute(&s.db)
            .await?;
    } else {
        if user.totp_secret.is_empty() {
            return fapi::http(400, "run /auth/mfa/setup first");
        }
        verify_totp_for(&s, &user, &code, &client_ip(&r), 400).await?;
        new_method = "totp";
        sqlx::query("UPDATE za_users SET totp_enabled=true, mfa_method='totp', updated_at=now() WHERE id=$1")
            .bind(&user.id)
            .execute(&s.db)
            .await?;
    }
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "mfa.enable",
            resource_type: "user",
            details: Some(json!({"method": new_method})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let user = reload_user(&s, &user.id).await?;
    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let (token, wizard) = clean_session(&s, &user, &roles, &primary, &client_ip(&r)).await?;
    let uo = user_out(&s, &user, None).await?;
    util::ok(200, &token_response(&token, uo, false, None, false, wizard))
}

async fn mfa_disable_request_code(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if u.mfa_method.as_deref() != Some("email") {
        return fapi::http(400, "not applicable for this MFA method");
    }
    issue_otp(&s, &u, "disable").await?;
    util::ok(200, &json!({"sent": true}))
}

async fn mfa_disable(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let (code, _m, _c) = mfa_code_request(&mut f);
    f.done()?;
    let _ = &body;
    let code = code.unwrap();
    let user = require_user(&s, &r).await?;
    if !has_mfa(&user) {
        return fapi::http(400, "MFA is not enabled");
    }
    if user.mfa_method.as_deref() == Some("totp") {
        verify_totp_for(&s, &user, &code, &client_ip(&r), 401).await?;
    } else {
        consume_otp(&s, &user.id, &code, "disable").await?;
    }
    sqlx::query("UPDATE za_users SET totp_secret='', totp_secret_dek=NULL, totp_enabled=false, mfa_method=NULL, updated_at=now() WHERE id=$1")
        .bind(&user.id)
        .execute(&s.db)
        .await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "mfa.disable",
            resource_type: "user",
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    util::ok(200, &json!({"enabled": false}))
}

async fn mfa_verify_login(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let code = f.def_str("code", "", None);
    f.done()?;
    let _ = &body;
    let code = code.unwrap();
    let user = require_user(&s, &r).await?;
    if !has_mfa(&user) {
        return fapi::http(400, "MFA is not enabled for this account");
    }
    if user.mfa_method.as_deref() == Some("totp") {
        verify_totp_for(&s, &user, &code, &client_ip(&r), 401).await?;
    } else {
        consume_otp(&s, &user.id, &code, "login").await?;
    }
    let (roles, primary) = resolve_roles(&s, &user.id).await?;
    let (token, wizard) = clean_session(&s, &user, &roles, &primary, &client_ip(&r)).await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "mfa.verify_login",
            resource_type: "session",
            ip_address: &client_ip(&r),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let uo = user_out(&s, &user, None).await?;
    util::ok(200, &token_response(&token, uo, false, None, false, wizard))
}

async fn mfa_resend(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if u.mfa_method.as_deref() != Some("email") {
        return fapi::http(400, "resend is only for the email OTP method");
    }
    let mut c = sessions::redis(&s).await?;
    let raw: Option<String> = c.get(otp_key(&u.id, "login")).await?;
    if let Some(raw) = raw.filter(|x| !x.is_empty()) {
        let blob = pyval::loads(raw.as_bytes()).map_err(|_| Fail::Unhandled)?;
        let wait = MFA_OTP_RESEND_COOLDOWN - (sessions::now() - blob_i64(&blob, "sent_at"));
        if wait > 0 {
            return fapi::http(429, format!("please wait {wait}s before requesting another code"));
        }
    }
    issue_otp(&s, &u, "login").await?;
    util::ok(200, &json!({"sent": true}))
}

async fn mfa_reveal_request_code(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if u.mfa_method.as_deref() != Some("email") {
        return fapi::http(400, "not applicable for this MFA method");
    }
    issue_otp(&s, &u, "reveal").await?;
    util::ok(200, &json!({"sent": true}))
}

async fn mfa_verify(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let (code, _m, cid) = mfa_code_request(&mut f);
    f.done()?;
    let _ = &body;
    let (code, cid) = (code.unwrap(), cid.unwrap());
    if cid.is_empty() {
        return fapi::http(400, "credential_id required");
    }
    let user = require_user(&s, &r).await?;
    if !has_mfa(&user) {
        return fapi::http(403, "MFA must be enabled to reveal credentials \u{2014} enable it in Security settings");
    }
    if user.mfa_method.as_deref() == Some("totp") {
        verify_totp_for(&s, &user, &code, &client_ip(&r), 401).await?;
    } else {
        consume_otp(&s, &user.id, &code, "reveal").await?;
    }
    let now = sessions::now();
    let claims = json!({"sub": user.id, "purpose": "credential_reveal", "cid": cid, "iat": now, "exp": now + 30});
    util::ok(
        200,
        &json!({"valid": true, "reveal_token": util::jwt_hs256(&claims, &s.cfg.jwt_secret)}),
    )
}

async fn elevate_request_code(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    if u.mfa_method.as_deref() != Some("email") {
        return fapi::http(400, "not applicable for this MFA method");
    }
    issue_otp(&s, &u, "elevate").await?;
    util::ok(200, &json!({"sent": true}))
}

async fn elevate_verify(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let code = f.def_str("code", "", None);
    f.done()?;
    let _ = &body;
    let code = code.unwrap();
    let user = require_user(&s, &r).await?;
    let (roles, _) = resolve_roles(&s, &user.id).await?;
    if !roles.iter().any(|x| x == "admin" || x == "superadmin") {
        return fapi::http(403, "elevation is only available to admin/superadmin roles");
    }
    if !has_mfa(&user) {
        return fapi::http(403, "MFA must be enabled to use elevated access \u{2014} enable it in Security settings");
    }
    if user.mfa_method.as_deref() == Some("totp") {
        verify_totp_for(&s, &user, &code, &client_ip(&r), 401).await?;
    } else {
        consume_otp(&s, &user.id, &code, "elevate").await?;
    }
    let platform = store::merged(store::platform_defaults(), store::setting_value(&s, "platform").await?);
    let minutes = match platform.get("elevated_session_minutes") {
        Some(v) => pyval::py_int(v).map_err(|_| Fail::Unhandled)? as i64,
        None => 30,
    };
    let until = sessions::elevate(&s, &user.id, minutes, "mfa_reverify").await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: "auth.elevate",
            resource_type: "user",
            resource_id: &user.id,
            ip_address: &client_ip(&r),
            details: Some(json!({"minutes": minutes})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    util::ok(200, &json!({"elevated_until": until, "elevated_minutes": minutes}))
}

async fn setup_complete(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let u = require_user(&s, &r).await?;
    sqlx::query("UPDATE za_users SET setup_completed=true, updated_at=now() WHERE id=$1")
        .bind(&u.id)
        .execute(&s.db)
        .await?;
    util::ok(200, &json!({"setup_completed": true}))
}

// ------------------------------------------------------------------ link token

async fn link_token(s: S, r: Req) -> HResult {
    model!(s, r, body, f);
    let action = f.def_str("action", "terminal", None);
    let host_id = f.opt_str("host_id");
    let zbx = f.opt_str("zbx_hostid");
    let tpl = f.opt_str("template_id");
    f.done()?;
    let _ = &body;
    let (action, host_id, zbx, tpl) = (action.unwrap(), host_id.unwrap(), zbx.unwrap(), tpl.unwrap());
    // Unknown or deactivated caller: refused like every other signed-in route. The claims below
    // are unchanged (still the gateway's headers).
    require_user(&s, &r).await?;
    let uid = r.header("x-user-id").unwrap_or_default();
    let now = sessions::now();
    let mut claims = Map::new();
    claims.insert("sub".into(), json!(uid));
    claims.insert("username".into(), json!(r.header("x-user-name").unwrap_or_default()));
    claims.insert(
        "role".into(),
        json!(r.header("x-user-role").filter(|v| !v.is_empty()).unwrap_or_else(|| "user".into())),
    );
    claims.insert("lt".into(), json!(true));
    claims.insert("action".into(), json!(action));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + 600));
    if let Some(h) = host_id.as_ref().filter(|v| !v.is_empty()) {
        claims.insert("host_id".into(), json!(h));
    }
    if let Some(h) = zbx.as_ref().filter(|v| !v.is_empty()) {
        claims.insert("zbx_hostid".into(), json!(h));
    }
    if let Some(h) = tpl.as_ref().filter(|v| !v.is_empty()) {
        claims.insert("template_id".into(), json!(h));
    }
    let token = util::jwt_hs256(&Value::Object(claims), &s.cfg.jwt_secret);
    let origin = if !s.cfg.frontend_origin.is_empty() {
        s.cfg.frontend_origin.clone()
    } else {
        format!(
            "{}://{}",
            r.header("x-forwarded-proto").unwrap_or_else(|| "https".into()),
            r.header("host").unwrap_or_else(|| "localhost".into())
        )
    };
    let url = if action == "terminal" {
        let mut parts = Vec::new();
        if let Some(h) = host_id.as_ref().filter(|v| !v.is_empty()) {
            parts.push(format!("host_id={h}"));
        }
        if let Some(h) = zbx.as_ref().filter(|v| !v.is_empty()) {
            parts.push(format!("zbx_host={h}"));
        }
        parts.push(format!("lt={token}&autoconnect=1"));
        format!("{origin}/#/terminal?{}", parts.join("&"))
    } else {
        format!("{origin}/#/jobs/run?template={}&lt={token}", tpl.unwrap_or_default())
    };
    util::ok(200, &json!({"token": token, "url": url, "expires_in": 600}))
}

// ------------------------------------------------------------------ GET /auth/my-access

fn ids_of(arr: &Option<Value>, scalar: &Option<String>) -> Vec<String> {
    let mut out = util::str_list(arr);
    if let Some(sc) = scalar.as_ref().filter(|v| !v.is_empty()) {
        if !out.contains(sc) {
            out.push(sc.clone());
        }
    }
    out
}

async fn my_access(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let groups: Vec<(String, String)> = sqlx::query_as(
        "SELECT g.id, g.name FROM za_user_groups g JOIN za_user_group_members m ON m.group_id = g.id WHERE m.user_id = $1",
    )
    .bind(&uid)
    .fetch_all(&s.db)
    .await?;
    let rows = sqlx::query(
        "SELECT id, name, user_id, user_group_id, host_id, host_group_id, user_ids, user_group_ids, host_ids, host_group_ids, host_tag_selectors, actions, date_start, date_expired, enabled, status FROM za_authorizations",
    )
    .fetch_all(&s.db)
    .await?;
    let now = chrono::Utc::now();
    let mut out: Vec<(bool, String, Value)> = Vec::new();
    for a in rows {
        let enabled: bool = a.try_get("enabled")?;
        let status: String = a.try_get("status")?;
        let status = if status.is_empty() { (if enabled { "active" } else { "" }).to_string() } else { status };
        if status != "active" && status != "pending_approval" {
            continue;
        }
        if status == "active" && !enabled {
            continue;
        }
        let expired: Option<chrono::DateTime<chrono::Utc>> = a.try_get("date_expired")?;
        if expired.is_some_and(|e| e < now) {
            continue;
        }
        let user_ids: Option<Value> = a.try_get("user_ids")?;
        let user_id: Option<String> = a.try_get("user_id")?;
        let group_ids: Option<Value> = a.try_get("user_group_ids")?;
        let group_id: Option<String> = a.try_get("user_group_id")?;
        let direct = ids_of(&user_ids, &user_id).contains(&uid);
        let via: Vec<&(String, String)> = ids_of(&group_ids, &group_id)
            .iter()
            .filter_map(|gid| groups.iter().find(|g| &g.0 == gid))
            .collect();
        if !direct && via.is_empty() {
            continue;
        }
        let host_ids: Option<Value> = a.try_get("host_ids")?;
        let host_id: Option<String> = a.try_get("host_id")?;
        let hg_ids: Option<Value> = a.try_get("host_group_ids")?;
        let hg_id: Option<String> = a.try_get("host_group_id")?;
        let sel: Option<Value> = a.try_get("host_tag_selectors")?;
        let actions: Option<Value> = a.try_get("actions")?;
        let start: Option<chrono::DateTime<chrono::Utc>> = a.try_get("date_start")?;
        let name: String = a.try_get("name")?;
        let mut gnames: Vec<String> = via.iter().map(|g| g.1.clone()).collect();
        gnames.sort();
        out.push((
            !direct,
            name.to_lowercase(),
            json!({
                "id": a.try_get::<String, _>("id")?, "name": name,
                "actions": util::str_list(&actions),
                "host_ids": ids_of(&host_ids, &host_id),
                "host_group_ids": ids_of(&hg_ids, &hg_id),
                "host_tag_selectors": util::str_list(&sel),
                "date_start": util::isoformat_opt(start),
                "date_expired": util::isoformat_opt(expired),
                "status": status,
                "via": if direct { "direct" } else { "group" },
                "groups": gnames,
            }),
        ));
    }
    out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let items: Vec<Value> = out.into_iter().map(|x| x.2).collect();
    util::ok(200, &json!({"items": items}))
}

#[allow(dead_code)]
fn _b(_: Body_) {}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    #[test]
    fn totp_match_reports_the_step_inside_the_window_only() {
        let t = 59_000_000;
        for d in -1..=1 {
            let code = totp_at(SECRET, t + d).unwrap();
            assert_eq!(totp_match(SECRET, &code, t).unwrap(), Some(t + d));
        }
        for d in [-2, 2, 40] {
            let code = totp_at(SECRET, t + d).unwrap();
            // a far step can collide with a near one only by chance (1e-6): pick a clear one
            if (-1..=1).all(|n| totp_at(SECRET, t + n).unwrap() != code) {
                assert_eq!(totp_match(SECRET, &code, t).unwrap(), None);
            }
        }
        assert_eq!(totp_match(SECRET, "", t).unwrap(), None);
        assert_eq!(totp_match(SECRET, "abcdef", t).unwrap(), None);
    }

    #[test]
    fn totp_match_normalises_fullwidth_digits_like_pyotp() {
        let t = 59_000_000;
        let code = totp_at(SECRET, t).unwrap();
        let wide: String = code.chars().map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap()).collect();
        assert_eq!(totp_match(SECRET, &wide, t).unwrap(), Some(t));
    }

    #[test]
    fn totp_rfc6238_vector() {
        // RFC 6238 appendix B, SHA-1, T=59s => counter 1, 8 digits 94287082 => 6 digits 287082
        let secret = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, b"12345678901234567890");
        assert_eq!(totp_at(&secret, 1).unwrap(), "287082");
    }

    #[test]
    fn totp_guard_keys_match_python() {
        assert_eq!(totp_fail_key("u1"), "totp_fail:u1");
        assert_eq!(totp_lock_key("u1"), "totp_lock:u1");
        assert_eq!(totp_used_key("u1", 58_000_001), "totp_used:u1:58000001");
        assert_eq!(totp_locked_detail(899), "too many failed attempts; try again in 899s");
        assert!(TOTP_USED_TTL >= 90);
    }

    /// Admin Unlock clears the lock and the counter, never the spent steps (replay protection).
    #[test]
    fn totp_admin_clear_keeps_spent_steps() {
        let src = include_str!("r_auth.rs");
        let f = src.split("async fn totp_admin_clear(").nth(1).unwrap().split("\n}\n").next().unwrap();
        assert!(f.contains("totp_fail_key(user_id)") && f.contains("totp_lock_key(user_id)"));
        assert!(!f.contains("totp_used_key") && !f.contains("SCAN"));
        let users = include_str!("r_users.rs");
        let body = users.split("async fn unlock_login_lockout").nth(1).unwrap().split("\n}\n").next().unwrap();
        assert!(body.contains("lockout::clear_username(") && body.contains("r_auth::totp_admin_clear("));
        // never the caller's own TOTP lock; a superadmin's only by a superadmin, refused before
        // anything (login lockout rows included) is cleared
        let at = |n: &str| body.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(at("a.id.as_deref() != Some(uid.as_str())") < at("guard_superadmin_target(is_super, real.role())?"));
        assert!(at("guard_superadmin_target(is_super, real.role())?") < at("lockout::clear_username("));
        assert!(at("lockout::clear_username(") < at("for uid in &others {\n        crate::r_auth::totp_admin_clear("));
        assert_eq!(body.matches("totp_admin_clear(").count(), 1);
        assert!(body.find("totp_admin_clear(").unwrap() < body.find("\"user.login_unlock\"").unwrap());
    }

    /// /auth/link-token loads the caller through require_user (unknown => 404, disabled => 403)
    /// before any token is signed.
    #[test]
    fn link_token_refuses_unknown_and_disabled_callers() {
        let src = include_str!("r_auth.rs");
        let body = src.split("async fn link_token(").nth(1).unwrap().split("\n}\n").next().unwrap();
        assert!(body.find("require_user(&s, &r).await?").unwrap() < body.find("util::jwt_hs256(").unwrap());
    }

    /// The lock check, the count and the lock are one script (one Redis step), and the source
    /// has no check-then-record pair left; a deactivated caller is refused where it is loaded.
    #[test]
    fn totp_attempt_is_reserved_atomically_and_require_user_refuses_disabled() {
        let lua = TOTP_RESERVE_LUA;
        let at = |n: &str| lua.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(at("redis.call('TTL', KEYS[2])") < at("redis.call('INCR', KEYS[1])"));
        assert!(at("redis.call('INCR', KEYS[1])") < at("redis.call('SET', KEYS[2], '1', 'EX', ARGV[2])"));
        assert!(lua.contains("redis.call('EXPIRE', KEYS[1], ARGV[3])"));
        let src = include_str!("r_auth.rs");
        let body = |name: &str| {
            let a = src.find(&format!("async fn {name}(")).unwrap();
            &src[a..a + src[a..].find("\n}\n").unwrap()]
        };
        let v = body("verify_totp_for");
        assert!(v.find("totp_reserve_attempt(").unwrap() < v.find("totp_match(").unwrap());
        assert!(!v.contains(".ttl(") && !src.contains(concat!("totp_record", "_failure")));
        let r = body("require_user");
        assert!(r.find("refuse_disabled(s, &u, &client_ip(r))").unwrap() < r.find("Ok(u)").unwrap());
        for h in ["change_password", "mfa_status", "mfa_setup", "mfa_setup_email", "mfa_enable", "mfa_disable_request_code",
                  "mfa_disable", "mfa_verify_login", "mfa_resend", "mfa_reveal_request_code", "mfa_verify",
                  "elevate_request_code", "elevate_verify", "setup_complete"] {
            let b = body(h);
            let first = b.find("require_user(&s, &r)").unwrap_or_else(|| panic!("{h}"));
            for later in ["verify_totp_for(", "consume_otp(", "issue_otp(", "sessions::elevate(", "clean_session("] {
                assert!(b.find(later).map_or(true, |p| first < p), "{h}: {later}");
            }
        }
    }

    #[test]
    fn every_minted_session_goes_through_the_post_write_is_active_check() {
        let src = include_str!("r_auth.rs");
        let src = &src[..src.find("#[cfg(test)]").unwrap()];
        // create_session is called twice (login mint, clean re-mint) and both results pass through
        // minted_or_refused: a refused mint is 403 + audit row, never a token
        assert_eq!(src.matches("sessions::create_session(").count(), 2);
        assert_eq!(src.matches("let token = minted_or_refused(s, user, ip, token).await?;").count(), 2);
        let m = &src[src.find("async fn minted_or_refused(").unwrap()..];
        let m = &m[..m.find("\n}\n").unwrap()];
        assert!(m.contains("\"login_denied_disabled\"") && m.contains("fapi::http(403, \"account is disabled\")"));
    }
}
