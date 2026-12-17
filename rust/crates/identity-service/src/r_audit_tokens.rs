//! api/tokens.py (personal access tokens) and api/audit.py (audit log list + chain verify).

use crate::{
    audit, authdeps, fapi, pyval, security, util,
    x_internal as x,
    HResult, Req, Router, S,
};
use chrono::{DateTime, Utc};
use fapi::{Fail, Fields, VErr};
use serde_json::{json, Value};
use sqlx::Row;

pub fn register_tokens(r: &mut Router) {
    r.get("/api/v1/api-tokens", list_tokens);
    r.get("/api/v1/api-tokens/scopes", list_scopes);
    r.post("/api/v1/api-tokens", create_token);
    r.delete("/api/v1/api-tokens/{token_id}", revoke_token);
}

pub fn register_audit(r: &mut Router) {
    r.get("/api/v1/audit/logs", list_logs);
    r.get("/api/v1/audit/verify", verify);
}

fn token_out(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    let scopes: Option<Value> = r.try_get("scopes")?;
    Ok(json!({
        "id": r.try_get::<String, _>("id")?, "name": r.try_get::<String, _>("name")?,
        "token_prefix": r.try_get::<String, _>("token_prefix")?, "scopes": util::str_list(&scopes),
        "expires_at": util::iso_z_opt(r.try_get("expires_at")?),
        "last_used_at": util::iso_z_opt(r.try_get("last_used_at")?),
        "created_at": util::iso_z_opt(r.try_get("created_at")?),
        "revoked_at": util::iso_z_opt(r.try_get("revoked_at")?),
    }))
}

/// `non_expiring` goes last, where pydantic puts a computed field (after `token` on create).
fn with_non_expiring(mut out: Value) -> Value {
    out["non_expiring"] = json!(out["expires_at"].is_null());
    out
}

const TOK_COLS: &str = "id, name, token_prefix, scopes, expires_at, last_used_at, created_at, revoked_at";

async fn list_tokens(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let rows = sqlx::query(&format!("SELECT {TOK_COLS} FROM za_api_tokens WHERE user_id = $1"))
        .bind(&uid)
        .fetch_all(&s.db)
        .await?;
    let mut out = vec![];
    for r in &rows {
        out.push(with_non_expiring(token_out(r)?));
    }
    util::ok(200, &Value::Array(out))
}

async fn list_scopes(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::current_user_id(&r)?;
    let cat: Vec<Value> = sr_apiscopes::SCOPE_CATALOG
        .iter()
        .map(|(scope, label, kind)| json!({"scope": scope, "label": label, "kind": kind}))
        .collect();
    util::ok(200, &json!({"catalog": cat}))
}

async fn create_token(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let actor = r.header("x-user-name");
    let mut f = Fields::new(fapi::body_object(&body)?);
    let name = f.req_str("name", None, None);
    let scopes = f.list_str("scopes", false);
    let mut expires: Option<DateTime<Utc>> = None;
    match f.obj.get("expires_at") {
        None | Some(Value::Null) => {}
        Some(v) => match x::check_datetime(v, vec![json!("body"), json!("expires_at")]) {
            Ok(d) => expires = Some(d),
            Err(e) => f.errs.push(e),
        },
    }
    let _: &Vec<VErr> = &f.errs;
    f.done()?;
    let (name, scopes) = (name.unwrap(), scopes.unwrap());
    if scopes.is_empty() {
        return fapi::http(
            400,
            "a token needs at least one scope \u{2014} pick from the agent scope catalog (GET /api-tokens/scopes)",
        );
    }
    let mut bad = sr_apiscopes::validate_agent_scopes(&scopes);
    if !bad.is_empty() {
        bad.sort();
        let rep = bad.iter().map(|b| pyval::py_repr(&Value::String(b.clone()))).collect::<Vec<_>>().join(", ");
        return fapi::http(
            400,
            format!("scopes not grantable to a token: [{rep}] \u{2014} pick from the agent scope catalog (GET /api-tokens/scopes)"),
        );
    }
    // A token does not live for ever (review L-2): no expiry given means the maximum, and a
    // later one is refused.
    let max_days = s.cfg.pat_max_lifetime_days;
    if max_days > 0 {
        let latest = Utc::now() + chrono::Duration::days(max_days);
        match expires {
            None => expires = Some(latest),
            Some(e) if e > latest => {
                return fapi::http(
                    400,
                    format!("a token may live at most {max_days} days \u{2014} pick an earlier expires_at, or leave it out for the maximum"),
                );
            }
            Some(_) => {}
        }
    }
    let raw = security::generate_pat();
    let hash = security::hash_pat(&s, &raw).await;
    let id = util::new_id();
    let row = sqlx::query(&format!(
        "INSERT INTO za_api_tokens (id, user_id, name, token_hash, token_prefix, scopes, expires_at, created_at) \
         VALUES ($1,$2,$3,$4,$5,$6::text::json,$7,now()) RETURNING {TOK_COLS}"
    ))
    .bind(&id)
    .bind(&uid)
    .bind(&name)
    .bind(&hash)
    .bind(security::pat_prefix(&raw))
    .bind(util::json_text(&json!(scopes)))
    .bind(expires)
    .fetch_one(&s.db)
    .await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&uid),
            username: actor.as_deref().unwrap_or(""),
            action: "api_token.create",
            resource_type: "api_token",
            resource_id: &id,
            details: Some(json!({"name": name, "scopes": scopes})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    let mut out = token_out(&row)?;
    out["token"] = json!(raw);
    util::ok(201, &with_non_expiring(out))
}

async fn revoke_token(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = authdeps::current_user_id(&r)?;
    let actor = r.header("x-user-name");
    let tid = r.param(0).to_string();
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM za_api_tokens WHERE id = $1 AND user_id = $2")
        .bind(&tid)
        .bind(&uid)
        .fetch_optional(&s.db)
        .await?;
    if found.is_none() {
        return fapi::http(404, "token not found");
    }
    sqlx::query("UPDATE za_api_tokens SET revoked_at = $2 WHERE id = $1")
        .bind(&tid)
        .bind(Utc::now())
        .execute(&s.db)
        .await?;
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: Some(&uid),
            username: actor.as_deref().unwrap_or(""),
            action: "api_token.revoke",
            resource_type: "api_token",
            resource_id: &tid,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    Ok(util::no_content())
}

// ------------------------------------------------------------------ audit

async fn list_logs(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let mut errs = vec![];
    let loc = |n: &str| vec![json!("query"), json!(n)];
    let mut limit = 100i64;
    if let Some(v) = r.q("limit") {
        match fapi::check_int_query(v, "limit")
            .and_then(|n| fapi::check_bounds(n, None, Some(1000), loc("limit"), json!(v)).map(|_| n))
        {
            Ok(n) => limit = n as i64,
            Err(e) => errs.push(e),
        }
    }
    let mut offset = 0i64;
    if let Some(v) = r.q("offset") {
        match fapi::check_int_query(v, "offset")
            .and_then(|n| fapi::check_bounds(n, Some(0), None, loc("offset"), json!(v)).map(|_| n))
        {
            Ok(n) => offset = n as i64,
            Err(e) => errs.push(e),
        }
    }
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let mut sql = String::from(
        "SELECT id, user_id, username, action, resource_type, resource_id, details, ip_address, created_at, result, session_id, seq FROM za_audit_logs WHERE true",
    );
    let mut binds: Vec<String> = vec![];
    if let Some(src) = r.q("source") {
        if src != "mcp" {
            return fapi::http(422, format!("unknown source {}; one of: mcp", pyval::py_repr(&Value::String(src.to_string()))));
        }
        binds.push("mcp.".into());
        sql.push_str(&format!(" AND (action LIKE ${0} || '%')", binds.len()));
    }
    // `action` is one prefix or several separated by commas (any of them); empty parts are skipped.
    let prefixes: Vec<&str> = r.q("action").unwrap_or("").split(',').filter(|a| !a.is_empty()).collect();
    if !prefixes.is_empty() {
        let mut any = vec![];
        for a in prefixes {
            binds.push(a.to_string());
            any.push(format!("action LIKE ${0} || '%'", binds.len()));
        }
        sql.push_str(&format!(" AND ({})", any.join(" OR ")));
    }
    if let Some(a) = r.q("result").filter(|a| !a.is_empty()) {
        binds.push(a.to_string());
        sql.push_str(&format!(" AND result = ${}", binds.len()));
    }
    sql.push_str(&format!(" ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}"));
    let mut q = sqlx::query(&sql);
    for b in &binds {
        q = q.bind(b);
    }
    let rows = q.fetch_all(&s.db).await?;
    let mut out = vec![];
    for r in rows {
        let d: Option<Value> = r.try_get("details")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?, "user_id": r.try_get::<Option<String>, _>("user_id")?,
            "username": r.try_get::<String, _>("username")?, "action": r.try_get::<String, _>("action")?,
            "resource_type": r.try_get::<String, _>("resource_type")?,
            "resource_id": r.try_get::<String, _>("resource_id")?,
            "details": d.unwrap_or_else(|| json!({})),
            "ip_address": r.try_get::<String, _>("ip_address")?,
            "created_at": util::iso_z_opt(r.try_get("created_at")?),
            "result": r.try_get::<Option<String>, _>("result")?,
            "session_id": r.try_get::<Option<String>, _>("session_id")?,
            "seq": r.try_get::<Option<i64>, _>("seq")?,
        }));
    }
    util::ok(200, &Value::Array(out))
}

async fn verify(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::require_admin(&r)?;
    let rows = sqlx::query(
        "SELECT seq, prev_hash, entry_hash, user_id, username, action, resource_type, resource_id, details, ip_address, created_at, session_id, result \
         FROM za_audit_logs WHERE seq IS NOT NULL ORDER BY seq ASC",
    )
    .fetch_all(&s.db)
    .await?;
    let mut chain = Vec::with_capacity(rows.len());
    for r in &rows {
        let uid: Option<String> = r.try_get("user_id")?;
        let username: String = r.try_get("username")?;
        let action: String = r.try_get("action")?;
        let rt: String = r.try_get("resource_type")?;
        let rid: String = r.try_get("resource_id")?;
        let ip: String = r.try_get("ip_address")?;
        let sid: Option<String> = r.try_get("session_id")?;
        let res: Option<String> = r.try_get("result")?;
        let details: Option<Value> = r.try_get("details")?;
        let created: DateTime<Utc> = r.try_get("created_at")?;
        let payload = audit::audit_payload(
            &audit::Entry {
                user_id: uid.as_deref(),
                username: &username,
                action: &action,
                resource_type: &rt,
                resource_id: &rid,
                details,
                ip_address: &ip,
                session_id: sid.as_deref(),
                result: res.as_deref(),
            },
            created,
        );
        chain.push(json!({
            "seq": r.try_get::<Option<i64>, _>("seq")?,
            "prev_hash": r.try_get::<Option<String>, _>("prev_hash")?,
            "entry_hash": r.try_get::<Option<String>, _>("entry_hash")?,
            "payload": payload,
        }));
    }
    match sr_audithash::verify_chain(&chain) {
        Ok(v) => util::ok(200, &v),
        Err(_) => Err(Fail::Unhandled),
    }
}
