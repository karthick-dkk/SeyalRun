//! app/api/vault_admin.py: sealed-vault control (loopback only) and the field API for identity-service.

use crate::audit::{self, Entry};
use crate::deps::{self, hdr};
use crate::fapi::{body_loc, check_int, check_bounds, check_str_len, http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res, VErr};
use crate::pyval::py_repr;
use crate::state::{AppState, SERVICE};
use crate::vault::{Meta, VErr as VaultErr};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use sr_vaultkeys::{VaultError, ENV_PROVIDER, IDENTITY_FIELD, SEALED_PROVIDER, TRANSIT_PROVIDER};
use subtle::ConstantTimeEq;

const FIELD_AUDIENCE: &str = "inventory-service/vault-field";

/// `load_vault_meta`: read the stored key check value into the in-memory vault.
pub async fn load_vault_meta(s: &AppState, c: &mut PgConnection) -> Res<Option<Meta>> {
    let r = sqlx::query("SELECT provider, key_check, threshold, shares FROM za_vault_meta WHERE provider = $1")
        .bind(SEALED_PROVIDER)
        .fetch_optional(&mut *c)
        .await?;
    let meta = match r {
        Some(r) => Some(Meta { provider: r.try_get("provider")?, key_check: r.try_get("key_check")?, threshold: r.try_get("threshold")?, shares: r.try_get("shares")? }),
        None => None,
    };
    let mut v = s.vault.sealed.lock().unwrap_or_else(|e| e.into_inner());
    match &meta {
        Some(m) => v.configure(&m.key_check, m.threshold as i64),
        None => v.forget(),
    }
    Ok(meta)
}

/// Loopback peer AND the local token (404 otherwise: the routes do not exist for anyone else).
fn require_loopback(c: &Ctx) -> Res<()> {
    let host = c.peer.clone().unwrap_or_default();
    if host != "127.0.0.1" && host != "::1" {
        return http(404, "Not Found");
    }
    let tok = hdr(c, "x-vault-local-token").unwrap_or_default();
    if !tok.is_ascii() {
        return Err(Fail::Unhandled); // compare_digest raises TypeError on non-ASCII text
    }
    if !bool::from(tok.as_bytes().ct_eq(c.s.local_token.as_bytes())) {
        return http(404, "Not Found");
    }
    Ok(())
}

async fn audit_vault(s: &AppState, action: &str, result: &str, details: Option<Value>) {
    let _ = audit::log_action(
        s,
        Entry {
            user_id: None,
            username: "host-console",
            action,
            resource_type: "vault",
            resource_id: SEALED_PROVIDER,
            details,
            ip_address: "127.0.0.1",
            result: Some(result),
            ..Default::default()
        },
    )
    .await;
}

async fn status_answer(c: &Ctx) -> Res<Response> {
    let mut conn = c.s.db.acquire().await?;
    let meta = load_vault_meta(&c.s, &mut conn).await?;
    drop(conn);
    Ok(json_response(200, &c.s.vault.status(meta.as_ref()).await))
}

pub async fn local_status(c: &Ctx) -> Res<Response> {
    require_loopback(c)?;
    status_answer(c).await
}

pub async fn service_status(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    status_answer(c).await
}

fn obj<'a>(b: &'a Body_) -> Res<&'a serde_json::Map<String, Value>> {
    if let Some(e) = model_input_error(b) {
        return Err(Fail::Validation(vec![e]));
    }
    match b {
        Body_::Json(Value::Object(o)) => Ok(o),
        _ => Err(Fail::Unhandled),
    }
}

/// A required `str` with `min_length` / `max_length` (collected into the one 422).
fn req_str(f: &mut Fields, name: &str, min: usize, max: usize) -> Option<String> {
    f.req_str(name, Some(min), Some(max))
}

pub async fn init(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    require_loopback(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let shares = f.def_int_bounded("shares", 5, 2, 16);
    let threshold = f.def_int_bounded("threshold", 3, 2, 16);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (shares, threshold) = (shares.ok_or(Fail::Unhandled)?, threshold.ok_or(Fail::Unhandled)?);
    if threshold > shares {
        return http(400, "threshold cannot be larger than the number of shares");
    }
    let mut tx = c.s.db.begin().await?;
    let exists = sqlx::query("SELECT provider FROM za_vault_meta WHERE provider = $1").bind(SEALED_PROVIDER).fetch_optional(&mut *tx).await?;
    if exists.is_some() {
        return http(409, "the vault is already initialised");
    }
    let (texts, kcv) = sr_vaultkeys::new_master_key(shares as usize, threshold as usize).map_err(|_| Fail::Unhandled)?;
    sqlx::query("INSERT INTO za_vault_meta (provider, key_check, threshold, shares) VALUES ($1,$2,$3,$4)")
        .bind(SEALED_PROVIDER)
        .bind(&kcv)
        .bind(threshold as i32)
        .bind(shares as i32)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let state = {
        let mut v = c.s.vault.sealed.lock().unwrap_or_else(|e| e.into_inner());
        v.configure(&kcv, threshold as i64);
        v.state()
    };
    audit_vault(&c.s, "vault.init", "success", Some(json!({"shares": shares as i64, "threshold": threshold as i64}))).await;
    Ok(json_response(200, &json!({"shares": texts, "threshold": threshold as i64, "state": state})))
}

pub async fn unseal(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    require_loopback(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let share = req_str(&mut f, "share", 1, 400);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let share = share.ok_or(Fail::Unhandled)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(meta) = load_vault_meta(&c.s, &mut conn).await? else { return http(409, "the vault has not been initialised") };
    drop(conn);
    let (was_sealed, outcome) = {
        let mut v = c.s.vault.sealed.lock().unwrap_or_else(|e| e.into_inner());
        let was = v.sealed();
        (was, v.submit_share(&share))
    };
    match outcome {
        Err(VaultError::ShareRejected(m)) => {
            audit_vault(&c.s, "vault.unseal", "failure", Some(json!({"reason": "share_rejected"}))).await;
            return http(400, m);
        }
        Err(VaultError::KeyCheckFailed(_)) => {
            audit_vault(&c.s, "vault.unseal", "failure", Some(json!({"reason": "key_check_failed"}))).await;
            return http(403, "These shares do not open this vault.");
        }
        Err(_) => return Err(Fail::Unhandled),
        Ok(opened) => {
            if opened && was_sealed {
                tracing::warn!(target: "app.api.vault_admin", "vault unsealed from the host console");
                audit_vault(&c.s, "vault.unseal", "success", None).await;
            }
        }
    }
    Ok(json_response(200, &c.s.vault.status(Some(&meta)).await))
}

pub async fn seal(c: &Ctx) -> Res<Response> {
    require_loopback(c)?;
    let mut conn = c.s.db.acquire().await?;
    let meta = load_vault_meta(&c.s, &mut conn).await?;
    drop(conn);
    let was_open = {
        let mut v = c.s.vault.sealed.lock().unwrap_or_else(|e| e.into_inner());
        let open = !v.sealed();
        v.seal();
        open
    };
    if was_open {
        tracing::warn!(target: "app.api.vault_admin", "vault sealed from the host console");
        audit_vault(&c.s, "vault.seal", "success", None).await;
    }
    Ok(json_response(200, &c.s.vault.status(meta.as_ref()).await))
}

pub async fn rewrap(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    require_loopback(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let wrapped = req_str(&mut f, "wrapped_dek", 1, 8192);
    let to = req_str(&mut f, "to", 1, 40);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (wrapped, to) = (wrapped.ok_or(Fail::Unhandled)?, to.ok_or(Fail::Unhandled)?);
    if ![ENV_PROVIDER, SEALED_PROVIDER, TRANSIT_PROVIDER].contains(&to.as_str()) {
        return http(400, format!("no key provider named {}", py_repr(&json!(to))));
    }
    let dek = match c.s.vault.unwrap_any(&wrapped).await {
        Ok(d) => d,
        Err(e @ (VaultErr::Sealed(_) | VaultErr::Unavailable(_))) => return Err(e.into()),
        Err(_) => return http(422, "wrapped key does not open"),
    };
    let out = c.s.vault.wrap_with(&to, &dek).await.map_err(Fail::from)?;
    Ok(json_response(200, &json!({"wrapped_dek": out})))
}

pub async fn check(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    require_loopback(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let ciphertext = req_str(&mut f, "ciphertext", 1, 1_000_000);
    let wrapped = req_str(&mut f, "wrapped_dek", 1, 8192);
    let purpose = f.opt_str_len("purpose", None, Some(40));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (ct, w, p) = (ciphertext.ok_or(Fail::Unhandled)?, wrapped.ok_or(Fail::Unhandled)?, purpose.ok_or(Fail::Unhandled)?);
    match c.s.vault.decrypt_envelope(&ct, &w, p.as_deref()).await {
        Ok(_) => Ok(json_response(200, &json!({"ok": true}))),
        Err(VaultErr::Decrypt(_)) => Ok(json_response(200, &json!({"ok": false}))),
        Err(e) => Err(e.into()),
    }
}

/// `require_field_caller`: the service token's issuer, plus a field token signed with VAULT_FIELD_SECRET.
fn require_field_caller(c: &Ctx) -> Res<()> {
    let claims = deps::service_token_claims(c)?;
    let issuer = claims.get("iss").map_or_else(|| "unknown".to_string(), crate::pyval::py_str);
    let secret = &c.s.cfg.vault_field_secret;
    if secret.is_empty() {
        return http(503, "vault field API is off: VAULT_FIELD_SECRET is not set");
    }
    let deny = || http(403, "not allowed to use the vault field API");
    let tok = match hdr(c, "x-vault-field-token") {
        Some(t) if !t.is_empty() => t,
        _ => return deny(),
    };
    let v = match sr_servicetoken::verify(&tok, FIELD_AUDIENCE, secret) {
        Ok(v) => v,
        Err(_) => return deny(),
    };
    if issuer != "identity-service" || v.iss != issuer {
        return deny();
    }
    let _ = SERVICE;
    Ok(())
}

pub async fn seal_field(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    require_field_caller(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let plaintext = req_str(&mut f, "plaintext", 1, 8192);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (ct, dek) = c.s.vault.encrypt_envelope(&plaintext.ok_or(Fail::Unhandled)?, Some(IDENTITY_FIELD)).await.map_err(Fail::from)?;
    Ok(json_response(200, &json!({"ciphertext": ct, "wrapped_dek": dek})))
}

pub async fn open_field(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    require_field_caller(c)?;
    let o = obj(&body)?;
    let mut f = Fields::new(o);
    let ct = req_str(&mut f, "ciphertext", 1, 65536);
    let w = req_str(&mut f, "wrapped_dek", 1, 8192);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    match c.s.vault.decrypt_envelope(&ct.ok_or(Fail::Unhandled)?, &w.ok_or(Fail::Unhandled)?, Some(IDENTITY_FIELD)).await {
        Ok(p) => Ok(json_response(200, &json!({"plaintext": p}))),
        Err(VaultErr::Decrypt(_)) => http(422, "secret does not open under the vault key"),
        Err(e) => Err(e.into()),
    }
}

#[allow(dead_code)]
fn _keep(_: VErr) {
    let _ = (body_loc, check_int, check_bounds, check_str_len);
}
