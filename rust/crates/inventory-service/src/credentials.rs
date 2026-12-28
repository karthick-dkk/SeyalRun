//! app/api/credentials.py: credential templates, credentials, reveal and the internal secret routes.

use crate::deps::{self, hdr};
use crate::fapi::{body_loc, check_dict, check_str_len, http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res, VErr};
use crate::models::{new_id, Cred, Tmpl};
use crate::pyjwt;
use crate::pyval::{self, truthy};
use crate::util::{audit_ok, no_content, now, Actor};
use crate::vault::VErr as VaultErr;
use crate::{audit, Ctx};
use axum::response::Response;
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use std::time::Duration;

const SECRET_HISTORY_KEEP: i64 = 2;
const KINDS: [&str; 3] = ["password", "ssh_key", "vault_path"];

// ------------------------------------------------------------------ credential kinds

fn kind(secret_type: &str) -> Res<&'static str> {
    KINDS
        .iter()
        .copied()
        .find(|k| *k == secret_type)
        .map_or_else(|| http(400, format!("unknown secret_type '{secret_type}'")), Ok)
}

/// `CredentialKind.validate`: the refusal text, or Ok.
fn validate(kind: &str, secret: &Map<String, Value>) -> Result<(), String> {
    let (field, what) = match kind {
        "password" => ("password", "password"),
        "ssh_key" => ("private_key", "private_key"),
        _ => ("path", "path"),
    };
    if secret.get(field).is_some_and(truthy) {
        Ok(())
    } else {
        Err(format!("{kind} credential requires a non-empty '{what}'"))
    }
}

/// `CredentialKind.encode`: `json.dumps` of the kind's fields.
fn encode(kind: &str, secret: &Map<String, Value>) -> String {
    let mut m = Map::new();
    match kind {
        "password" => {
            m.insert("password".into(), secret["password"].clone());
        }
        "ssh_key" => {
            m.insert("private_key".into(), secret["private_key"].clone());
            m.insert("passphrase".into(), secret.get("passphrase").cloned().unwrap_or_else(|| json!("")));
        }
        _ => {
            m.insert("path".into(), secret["path"].clone());
        }
    }
    pyval::dumps_db(&Value::Object(m))
}

/// `CredentialKind.decode`: `json.loads`; a stored document that is not an object fails the response model.
fn decode(text: &str) -> Res<Map<String, Value>> {
    match pyval::loads(text.as_bytes()) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(Fail::Unhandled),
    }
}

/// zxcvbn 0-4 for password credentials, None for everything else.
pub fn strength(secret_type: &str, secret: &Map<String, Value>) -> Option<i32> {
    if secret_type != "password" {
        return None;
    }
    let pwd = secret.get("password").filter(|v| truthy(v))?;
    let Value::String(p) = pwd else { return None };
    let e = zxcvbn::zxcvbn(p, &[]);
    Some(u8::from(e.score()) as i32)
}

fn dec_fail(e: VaultErr, code: u16) -> Fail {
    match e {
        VaultErr::Decrypt(m) => Fail::Http(code, m),
        other => other.into(),
    }
}

async fn decrypt_cred(c: &Ctx, cred: &Cred, code: u16) -> Res<String> {
    let r = match cred.wrapped_dek.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => c.s.vault.decrypt_envelope(&cred.secret_ciphertext, d, None).await,
        None => c.s.vault.decrypt(&cred.secret_ciphertext),
    };
    r.map_err(|e| dec_fail(e, code))
}

async fn decrypt_tmpl(c: &Ctx, t: &Tmpl, code: u16) -> Res<String> {
    let ct = t.secret_ciphertext.clone().unwrap_or_default();
    let r = match t.wrapped_dek.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => c.s.vault.decrypt_envelope(&ct, d, None).await,
        None => c.s.vault.decrypt(&ct),
    };
    r.map_err(|e| dec_fail(e, code))
}

async fn one_cred(c: &mut PgConnection, id: &str) -> Res<Option<Cred>> {
    let r = sqlx::query(&format!("SELECT {} FROM za_credentials WHERE id = $1", Cred::COLS)).bind(id).fetch_optional(&mut *c).await?;
    Ok(match r {
        Some(r) => Some(Cred::from_row(&r)?),
        None => None,
    })
}

async fn one_tmpl(c: &mut PgConnection, id: &str) -> Res<Option<Tmpl>> {
    let r = sqlx::query(&format!("SELECT {} FROM za_credential_templates WHERE id = $1", Tmpl::COLS)).bind(id).fetch_optional(&mut *c).await?;
    Ok(match r {
        Some(r) => Some(Tmpl::from_row(&r)?),
        None => None,
    })
}

async fn cred_out(c: &mut PgConnection, cred: &Cred) -> Res<Value> {
    let hosts: Vec<String> = sqlx::query_scalar("SELECT host_id FROM za_credential_host_links WHERE credential_id = $1").bind(&cred.id).fetch_all(&mut *c).await?;
    cred.out(hosts)
}

fn secret_out(id: &str, username: &str, secret_type: &str, secret: Map<String, Value>, sudo: bool, push: bool) -> Value {
    json!({"id": id, "username": username, "secret_type": secret_type, "secret": Value::Object(secret), "is_sudo": sudo, "is_push_account": push})
}

// ------------------------------------------------------------------ bodies

struct TmplIn {
    name: String,
    secret_type: String,
    description: String,
    default_username: String,
    default_params: Map<String, Value>,
    push_enabled: bool,
    rotation_days: Option<i32>,
    secret: Map<String, Value>,
}

fn int4(n: i128) -> Res<i32> {
    i32::try_from(n).map_err(|_| Fail::Unhandled)
}

fn parse_tmpl(b: &Body_) -> Res<TmplIn> {
    if let Some(e) = model_input_error(b) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let name = f.req_str("name", None, None);
    let secret_type = f.def_str("secret_type", "password", None);
    let description = f.def_str("description", "", None);
    let default_username = f.def_str("default_username", "", None);
    let default_params = f.def_dict("default_params");
    let push_enabled = f.def_bool("push_enabled", false);
    let rotation_days = f.opt_int("rotation_days");
    let secret = f.def_dict("secret");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let rd = match rotation_days.flatten() {
        Some(n) => Some(n),
        None => None,
    };
    let g = || Fail::Unhandled;
    Ok(TmplIn {
        name: name.ok_or_else(g)?,
        secret_type: secret_type.ok_or_else(g)?,
        description: description.ok_or_else(g)?,
        default_username: default_username.ok_or_else(g)?,
        default_params: default_params.ok_or_else(g)?,
        push_enabled: push_enabled.ok_or_else(g)?,
        rotation_days: rd.map(int4).transpose().map_err(|_| Fail::Unhandled)?,
        secret: secret.ok_or_else(g)?,
    })
}

struct CredIn {
    name: String,
    template_id: Option<String>,
    username: String,
    secret_type: String,
    secret: Map<String, Value>,
    credential_scope: String,
    is_default: bool,
    is_sudo: bool,
    is_push_account: bool,
    host_ids: Vec<String>,
}

fn parse_cred(b: &Body_) -> Res<CredIn> {
    if let Some(e) = model_input_error(b) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = b else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let name = f.def_str("name", "", None);
    let template_id = f.opt_str("template_id");
    let username = f.req_str("username", None, None);
    let secret_type = f.def_str("secret_type", "password", None);
    let secret = f.def_dict("secret");
    let credential_scope = f.def_str("credential_scope", "host", None);
    let is_default = f.def_bool("is_default", false);
    let is_sudo = f.def_bool("is_sudo", false);
    let is_push_account = f.def_bool("is_push_account", false);
    let host_ids = f.def_list_str("host_ids");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let g = || Fail::Unhandled;
    Ok(CredIn {
        name: name.ok_or_else(g)?,
        template_id: template_id.ok_or_else(g)?,
        username: username.ok_or_else(g)?,
        secret_type: secret_type.ok_or_else(g)?,
        secret: secret.ok_or_else(g)?,
        credential_scope: credential_scope.ok_or_else(g)?,
        is_default: is_default.ok_or_else(g)?,
        is_sudo: is_sudo.ok_or_else(g)?,
        is_push_account: is_push_account.ok_or_else(g)?,
        host_ids: host_ids.ok_or_else(g)?,
    })
}

// ------------------------------------------------------------------ templates

pub async fn list_templates(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::current_user_id(c)?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_credential_templates", Tmpl::COLS)).fetch_all(&c.s.db).await?;
    let out: Vec<Value> = rows.iter().map(|r| Tmpl::from_row(r)?.out()).collect::<Res<_>>()?;
    Ok(json_response(200, &Value::Array(out)))
}

/// `_encrypt_template_secret` (and the credential equivalent): validate, encode, envelope-encrypt.
async fn seal_kind(c: &Ctx, secret_type: &str, secret: &Map<String, Value>) -> Res<(String, String)> {
    let k = kind(secret_type)?;
    if let Err(m) = validate(k, secret) {
        return http(400, m);
    }
    c.s.vault.encrypt_envelope(&encode(k, secret), None).await.map_err(Fail::from)
}

pub async fn create_template(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = parse_tmpl(&body)?;
    let mut tx = c.s.db.begin().await?;
    let clash = sqlx::query("SELECT id FROM za_credential_templates WHERE name = $1").bind(&p.name).fetch_optional(&mut *tx).await?;
    if clash.is_some() {
        let _ = audit::log_action(
            &c.s,
            audit::Entry {
                user_id: a.id.as_deref(),
                username: a.name_or_empty(),
                action: "credential_template.create",
                resource_type: "credential_template",
                resource_id: "",
                details: Some(json!({"name": p.name, "reason": "name already exists"})),
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await;
        return http(409, "template name already exists");
    }
    let sealed = if p.secret.is_empty() { None } else { Some(seal_kind(c, &p.secret_type, &p.secret).await?) };
    let id = new_id();
    sqlx::query(
        "INSERT INTO za_credential_templates (id, name, secret_type, description, default_username, default_params, push_enabled, rotation_days, secret_ciphertext, wrapped_dek) \
         VALUES ($1,$2,$3,$4,$5,$6::text::json,$7,$8,$9,$10)",
    )
    .bind(&id)
    .bind(&p.name)
    .bind(&p.secret_type)
    .bind(&p.description)
    .bind(&p.default_username)
    .bind(pyval::dumps_db(&Value::Object(p.default_params.clone())))
    .bind(p.push_enabled)
    .bind(p.rotation_days)
    .bind(sealed.as_ref().map(|s| s.0.clone()))
    .bind(sealed.as_ref().map(|s| s.1.clone()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let t = one_tmpl(&mut conn, &id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "credential_template.create", "credential_template", &t.id, Some(json!({"name": t.name, "secret_type": t.secret_type, "has_secret": t.has_secret()}))).await;
    Ok(json_response(201, &t.out()?))
}

pub async fn update_template(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = parse_tmpl(&body)?;
    let mut tx = c.s.db.begin().await?;
    let Some(t) = one_tmpl(&mut tx, id).await? else { return http(404, "template not found") };
    let sealed = if p.secret.is_empty() { None } else { Some(seal_kind(c, &p.secret_type, &p.secret).await?) };
    let params = Value::Object(p.default_params.clone());
    // an UPDATE only goes out when a column really changed, like the ORM's
    let changed = p.name != t.name
        || p.secret_type != t.secret_type
        || p.description != t.description
        || p.default_username != t.default_username
        || !crate::models::py_eq(&params, &t.default_params)
        || p.push_enabled != t.push_enabled
        || p.rotation_days != t.rotation_days
        || sealed.is_some();
    if changed {
        sqlx::query(
            "UPDATE za_credential_templates SET name=$1, secret_type=$2, description=$3, default_username=$4, \
             default_params=$5::text::json, push_enabled=$6, rotation_days=$7, \
             secret_ciphertext=COALESCE($8, secret_ciphertext), wrapped_dek=CASE WHEN $8::text IS NULL THEN wrapped_dek ELSE $9 END WHERE id=$10",
        )
        .bind(&p.name)
        .bind(&p.secret_type)
        .bind(&p.description)
        .bind(&p.default_username)
        .bind(pyval::dumps_db(&params))
        .bind(p.push_enabled)
        .bind(p.rotation_days)
        .bind(sealed.as_ref().map(|s| s.0.clone()))
        .bind(sealed.as_ref().map(|s| s.1.clone()))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let t = one_tmpl(&mut conn, id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "credential_template.update", "credential_template", &t.id, Some(json!({"name": t.name, "secret_replaced": !p.secret.is_empty()}))).await;
    Ok(json_response(200, &t.out()?))
}

/// The reveal token checks both reveal routes share (jwt, purpose, `cid`, subject).
fn check_reveal_token(c: &Ctx, subject_id: &str, what: &str, actor_id: &Option<String>) -> Res<()> {
    let tok = hdr(c, "x-reveal-token").unwrap_or_default();
    if tok.is_empty() {
        return http(401, "reveal token required");
    }
    let claims = pyjwt::decode(&tok, &c.s.cfg.jwt_secret, &[c.s.cfg.jwt_algorithm.as_str()], None)
        .or_else(|_| http(401, "invalid or expired reveal token"))?;
    if claims.get("purpose") != Some(&json!("credential_reveal")) {
        return http(401, "wrong token purpose");
    }
    if claims.get("cid") != Some(&json!(subject_id)) {
        return http(401, format!("reveal token not valid for this {what}"));
    }
    if let (Some(a), Some(sub)) = (actor_id.as_deref().filter(|s| !s.is_empty()), claims.get("sub").filter(|v| truthy(v))) {
        if sub != &json!(a) {
            return http(401, "reveal token issued for a different user");
        }
    }
    Ok(())
}

pub async fn reveal_template(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    check_reveal_token(c, id, "template", &a.id)?;
    let actor = a.id.clone().filter(|s| !s.is_empty());
    let Some(actor) = actor else { return http(401, "user identity required") };
    let mut conn = c.s.db.acquire().await?;
    let Some(t) = one_tmpl(&mut conn, id).await? else { return http(404, "template not found") };
    drop(conn);
    if !t.has_secret() {
        return http(404, "template has no stored secret");
    }
    let role = hdr(c, "x-user-role").unwrap_or_else(|| "user".into());
    let until = hdr(c, "x-elevated-until").unwrap_or_default();
    if !((role == "admin" || role == "superadmin") && sr_elevation::elevation_active(&until).map_err(|_| Fail::Unhandled)?) {
        let _ = audit::log_action(
            &c.s,
            audit::Entry {
                user_id: Some(&actor),
                username: a.name_or_empty(),
                action: "credential_template.viewed",
                resource_type: "credential_template",
                resource_id: id,
                details: Some(json!({"name": t.name, "reason": "elevation required"})),
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await;
        return http(403, "revealing a template secret requires an active elevation");
    }
    let k = kind(&t.secret_type)?;
    let _ = k;
    let secret = decode(&decrypt_tmpl(c, &t, 500).await?)?;
    audit::log_action(
        &c.s,
        audit::Entry {
            user_id: Some(&actor),
            username: a.name_or_empty(),
            action: "credential_template.viewed",
            resource_type: "credential_template",
            resource_id: &t.id,
            details: Some(json!({"event_type": "elevated_reveal", "name": t.name, "elevation_used": true})),
            result: Some("success"),
            critical: true,
            ..Default::default()
        },
    )
    .await
    .map_err(|_| Fail::Unhandled)?;
    Ok(json_response(200, &secret_out(&t.id, &t.default_username, &t.secret_type, secret, false, false)))
}

pub async fn delete_template(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let mut tx = c.s.db.begin().await?;
    let Some(t) = one_tmpl(&mut tx, id).await? else { return http(404, "template not found") };
    sqlx::query("DELETE FROM za_credential_templates WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    audit_ok(&c.s, &a, "credential_template.delete", "credential_template", id, Some(json!({"name": t.name, "had_secret": t.has_secret()}))).await;
    Ok(no_content())
}

// ------------------------------------------------------------------ credentials

pub async fn list_credentials(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::credential_list_reader(c)?;
    let host = c.query_last("host_id").filter(|h| !h.is_empty());
    let mut conn = c.s.db.acquire().await?;
    let cols = Cred::COLS.split(", ").map(|s| format!("za_credentials.{s}")).collect::<Vec<_>>().join(", ");
    let rows = match &host {
        Some(h) => sqlx::query(&format!(
            "SELECT {cols} FROM za_credentials JOIN za_credential_host_links ON za_credentials.id = za_credential_host_links.credential_id \
             WHERE za_credential_host_links.host_id = $1 ORDER BY za_credentials.is_default DESC"
        ))
        .bind(h)
        .fetch_all(&mut *conn)
        .await?,
        None => sqlx::query(&format!("SELECT {} FROM za_credentials ORDER BY is_default DESC", Cred::COLS)).fetch_all(&mut *conn).await?,
    };
    let mut out = vec![];
    for r in &rows {
        let cr = Cred::from_row(r)?;
        out.push(cred_out(&mut conn, &cr).await?);
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn create_credential(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = parse_cred(&body)?;
    let mut secret = p.secret.clone();
    let mut copied: Option<Tmpl> = None;
    if secret.is_empty() {
        if let Some(tid) = p.template_id.as_deref().filter(|t| !t.is_empty()) {
            let mut conn = c.s.db.acquire().await?;
            if let Some(t) = one_tmpl(&mut conn, tid).await? {
                if t.has_secret() {
                    if t.secret_type != p.secret_type {
                        return http(400, format!("template holds a {} secret, but this account is {}", t.secret_type, p.secret_type));
                    }
                    kind(&t.secret_type)?;
                    secret = decode(&decrypt_tmpl(c, &t, 409).await?)?;
                    copied = Some(t);
                }
            }
        }
    }
    let k = kind(&p.secret_type)?;
    if let Err(m) = validate(k, &secret) {
        return http(400, m);
    }
    if let Some(t) = &copied {
        audit::log_action(
            &c.s,
            audit::Entry {
                user_id: a.id.as_deref(),
                username: a.name_or_empty(),
                action: "credential.template_secret_used",
                resource_type: "credential_template",
                resource_id: &t.id,
                details: Some(json!({"template_name": t.name, "for_username": p.username})),
                result: Some("success"),
                critical: true,
                ..Default::default()
            },
        )
        .await
        .map_err(|_| Fail::Unhandled)?;
    }
    let (ct, dek) = c.s.vault.encrypt_envelope(&encode(k, &secret), None).await.map_err(Fail::from)?;
    let score = strength(&p.secret_type, &secret);
    let id = new_id();
    let mut tx = c.s.db.begin().await?;
    sqlx::query(
        "INSERT INTO za_credentials (id, name, template_id, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account, strength_score) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(&id)
    .bind(&p.name)
    .bind(&p.template_id)
    .bind(&p.username)
    .bind(&p.secret_type)
    .bind(&ct)
    .bind(&dek)
    .bind(&p.credential_scope)
    .bind(p.is_default)
    .bind(p.is_sudo)
    .bind(p.is_push_account)
    .bind(score)
    .execute(&mut *tx)
    .await?;
    for h in &p.host_ids {
        sqlx::query("INSERT INTO za_credential_host_links (credential_id, host_id) VALUES ($1,$2)").bind(&id).bind(h).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let cr = one_cred(&mut conn, &id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "credential.create", "credential", &cr.id, Some(json!({"name": cr.name, "secret_type": cr.secret_type, "username": cr.username}))).await;
    Ok(json_response(201, &cred_out(&mut conn, &cr).await?))
}

pub async fn update_credential(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let p = parse_cred(&body)?;
    let mut tx = c.s.db.begin().await?;
    let Some(cur) = one_cred(&mut tx, id).await? else { return http(404, "credential not found") };
    let mut sealed: Option<(String, String, Option<i32>)> = None;
    if !p.secret.is_empty() {
        let k = kind(&p.secret_type)?;
        if let Err(m) = validate(k, &p.secret) {
            return http(400, m);
        }
        let (ct, dek) = c.s.vault.encrypt_envelope(&encode(k, &p.secret), None).await.map_err(Fail::from)?;
        sealed = Some((ct, dek, strength(&p.secret_type, &p.secret)));
    }
    let changed = p.name != cur.name
        || p.template_id != cur.template_id
        || p.username != cur.username
        || p.secret_type != cur.secret_type
        || p.credential_scope != cur.credential_scope
        || p.is_default != cur.is_default
        || p.is_sudo != cur.is_sudo
        || p.is_push_account != cur.is_push_account
        || sealed.is_some();
    if changed {
        sqlx::query(
            "UPDATE za_credentials SET name=$1, template_id=$2, username=$3, secret_type=$4, credential_scope=$5, \
             is_default=$6, is_sudo=$7, is_push_account=$8, \
             secret_ciphertext=COALESCE($9, secret_ciphertext), wrapped_dek=CASE WHEN $9::text IS NULL THEN wrapped_dek ELSE $10 END, \
             strength_score=CASE WHEN $9::text IS NULL THEN strength_score ELSE $11 END, updated_at=now() WHERE id=$12",
        )
        .bind(&p.name)
        .bind(&p.template_id)
        .bind(&p.username)
        .bind(&p.secret_type)
        .bind(&p.credential_scope)
        .bind(p.is_default)
        .bind(p.is_sudo)
        .bind(p.is_push_account)
        .bind(sealed.as_ref().map(|s| s.0.clone()))
        .bind(sealed.as_ref().map(|s| s.1.clone()))
        .bind(sealed.as_ref().and_then(|s| s.2))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM za_credential_host_links WHERE credential_id = $1").bind(id).execute(&mut *tx).await?;
    for h in &p.host_ids {
        sqlx::query("INSERT INTO za_credential_host_links (credential_id, host_id) VALUES ($1,$2)").bind(id).bind(h).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let cr = one_cred(&mut conn, id).await?.ok_or(Fail::Unhandled)?;
    audit_ok(&c.s, &a, "credential.update", "credential", &cr.id, None).await;
    Ok(json_response(200, &cred_out(&mut conn, &cr).await?))
}

pub async fn delete_credential(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    let mut tx = c.s.db.begin().await?;
    if one_cred(&mut tx, id).await?.is_none() {
        return http(404, "credential not found");
    }
    sqlx::query("DELETE FROM za_credential_host_links WHERE credential_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM za_credentials WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    audit_ok(&c.s, &a, "credential.delete", "credential", id, None).await;
    Ok(no_content())
}

pub async fn list_weak(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut conn = c.s.db.acquire().await?;
    let rows = sqlx::query(&format!("SELECT {} FROM za_credentials WHERE strength_score IS NOT NULL AND strength_score < $1", Cred::COLS))
        .bind(c.s.cfg.weak_credential_threshold)
        .fetch_all(&mut *conn)
        .await?;
    let mut out = vec![];
    for r in &rows {
        let cr = Cred::from_row(r)?;
        out.push(cred_out(&mut conn, &cr).await?);
    }
    Ok(json_response(200, &Value::Array(out)))
}

pub async fn weak_count(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::credential_caller(c, &["automation-service"])?;
    let n: Vec<String> = sqlx::query_scalar("SELECT id FROM za_credentials WHERE strength_score IS NOT NULL AND strength_score < $1")
        .bind(c.s.cfg.weak_credential_threshold)
        .fetch_all(&c.s.db)
        .await?;
    Ok(json_response(200, &json!({"weak": n.len()})))
}

/// Python's `x in y` for a JSON document `y` (list, str, dict); anything else is a TypeError.
fn py_contains(y: &Value, x: &str) -> Res<bool> {
    match y {
        Value::Array(a) => Ok(a.iter().any(|e| e == &json!(x))),
        Value::String(s) => Ok(s.contains(x)),
        Value::Object(m) => Ok(m.contains_key(x)),
        _ => Err(Fail::Unhandled),
    }
}

/// `_credential_authorized_for_reveal`.
async fn authorized_for_reveal(c: &Ctx, credential_id: &str, actor_id: &str) -> Res<bool> {
    let hosts: Vec<String> = sqlx::query_scalar("SELECT host_id FROM za_credential_host_links WHERE credential_id = $1").bind(credential_id).fetch_all(&c.s.db).await?;
    if hosts.is_empty() {
        return Ok(false);
    }
    let token = c.s.token("identity-service");
    for host_id in hosts {
        let r = c
            .s
            .http
            .get(format!("{}/api/v1/internal/authz/resolve", c.s.cfg.identity_service_url))
            .query(&[("user_id", actor_id), ("host_id", host_id.as_str())])
            .header("X-Service-Token", &token)
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        let Ok(resp) = r else { continue };
        if resp.status() != 200 {
            continue;
        }
        let bytes = resp.bytes().await.map_err(|_| Fail::Unhandled)?;
        let data = pyval::loads(&bytes).map_err(|_| Fail::Unhandled)?;
        let Value::Object(d) = data else { return Err(Fail::Unhandled) };
        let ids: Value = match d.get("credential_ids").filter(|v| truthy(v)) {
            Some(v) => v.clone(),
            None => match d.get("credential_id").filter(|v| truthy(v)) {
                Some(v) => json!([v]),
                None => json!([]),
            },
        };
        let actions = d.get("actions").filter(|v| truthy(v)).cloned().unwrap_or_else(|| json!([]));
        if py_contains(&ids, credential_id)? && (!truthy(&actions) || py_contains(&actions, "reveal")?) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub async fn reveal_credential(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let a = Actor::of(c);
    check_reveal_token(c, id, "credential", &a.id)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(cred) = one_cred(&mut conn, id).await? else { return http(404, "credential not found") };
    drop(conn);
    let Some(actor) = a.id.clone().filter(|s| !s.is_empty()) else { return http(401, "user identity required") };
    let role = hdr(c, "x-user-role").unwrap_or_else(|| "user".into());
    let until = hdr(c, "x-elevated-until").unwrap_or_default();
    let mut elevation_used = false;
    if !authorized_for_reveal(c, id, &actor).await? {
        if (role == "admin" || role == "superadmin") && sr_elevation::elevation_active(&until).map_err(|_| Fail::Unhandled)? {
            elevation_used = true;
        } else {
            return http(403, "not authorized to reveal this credential — request access in Admin → Authorizations");
        }
    }
    kind(&cred.secret_type)?;
    let secret = decode(&decrypt_cred(c, &cred, 500).await?)?;
    audit_ok(
        &c.s,
        &a,
        "credential.viewed",
        "credential",
        &cred.id,
        Some(json!({"event_type": if elevation_used { "elevated_reveal" } else { "credential_viewed" }, "name": cred.name, "elevation_used": elevation_used})),
    )
    .await;
    Ok(json_response(200, &secret_out(&cred.id, &cred.username, &cred.secret_type, secret, false, false)))
}

pub async fn internal_meta(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let Some(cred) = one_cred(&mut conn, id).await? else { return http(404, "credential not found") };
    Ok(json_response(200, &cred_out(&mut conn, &cred).await?))
}

pub async fn reveal_authorized(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let loc = vec![json!("query"), json!("user_id")];
    let user_id = match c.query_last("user_id") {
        None => return Err(Fail::Validation(vec![crate::fapi::missing_query("user_id")])),
        Some(u) => {
            check_str_len(&u, loc, Some(1), Some(36)).map_err(|e| Fail::Validation(vec![e]))?;
            u
        }
    };
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM za_credentials WHERE id = $1").bind(id).fetch_optional(&c.s.db).await?;
    if exists.is_none() {
        return http(404, "credential not found");
    }
    let ok = authorized_for_reveal(c, id, &user_id).await?;
    Ok(json_response(200, &json!({"authorized": ok})))
}

pub async fn internal_secret(c: &Ctx, id: &str) -> Res<Response> {
    deps::require_service_token(c)?;
    let claims = deps::credential_caller(c, &["automation-service", "terminal-service"])?;
    let requested_by = match claims.get("iss") {
        None => "unknown".to_string(),
        Some(v) => pyval::py_str(v),
    };
    let signed_user = claims.get("sub").cloned();
    let x_user = hdr(c, "x-user-id");
    let actor_id: Option<String> = match &signed_user {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => x_user,
    };
    let verified = signed_user.is_some();
    let mut conn = c.s.db.acquire().await?;
    let Some(cred) = one_cred(&mut conn, id).await? else { return http(404, "credential not found") };
    drop(conn);
    kind(&cred.secret_type)?;
    let secret = decode(&decrypt_cred(c, &cred, 500).await?)?;
    let sid = hdr(c, "x-session-id");
    let r = audit::log_action(
        &c.s,
        audit::Entry {
            user_id: actor_id.as_deref(),
            username: "",
            action: "credential.secret_issued",
            resource_type: "credential",
            resource_id: &cred.id,
            details: Some(json!({"event_type": "machine_access", "name": cred.name, "requested_by": requested_by, "secret_type": cred.secret_type, "actor_verified": verified})),
            session_id: sid.as_deref(),
            result: Some("success"),
            critical: true,
            ..Default::default()
        },
    )
    .await;
    if r.is_err() {
        return http(503, "cannot issue credential: audit log unavailable");
    }
    Ok(json_response(200, &secret_out(&cred.id, &cred.username, &cred.secret_type, secret, cred.is_sudo, cred.is_push_account)))
}

pub async fn update_secret(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::credential_caller(c, &["automation-service"])?;
    // `_SecretUpdatePayload`: one required dict
    if let Some(e) = model_input_error(&body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = &body else { return Err(Fail::Unhandled) };
    let secret = match o.get("secret") {
        None => {
            return Err(Fail::Validation(vec![VErr::new("missing", body_loc("secret"), "Field required", Value::Object(o.clone()))]))
        }
        Some(v) => check_dict(v, body_loc("secret")).map_err(|e| Fail::Validation(vec![e]))?,
    };
    let actor_id = hdr(c, "x-user-id").unwrap_or_default();
    let mut tx = c.s.db.begin().await?;
    let Some(cred) = one_cred(&mut tx, id).await? else { return http(404, "credential not found") };
    let k = kind(&cred.secret_type)?;
    if validate(k, &secret).is_err() {
        return Err(Fail::Unhandled); // a ValueError nobody catches
    }
    if !cred.secret_ciphertext.is_empty() {
        sqlx::query("INSERT INTO za_credential_history (id, credential_id, secret_ciphertext, wrapped_dek, rotated_by) VALUES ($1,$2,$3,$4,$5)")
            .bind(new_id())
            .bind(&cred.id)
            .bind(&cred.secret_ciphertext)
            .bind(&cred.wrapped_dek)
            .bind(if actor_id.is_empty() { None } else { Some(actor_id.clone()) })
            .execute(&mut *tx)
            .await?;
        let keep: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM za_credential_history WHERE credential_id = $1 ORDER BY rotated_at DESC, id DESC LIMIT $2",
        )
        .bind(&cred.id)
        .bind(SECRET_HISTORY_KEEP)
        .fetch_all(&mut *tx)
        .await?;
        if !keep.is_empty() {
            sqlx::query("DELETE FROM za_credential_history WHERE credential_id = $1 AND id <> ALL($2)").bind(&cred.id).bind(&keep).execute(&mut *tx).await?;
        }
    }
    let (ct, dek) = c.s.vault.encrypt_envelope(&encode(k, &secret), None).await.map_err(Fail::from)?;
    let score = strength(&cred.secret_type, &secret);
    let t = now();
    sqlx::query("UPDATE za_credentials SET secret_ciphertext=$1, wrapped_dek=$2, strength_score=$3, updated_at=$4, last_rotated_at=$4 WHERE id=$5")
        .bind(&ct)
        .bind(&dek)
        .bind(score)
        .bind(t)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let uid = if actor_id.is_empty() { "system".to_string() } else { actor_id };
    let _ = audit::log_action(
        &c.s,
        audit::Entry {
            user_id: Some(&uid),
            username: "",
            action: "credential.secret_rotated",
            resource_type: "credential",
            resource_id: id,
            details: Some(json!({"event_type": "credential_rotated", "note": "secret rotated"})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await;
    Ok(no_content())
}
