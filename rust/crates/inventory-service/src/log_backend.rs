//! app/api/log_backend.py: the centralised log backend settings.

use crate::backends;
use crate::deps;
use crate::fapi::{json_response, model_input_error, read_body, Body_, Fail, Fields, Res};
use crate::models::{isoformat, new_id, py_eq};
use crate::pyval::{self, truthy};
use crate::state::AppState;
use crate::vault::VErr as VaultErr;
use crate::Ctx;
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use std::collections::BTreeSet;

pub const MASK: &str = "••••••••";

pub struct LogCfg {
    pub id: String,
    pub backend: String,
    pub es_url: String,
    pub es_api_key: String,
    pub es_api_key_dek: Option<String>,
    pub es_index_prefix: String,
    pub es_verify_ssl: bool,
    pub s3_bucket: String,
    pub s3_region: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: String,
    pub s3_secret_access_key_dek: Option<String>,
    pub s3_endpoint_url: String,
    pub routing: Value,
    pub retention: Value,
    pub updated_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, backend, es_url, es_api_key, es_api_key_dek, es_index_prefix, es_verify_ssl, s3_bucket, s3_region, s3_access_key_id, s3_secret_access_key, s3_secret_access_key_dek, s3_endpoint_url, routing::text AS routing, retention::text AS retention, updated_at";

impl LogCfg {
    pub fn from_row(r: &sqlx::postgres::PgRow) -> Result<LogCfg, sqlx::Error> {
        let j = |c: &str| -> Result<Value, sqlx::Error> {
            let t: Option<String> = r.try_get(c)?;
            Ok(t.and_then(|t| pyval::loads(t.as_bytes()).ok()).unwrap_or(Value::Null))
        };
        Ok(LogCfg {
            id: r.try_get("id")?,
            backend: r.try_get("backend")?,
            es_url: r.try_get("es_url")?,
            es_api_key: r.try_get("es_api_key")?,
            es_api_key_dek: r.try_get("es_api_key_dek")?,
            es_index_prefix: r.try_get("es_index_prefix")?,
            es_verify_ssl: r.try_get("es_verify_ssl")?,
            s3_bucket: r.try_get("s3_bucket")?,
            s3_region: r.try_get("s3_region")?,
            s3_access_key_id: r.try_get("s3_access_key_id")?,
            s3_secret_access_key: r.try_get("s3_secret_access_key")?,
            s3_secret_access_key_dek: r.try_get("s3_secret_access_key_dek")?,
            s3_endpoint_url: r.try_get("s3_endpoint_url")?,
            routing: j("routing")?,
            retention: j("retention")?,
            updated_at: r.try_get("updated_at")?,
        })
    }
    fn routing_or_empty(&self) -> Value {
        if truthy(&self.routing) { self.routing.clone() } else { json!({}) }
    }
    fn retention_or_empty(&self) -> Value {
        if truthy(&self.retention) { self.retention.clone() } else { json!({}) }
    }
    fn public(&self) -> Value {
        let mask = |v: &str| if v.is_empty() { "" } else { MASK };
        json!({
            "backend": self.backend, "es_url": self.es_url, "es_api_key": mask(&self.es_api_key),
            "es_index_prefix": self.es_index_prefix, "es_verify_ssl": self.es_verify_ssl,
            "s3_bucket": self.s3_bucket, "s3_region": self.s3_region, "s3_access_key_id": self.s3_access_key_id,
            "s3_secret_access_key": mask(&self.s3_secret_access_key), "s3_endpoint_url": self.s3_endpoint_url,
            "routing": self.routing_or_empty(), "retention": self.retention_or_empty(),
            "updated_at": self.updated_at.map_or(Value::Null, |t| json!(isoformat(t))),
        })
    }
}

/// The first row, or the default row it creates (`_get_or_create`).
pub async fn get_or_create(c: &mut PgConnection) -> Res<LogCfg> {
    if let Some(r) = sqlx::query(&format!("SELECT {COLS} FROM za_log_backend_config LIMIT 1")).fetch_optional(&mut *c).await? {
        return Ok(LogCfg::from_row(&r)?);
    }
    let id = new_id();
    sqlx::query("INSERT INTO za_log_backend_config (id, backend, es_url, es_api_key, es_index_prefix, es_verify_ssl, s3_bucket, s3_region, s3_access_key_id, s3_secret_access_key, s3_endpoint_url, routing, retention) VALUES ($1,'local','','','seyalrun',true,'','','','','','{}'::json,'{}'::json)")
        .bind(&id)
        .execute(&mut *c)
        .await?;
    let r = sqlx::query(&format!("SELECT {COLS} FROM za_log_backend_config WHERE id = $1")).bind(&id).fetch_one(&mut *c).await?;
    Ok(LogCfg::from_row(&r)?)
}

/// `_decrypted`: Sealed is reported, every other failure opens as an empty string.
pub async fn decrypted(c: &AppState, cfg: &LogCfg) -> Res<Map<String, Value>> {
    async fn d(c: &AppState, v: &str, dek: &Option<String>) -> Res<String> {
        if v.is_empty() {
            return Ok(String::new());
        }
        match c.vault.open_field(v, dek.as_deref()).await {
            Ok(s) => Ok(s),
            Err(VaultErr::Sealed(m)) => Err(Fail::from(VaultErr::Sealed(m))),
            Err(_) => Ok(String::new()),
        }
    }
    let mut m = Map::new();
    m.insert("es_url".into(), json!(cfg.es_url));
    m.insert("es_api_key".into(), json!(d(c, &cfg.es_api_key, &cfg.es_api_key_dek).await?));
    m.insert("es_index_prefix".into(), json!(cfg.es_index_prefix));
    m.insert("es_verify_ssl".into(), json!(cfg.es_verify_ssl));
    m.insert("s3_bucket".into(), json!(cfg.s3_bucket));
    m.insert("s3_region".into(), json!(cfg.s3_region));
    m.insert("s3_access_key_id".into(), json!(cfg.s3_access_key_id));
    m.insert("s3_secret_access_key".into(), json!(d(c, &cfg.s3_secret_access_key, &cfg.s3_secret_access_key_dek).await?));
    m.insert("s3_endpoint_url".into(), json!(cfg.s3_endpoint_url));
    m.insert("routing".into(), cfg.routing_or_empty());
    m.insert("retention".into(), cfg.retention_or_empty());
    Ok(m)
}

pub async fn get_config(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut conn = c.s.db.acquire().await?;
    let cfg = get_or_create(&mut conn).await?;
    Ok(json_response(200, &cfg.public()))
}

pub async fn put_config(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    if let Some(e) = model_input_error(&body) {
        return Err(Fail::Validation(vec![e]));
    }
    let Body_::Json(Value::Object(o)) = &body else { return Err(Fail::Unhandled) };
    let mut f = Fields::new(o);
    let backend = f.def_str("backend", "local", None);
    let es_url = f.def_str("es_url", "", None);
    let es_api_key = f.opt_str("es_api_key");
    let es_index_prefix = f.def_str("es_index_prefix", "seyalrun", None);
    let es_verify_ssl = f.def_bool("es_verify_ssl", true);
    let s3_bucket = f.def_str("s3_bucket", "", None);
    let s3_region = f.def_str("s3_region", "", None);
    let s3_access_key_id = f.def_str("s3_access_key_id", "", None);
    let s3_secret = f.opt_str("s3_secret_access_key");
    let s3_endpoint_url = f.def_str("s3_endpoint_url", "", None);
    let routing = f.def_dict("routing");
    let retention = f.def_dict("retention");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let g = || Fail::Unhandled;
    let (backend, es_url, es_api_key, es_index_prefix, es_verify_ssl) =
        (backend.ok_or_else(g)?, es_url.ok_or_else(g)?, es_api_key.ok_or_else(g)?, es_index_prefix.ok_or_else(g)?, es_verify_ssl.ok_or_else(g)?);
    let (s3_bucket, s3_region, s3_access_key_id, s3_secret, s3_endpoint_url) =
        (s3_bucket.ok_or_else(g)?, s3_region.ok_or_else(g)?, s3_access_key_id.ok_or_else(g)?, s3_secret.ok_or_else(g)?, s3_endpoint_url.ok_or_else(g)?);
    let routing = Value::Object(routing.ok_or_else(g)?);
    let retention = Value::Object(retention.ok_or_else(g)?);
    let mut tx = c.s.db.begin().await?;
    let cur = get_or_create(&mut tx).await?;
    let mut es_pair = (cur.es_api_key.clone(), cur.es_api_key_dek.clone());
    if let Some(k) = es_api_key.as_deref().filter(|k| *k != MASK) {
        es_pair = if k.is_empty() { (String::new(), None) } else { c.s.vault.seal_field(k).await.map_err(Fail::from)? };
    }
    let mut s3_pair = (cur.s3_secret_access_key.clone(), cur.s3_secret_access_key_dek.clone());
    if let Some(k) = s3_secret.as_deref().filter(|k| *k != MASK) {
        s3_pair = if k.is_empty() { (String::new(), None) } else { c.s.vault.seal_field(k).await.map_err(Fail::from)? };
    }
    let routing = if truthy(&routing) { routing } else { json!({}) };
    let retention = if truthy(&retention) { retention } else { json!({}) };
    let changed = backend != cur.backend
        || es_url != cur.es_url
        || es_index_prefix != cur.es_index_prefix
        || es_verify_ssl != cur.es_verify_ssl
        || s3_bucket != cur.s3_bucket
        || s3_region != cur.s3_region
        || s3_access_key_id != cur.s3_access_key_id
        || s3_endpoint_url != cur.s3_endpoint_url
        || !py_eq(&routing, &cur.routing)
        || !py_eq(&retention, &cur.retention)
        || es_pair != (cur.es_api_key.clone(), cur.es_api_key_dek.clone())
        || s3_pair != (cur.s3_secret_access_key.clone(), cur.s3_secret_access_key_dek.clone());
    if changed {
        sqlx::query(
            "UPDATE za_log_backend_config SET backend=$1, es_url=$2, es_index_prefix=$3, es_verify_ssl=$4, s3_bucket=$5, s3_region=$6, \
             s3_access_key_id=$7, s3_endpoint_url=$8, routing=$9::text::json, retention=$10::text::json, es_api_key=$11, es_api_key_dek=$12, \
             s3_secret_access_key=$13, s3_secret_access_key_dek=$14, updated_at=now() WHERE id=$15",
        )
        .bind(&backend)
        .bind(&es_url)
        .bind(&es_index_prefix)
        .bind(es_verify_ssl)
        .bind(&s3_bucket)
        .bind(&s3_region)
        .bind(&s3_access_key_id)
        .bind(&s3_endpoint_url)
        .bind(pyval::dumps_db(&routing))
        .bind(pyval::dumps_db(&retention))
        .bind(&es_pair.0)
        .bind(&es_pair.1)
        .bind(&s3_pair.0)
        .bind(&s3_pair.1)
        .bind(&cur.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let mut conn = c.s.db.acquire().await?;
    let cfg = get_or_create(&mut conn).await?;
    Ok(json_response(200, &cfg.public()))
}

pub async fn internal_shipping(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    let mut conn = c.s.db.acquire().await?;
    let cfg = get_or_create(&mut conn).await?;
    drop(conn);
    let mut dec = decrypted(&c.s, &cfg).await?;
    dec.insert("backend".into(), json!(cfg.backend));
    Ok(json_response(200, &Value::Object(dec)))
}

/// `{b for targets in routing.values() for b in (targets or [])}`.
fn routed_backends(routing: &Value) -> Res<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let Value::Object(m) = routing else {
        return if truthy(routing) { Err(Fail::Unhandled) } else { Ok(out) };
    };
    for targets in m.values() {
        if !truthy(targets) {
            continue;
        }
        match targets {
            Value::Array(a) => {
                for t in a {
                    match t {
                        Value::String(s) => {
                            out.insert(s.clone());
                        }
                        _ => return Err(Fail::Unhandled),
                    }
                }
            }
            Value::String(s) => out.extend(s.chars().map(|ch| ch.to_string())),
            Value::Object(o) => out.extend(o.keys().cloned()),
            _ => return Err(Fail::Unhandled),
        }
    }
    Ok(out)
}

pub async fn test_connection(c: &Ctx) -> Res<Response> {
    deps::require_service_token(c)?;
    deps::require_admin(c)?;
    let mut conn = c.s.db.acquire().await?;
    let cfg = get_or_create(&mut conn).await?;
    drop(conn);
    let dec = decrypted(&c.s, &cfg).await?;
    let mut used = routed_backends(&cfg.routing_or_empty())?;
    match cfg.backend.as_str() {
        "elasticsearch" => {
            used.insert("elasticsearch".into());
        }
        "s3" => {
            used.insert("s3".into());
        }
        "es+s3" => {
            used.insert("elasticsearch".into());
            used.insert("s3".into());
        }
        _ => {}
    }
    let mut out = Map::new();
    let s = |k: &str| match dec.get(k) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    if used.contains("elasticsearch") {
        let verify = dec.get("es_verify_ssl").map_or(true, truthy);
        out.insert("elasticsearch".into(), backends::test_elasticsearch(&s("es_url"), &s("es_api_key"), verify).await);
    }
    if used.contains("s3") {
        out.insert("s3".into(), backends::test_s3(&c.s.http, &dec).await);
    }
    if out.is_empty() {
        out.insert("local".into(), json!({"ok": true, "latency_ms": 0, "error": ""}));
    }
    Ok(json_response(200, &Value::Object(out)))
}
