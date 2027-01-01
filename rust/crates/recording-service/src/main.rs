//! Rust port of core/services/recording-service (spike).
//!
//! Same routes, headers, status codes and JSON shapes as the FastAPI service,
//! same database (Alembic still owns the schema). Logs go to stdout and to
//! LOG_PATH as JSON lines, in libs/securelog's shape.

use sr_pyjson as canon;
mod log;
mod s3;

use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool, Row,
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use subtle::ConstantTimeEq;

const SERVICE: &str = "recording-service";

struct Cfg {
    service_jwt_secret: String,
    /// Public half of api-gateway's key: X-User-* headers are trusted only when signed with it.
    gateway_signing_pub: String,
    /// Public halves of the two services that may write or purge recordings.
    caller_keys: std::collections::BTreeMap<String, String>,
    identity_url: String,
    terminal_url: String,
    retention_days: i64,
    tier_after_days: i64,
    inventory_url: String,
    env_s3: s3::S3Target,
}

struct AppState {
    db: PgPool,
    cfg: Cfg,
    http: reqwest::Client,
    started: Instant,
    requests: AtomicU64,
    errors: AtomicU64,
    /// Owner backfill cursor: rows terminal-service no longer knows stay empty, so
    /// each run continues below the last page instead of retrying them (as Python).
    backfill_before: std::sync::Mutex<Option<DateTime<Utc>>>,
}
type S = Arc<AppState>;

fn env(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}
fn require(k: &str) -> String {
    let v = std::env::var(k).unwrap_or_default();
    if v.trim().is_empty() {
        eprintln!("Refusing to start: required secret(s) unset or empty: {k}.");
        std::process::exit(1);
    }
    v
}

// FastAPI-shaped error: {"detail": "..."}
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "detail": self.1 }))).into_response()
    }
}
fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    tracing::error!("{e}");
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn count_requests(State(s): State<S>, req: Request, next: Next) -> Response {
    s.requests.fetch_add(1, Ordering::Relaxed);
    let resp = next.run(req).await;
    if resp.status().is_server_error() {
        s.errors.fetch_add(1, Ordering::Relaxed);
    }
    resp
}

/// Outermost layer, as GatewayIdentity in Python: inbound X-User-* headers are always
/// removed and put back only from a verified X-Gateway-Identity token (403 if it does not
/// verify, 503 when GATEWAY_SIGNING_PUB is unset). A request without the token has no user.
async fn gateway_identity(State(s): State<S>, mut req: Request, next: Next) -> Response {
    // The token is good for this request only: its method and path (L-6).
    let (gw_method, gw_path) = (req.method().as_str().to_string(), req.uri().path().to_string());
    match sr_servicetoken::gateway::apply_gateway_identity(req.headers_mut(), SERVICE, &s.cfg.gateway_signing_pub, &gw_method, &gw_path) {
        Ok(dropped) => {
            if !dropped.is_empty() {
                tracing::warn!(
                    "dropped identity headers sent without a gateway signature: {}",
                    dropped.join(",")
                );
            }
            next.run(req).await
        }
        Err(r) => {
            tracing::warn!("refused a gateway identity token: {}", r.detail);
            let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            (status, Json(json!({ "detail": r.detail }))).into_response()
        }
    }
}

/// Every public (non-internal) route needs a gateway-signed user: the rule of
/// core/tests/test_every_route_needs_a_user.py, enforced by construction on the
/// whole `public` router. No public route here accepts a named signed caller
/// (Python's recording-service has none either).
async fn require_user(req: Request, next: Next) -> Result<Response, ApiError> {
    user_id(req.headers())?;
    Ok(next.run(req).await)
}

async fn require_service_token(
    State(s): State<S>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let tok = req
        .headers()
        .get("x-service-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    sr_servicetoken::verify(tok, SERVICE, &s.cfg.service_jwt_secret)
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "invalid service token"))?;
    Ok(next.run(req).await)
}

/// Recordings are evidence: the shared service token is not enough to write or purge them.
/// The one `allowed` service signs with its own Ed25519 key (Python: deps.signed_caller).
async fn signed_caller(
    State((s, allowed)): State<(S, &'static str)>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let Some(key) = s.cfg.caller_keys.get(allowed) else {
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "caller keys are not configured"));
    };
    let tok = req
        .headers()
        .get("x-caller-token")
        .and_then(|v| v.to_str().ok())
        .filter(|t| !t.is_empty())
        .ok_or(ApiError(StatusCode::FORBIDDEN, "missing X-Caller-Token"))?;
    let keys = std::collections::BTreeMap::from([(allowed.to_string(), key.clone())]);
    let aud = sr_servicetoken::reader::read_audience(SERVICE);
    sr_servicetoken::signed::verify_signed(tok, &[aud.as_str()], &keys, &[allowed])
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "caller not accepted"))?;
    Ok(next.run(req).await)
}

fn user_id(h: &HeaderMap) -> Result<String, ApiError> {
    match h.get("x-user-id").and_then(|v| v.to_str().ok()) {
        Some(v) if !v.is_empty() => Ok(v.to_string()),
        _ => Err(ApiError(StatusCode::UNAUTHORIZED, "missing user id")),
    }
}
fn is_admin(h: &HeaderMap) -> bool {
    matches!(
        h.get("x-user-role")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("user"),
        "admin" | "superadmin"
    )
}

fn digest_of(frames: &Value) -> (String, String) {
    let c = canon::canonical(frames);
    let d = hex::encode(Sha256::digest(c.as_bytes()));
    (c, d)
}

// ---- upstream calls (identity / terminal) -------------------------------

fn token_for(s: &AppState, aud: &str) -> String {
    sr_servicetoken::mint(SERVICE, aud, &s.cfg.service_jwt_secret, 60, None).unwrap_or_default()
}

/// None = admin (all allowed); Some(ids) otherwise. Errors fail closed to Some([]).
async fn authorized_host_ids(s: &AppState, uid: &str) -> Option<Vec<String>> {
    let r = s
        .http
        .get(format!(
            "{}/api/v1/internal/authz/host-ids",
            s.cfg.identity_url
        ))
        .header("X-Service-Token", token_for(s, "identity-service"))
        .query(&[("user_id", uid)])
        .send()
        .await;
    if let Ok(resp) = r {
        if resp.status() == 200 {
            if let Ok(d) = resp.json::<Value>().await {
                if d["is_admin"].as_bool().unwrap_or(false) {
                    return None;
                }
                return Some(
                    d["host_ids"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default(),
                );
            }
        }
    }
    Some(vec![])
}

async fn session_info(s: &AppState, sid: &str) -> Option<Value> {
    let resp = s
        .http
        .get(format!(
            "{}/api/v1/internal/sessions/{sid}",
            s.cfg.terminal_url
        ))
        .header("X-Service-Token", token_for(s, "terminal-service"))
        .send()
        .await
        .ok()?;
    if resp.status() == 200 {
        resp.json().await.ok()
    } else {
        None
    }
}

/// Owner/host of a recording: from the row when it was written with them (4.1),
/// else one terminal-service lookup that then fills the row. None = unknown,
/// and callers fail closed for non-admins.
async fn info_for(s: &AppState, id: &str, sid: &str, stored: Option<String>) -> Option<Value> {
    if let Some(v) = stored
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(|v| v.is_object())
    {
        return Some(v);
    }
    let info = session_info(s, sid).await?;
    if let (Some(owner), Some(host)) = (info["user_id"].as_str(), info["host_id"].as_str()) {
        let r = sqlx::query("UPDATE za_recordings SET owner_user_id = $2, host_id = $3, session_meta = $4::text::json WHERE id = $1")
            .bind(id).bind(owner).bind(host).bind(info.to_string()).execute(&s.db).await;
        if let Err(e) = r {
            tracing::warn!("could not store recording owner: {e}");
        }
    }
    Some(info)
}

/// Hourly: fill owner/host on rows written without them. Returns how many were filled.
async fn backfill_owners(s: &AppState) -> Result<u64, sqlx::Error> {
    const LIMIT: usize = 500;
    let before = *s.backfill_before.lock().unwrap();
    let rows = sqlx::query(
        "SELECT id, session_id, created_at FROM za_recordings
        WHERE owner_user_id IS NULL AND ($1::timestamptz IS NULL OR created_at < $1)
        ORDER BY created_at DESC LIMIT 500",
    )
    .bind(before)
    .fetch_all(&s.db)
    .await?;
    *s.backfill_before.lock().unwrap() = if rows.len() == LIMIT {
        rows.last().map(|r| r.get::<DateTime<Utc>, _>("created_at"))
    } else {
        None
    };
    let mut n = 0;
    for r in rows {
        let (id, sid): (String, String) = (r.get("id"), r.get("session_id"));
        if let Some(i) = info_for(s, &id, &sid, None).await {
            if i["user_id"].as_str().is_some() && i["host_id"].as_str().is_some() {
                n += 1;
            }
        }
    }
    Ok(n)
}

// ---- public API ---------------------------------------------------------

#[derive(Serialize)]
struct RecordingOut {
    id: String,
    session_id: String,
    format: String,
    duration_seconds: f64,
    size_bytes: i32,
    created_at: DateTime<Utc>,
    session_info: Option<Value>,
}

const COLS: &str = "id, session_id, format, duration_seconds::float8 AS duration_seconds, size_bytes, created_at, session_meta::text AS session_meta";

fn row_out(r: &sqlx::postgres::PgRow, info: Option<Value>) -> RecordingOut {
    RecordingOut {
        id: r.get("id"),
        session_id: r.get("session_id"),
        format: r.get("format"),
        duration_seconds: r.get("duration_seconds"),
        size_bytes: r.get("size_bytes"),
        created_at: r.get("created_at"),
        session_info: info,
    }
}

#[derive(Deserialize)]
struct ListQ {
    host_id: Option<String>,
    user_id_filter: Option<String>,
    session_id: Option<String>,
}

async fn list_recordings(
    State(s): State<S>,
    h: HeaderMap,
    Query(q): Query<ListQ>,
) -> Result<Json<Vec<RecordingOut>>, ApiError> {
    let uid = user_id(&h)?;
    let admin = is_admin(&h);
    let auth = if admin {
        None
    } else {
        authorized_host_ids(&s, &uid).await
    };

    let rows = match &q.session_id {
        Some(sid) => {
            sqlx::query(&format!(
                "SELECT {COLS} FROM za_recordings WHERE session_id = $1 ORDER BY created_at DESC"
            ))
            .bind(sid)
            .fetch_all(&s.db)
            .await
        }
        None => {
            sqlx::query(&format!(
                "SELECT {COLS} FROM za_recordings ORDER BY created_at DESC"
            ))
            .fetch_all(&s.db)
            .await
        }
    }
    .map_err(internal)?;

    let mut out = Vec::new();
    for r in &rows {
        let (id, sid): (String, String) = (r.get("id"), r.get("session_id"));
        let info = info_for(&s, &id, &sid, r.get("session_meta")).await;
        if info.is_none() && !admin {
            continue;
        } // fail closed
        if let Some(i) = &info {
            let host = i["host_id"].as_str();
            let owner = i["user_id"].as_str();
            if !admin {
                if let Some(a) = &auth {
                    if !host.is_some_and(|x| a.iter().any(|y| y == x)) {
                        continue;
                    }
                }
            }
            if let Some(hf) = &q.host_id {
                if host != Some(hf.as_str()) {
                    continue;
                }
            }
            if let Some(uf) = &q.user_id_filter {
                if !admin && owner != Some(uf.as_str()) {
                    continue;
                }
            }
            if !admin && owner != Some(uid.as_str()) && auth.is_none() {
                continue;
            }
        }
        out.push(row_out(r, info));
    }
    Ok(Json(out))
}

async fn authorize_view(s: &AppState, h: &HeaderMap, info: &Option<Value>) -> Result<(), ApiError> {
    let uid = user_id(h)?;
    // Fail closed: without session info we cannot prove ownership, so only admins pass.
    if info.is_none() && !is_admin(h) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    if let Some(i) = info {
        if !is_admin(h) && i["user_id"].as_str() != Some(uid.as_str()) {
            if let Some(a) = authorized_host_ids(s, &uid).await {
                if !i["host_id"]
                    .as_str()
                    .is_some_and(|x| a.iter().any(|y| y == x))
                {
                    return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
                }
            }
        }
    }
    Ok(())
}

async fn get_recording(
    State(s): State<S>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RecordingOut>, ApiError> {
    user_id(&h)?;
    let row = sqlx::query(&format!("SELECT {COLS} FROM za_recordings WHERE id = $1"))
        .bind(&id)
        .fetch_optional(&s.db)
        .await
        .map_err(internal)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "recording not found"))?;
    let info = info_for(&s, &id, row.get("session_id"), row.get("session_meta")).await;
    authorize_view(&s, &h, &info).await?;
    Ok(Json(row_out(&row, info)))
}

async fn get_frames(
    State(s): State<S>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    user_id(&h)?;
    let row = sqlx::query("SELECT session_id, format, storage_location, storage_key, frames::text AS frames, duration_seconds::float8 AS d, session_meta::text AS session_meta FROM za_recordings WHERE id = $1")
        .bind(&id).fetch_optional(&s.db).await.map_err(internal)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "recording not found"))?;
    let info = info_for(&s, &id, row.get("session_id"), row.get("session_meta")).await;
    authorize_view(&s, &h, &info).await?;
    let loc: String = row.get("storage_location");
    let key: String = row.get("storage_key");
    // Retention wins over wherever the bytes were stored: a purged recording has no frames.
    if row.get::<String, _>("format") == "purged" {
        return Ok(Json(
            json!({ "frames": [], "duration_seconds": row.get::<f64, _>("d") }),
        ));
    }
    if loc == "s3" && !key.is_empty() {
        let target = resolve_s3(&s).await.ok_or_else(tier_unavailable)?;
        let frames = s3::get(&s.http, &target, &key).await.map_err(|e| {
            tracing::error!("{e}");
            tier_unavailable()
        })?;
        return Ok(Json(
            json!({ "frames": frames, "duration_seconds": row.get::<f64, _>("d") }),
        ));
    }
    let frames: Value = serde_json::from_str(&row.get::<String, _>("frames")).unwrap_or(json!([]));
    Ok(Json(
        json!({ "frames": frames, "duration_seconds": row.get::<f64, _>("d") }),
    ))
}

fn tier_unavailable() -> ApiError {
    ApiError(StatusCode::BAD_GATEWAY, "tiered recording unavailable")
}

// ---- internal API -------------------------------------------------------

async fn verify_recording(
    State(s): State<S>,
    Path(sid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query(
        "SELECT frames::text AS frames, frames_sha256 FROM za_recordings WHERE session_id = $1",
    )
    .bind(&sid)
    .fetch_optional(&s.db)
    .await
    .map_err(internal)?
    .ok_or(ApiError(StatusCode::NOT_FOUND, "recording not found"))?;
    let expected: Option<String> = row.get("frames_sha256");
    let Some(expected) = expected.filter(|e| !e.is_empty()) else {
        return Ok(Json(
            json!({ "ok": false, "reason": "no digest recorded", "session_id": sid }),
        ));
    };
    let frames: Value = serde_json::from_str(&row.get::<String, _>("frames")).unwrap_or(json!([]));
    let (_, actual) = digest_of(&frames);
    let ok: bool = actual.as_bytes().ct_eq(expected.as_bytes()).into();
    if !ok {
        tracing::error!(session_id = %sid, "recording integrity check FAILED");
    }
    Ok(Json(
        json!({ "ok": ok, "session_id": sid, "expected": expected, "actual": actual }),
    ))
}

/// Session info terminal-service sends with the frames (4.1); same keys as its
/// /internal/sessions/{id} answer and as Python's SessionMeta.
#[derive(Deserialize, Serialize)]
struct SessionMeta {
    id: String,
    user_id: String,
    username: Option<String>,
    host_id: String,
    host_name: Option<String>,
    status: Option<String>,
    started_at: Option<String>,
    ended_at: Option<String>,
}

#[derive(Deserialize)]
struct RecordingWrite {
    session_id: String,
    frames: Vec<Map<String, Value>>,
    duration_seconds: f64,
    // Not validated by the extractor: a bad block must not cost the recording
    // (terminal-service does not read the answer). Checked below, ignored if it does not fit.
    #[serde(default)]
    session: Option<Value>,
}

/// terminal-service trims a recording to 64 MiB (its RECORDING_MAX_BYTES); the rest is margin.
const RECORDING_BODY_LIMIT: usize = 96 * 1024 * 1024;

async fn write_recording(
    State(s): State<S>,
    Json(p): Json<RecordingWrite>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let frames = Value::Array(p.frames.into_iter().map(Value::Object).collect());
    let (canonical, digest) = digest_of(&frames);
    let size = canonical.len() as i32; // canonical form is pure ASCII: bytes == chars
                                       // A session block naming another session is ignored, not trusted.
    let meta = match p.session {
        Some(v) => match serde_json::from_value::<SessionMeta>(v) {
            Ok(m) if m.id == p.session_id => Some(m),
            Ok(_) => None,
            Err(_) => {
                tracing::warn!(
                    "recording {}: session block ignored (malformed)",
                    p.session_id
                );
                None
            }
        },
        None => None,
    };
    let (owner, host, meta_json) = match &meta {
        Some(m) => (
            Some(m.user_id.clone()),
            Some(m.host_id.clone()),
            serde_json::to_string(m).ok(),
        ),
        None => (None, None, None),
    };
    // Atomic upsert; xmax = 0 means the row was inserted, not updated. An update
    // without a session block keeps the owner already stored.
    let row = sqlx::query(
        "INSERT INTO za_recordings (id, session_id, format, frames, duration_seconds, size_bytes, frames_sha256, created_at,
                                    owner_user_id, host_id, session_meta)
         VALUES ($1, $2, 'frames_v1', $3::text::json, $4::float8::numeric, $5, $6, now(), $7, $8, $9::text::json)
         ON CONFLICT (session_id) DO UPDATE SET frames = EXCLUDED.frames, duration_seconds = EXCLUDED.duration_seconds,
           size_bytes = EXCLUDED.size_bytes, format = 'frames_v1', frames_sha256 = EXCLUDED.frames_sha256,
           owner_user_id = COALESCE(EXCLUDED.owner_user_id, za_recordings.owner_user_id),
           host_id = COALESCE(EXCLUDED.host_id, za_recordings.host_id),
           session_meta = COALESCE(EXCLUDED.session_meta, za_recordings.session_meta)
         RETURNING id, (xmax = 0) AS created")
        .bind(uuid::Uuid::new_v4().to_string()).bind(&p.session_id).bind(frames.to_string())
        .bind(p.duration_seconds).bind(size).bind(&digest).bind(owner).bind(host).bind(meta_json)
        .fetch_one(&s.db).await.map_err(internal)?;
    let created: bool = row.get("created");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": row.get::<String, _>("id"), "created": created })),
    ))
}

async fn purge(s: &AppState) -> Result<u64, sqlx::Error> {
    let cutoff = Utc::now() - Duration::days(s.cfg.retention_days);
    // Recordings tiered to S3 keep their bytes there: delete the objects first,
    // and only clear the row's pointer for the ones that are really gone. The
    // pointer, not the format, selects the rows, so a row already marked purged
    // whose delete failed (S3 down) is retried on every run until the object is gone.
    let tiered = sqlx::query("SELECT id, storage_key FROM za_recordings WHERE created_at < $1 AND storage_location = 's3' AND storage_key <> ''")
        .bind(cutoff).fetch_all(&s.db).await?;
    if !tiered.is_empty() {
        match resolve_s3(s).await {
            Some(target) => {
                for r in &tiered {
                    let (id, key): (String, String) = (r.get("id"), r.get("storage_key"));
                    match s3::delete(&s.http, &target, &key).await {
                        Ok(()) => { sqlx::query("UPDATE za_recordings SET storage_location = 'local', storage_key = '' WHERE id = $1").bind(&id).execute(&s.db).await?; }
                        Err(e) => tracing::error!(recording = %id, "retention: could not delete S3 object: {e}"),
                    }
                }
            }
            None => tracing::error!("retention: {} tiered recording(s) past retention but S3 is not reachable; objects remain, reads are blocked", tiered.len()),
        }
    }
    Ok(sqlx::query("UPDATE za_recordings SET frames = '[]'::json, format = 'purged', size_bytes = 0 WHERE created_at < $1 AND format <> 'purged'")
        .bind(cutoff).execute(&s.db).await?.rows_affected())
}

async fn housekeeping_purge(State(s): State<S>) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "purged": purge(&s).await.map_err(internal)? }),
    ))
}

/// Where recordings tier to: the admin's Log Backend routing (inventory-service),
/// falling back to this service's own env S3 when inventory is unreachable.
async fn resolve_s3(s: &AppState) -> Option<s3::S3Target> {
    let r = s
        .http
        .get(format!(
            "{}/api/v1/log-backend/internal/shipping",
            s.cfg.inventory_url
        ))
        .header("X-Service-Token", token_for(s, "inventory-service"))
        .send()
        .await
        .and_then(|r| r.error_for_status());
    let cfg: Value = match r {
        Ok(resp) => resp.json().await.ok()?,
        Err(e) => {
            tracing::warn!("recording tier: could not read log-backend config ({e}), using env S3");
            return s.cfg.env_s3.configured().then(|| s.cfg.env_s3.clone());
        }
    };
    let routed_to_s3 = match cfg["routing"]["recording"].as_array() {
        Some(a) => a.iter().any(|x| x == "s3"),
        None => matches!(cfg["backend"].as_str().unwrap_or(""), "s3" | "es+s3"), // legacy single backend
    };
    if !routed_to_s3 {
        return None;
    }
    let g = |k: &str| cfg[k].as_str().unwrap_or("").to_string();
    let t = s3::S3Target {
        bucket: g("s3_bucket"),
        region: g("s3_region"),
        access_key_id: g("s3_access_key_id"),
        secret_access_key: g("s3_secret_access_key"),
        endpoint_url: g("s3_endpoint_url"),
    };
    t.configured().then_some(t)
}

async fn tier(s: &AppState) -> Result<Option<u64>, String> {
    let Some(target) = resolve_s3(s).await else {
        return Ok(None);
    };
    let cutoff = Utc::now() - Duration::days(s.cfg.tier_after_days);
    let rows = sqlx::query(
        "SELECT id, frames::text AS frames FROM za_recordings
        WHERE created_at < $1 AND storage_location = 'local' AND format = 'frames_v1'",
    )
    .bind(cutoff)
    .fetch_all(&s.db)
    .await
    .map_err(|e| e.to_string())?;
    let mut n = 0;
    for r in rows {
        let frames: Value =
            serde_json::from_str(&r.get::<String, _>("frames")).unwrap_or(json!([]));
        if frames.as_array().is_none_or(|a| a.is_empty()) {
            continue;
        }
        let id: String = r.get("id");
        let key = s3::key_for(&id);
        s3::put(&s.http, &target, &key, &frames).await?;
        sqlx::query("UPDATE za_recordings SET storage_location = 's3', storage_key = $2, tiered_at = now(), frames = '[]'::json WHERE id = $1")
            .bind(&id).bind(&key).execute(&s.db).await.map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(Some(n))
}

async fn housekeeping_tier(State(s): State<S>) -> Result<Json<Value>, ApiError> {
    match tier(&s).await {
        Ok(Some(n)) => Ok(Json(json!({ "tiered": n }))),
        Ok(None) => Ok(Json(
            json!({ "tiered": 0, "skipped": "recordings not routed to s3" }),
        )),
        Err(e) => Err(internal(e)),
    }
}

// ---- ops ----------------------------------------------------------------

async fn health(State(s): State<S>) -> Json<Value> {
    let ok = sqlx::query("SELECT 1").execute(&s.db).await.is_ok();
    Json(json!({ "status": if ok { "ok" } else { "degraded" }, "db": ok }))
}

async fn metrics(State(s): State<S>) -> Json<Value> {
    Json(json!({
        "requests_total": s.requests.load(Ordering::Relaxed),
        "errors_total": s.errors.load(Ordering::Relaxed),
        "uptime_seconds": (s.started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
    }))
}

fn app(state: S) -> Router {
    // Layer order: the service token is checked first (outer), then the user, as in Python.
    let public = Router::new()
        .route("/api/v1/recordings", get(list_recordings))
        .route("/api/v1/recordings/:id", get(get_recording))
        .route("/api/v1/recordings/:id/frames", get(get_frames))
        .route_layer(middleware::from_fn(require_user));
    let signed = |svc: &'static str| middleware::from_fn_with_state((state.clone(), svc), signed_caller);
    let internal = Router::new()
        .route(
            "/api/v1/internal/recordings/:session_id/verify",
            get(verify_recording),
        )
        .route(
            "/api/v1/internal/recordings",
            // axum's own 2 MB refused every longer session, which then had no recording at all.
            // Only terminal-service gets here (checked before the body is read).
            post(write_recording)
                .layer(DefaultBodyLimit::max(RECORDING_BODY_LIMIT))
                .route_layer(signed("terminal-service")),
        )
        .route(
            "/api/v1/internal/housekeeping/purge",
            post(housekeeping_purge).route_layer(signed("automation-service")),
        )
        .route(
            "/api/v1/internal/housekeeping/tier",
            post(housekeeping_tier).route_layer(signed("automation-service")),
        );
    let protected = public
        .merge(internal)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_service_token,
        ));
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .merge(protected)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            count_requests,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            gateway_identity,
        ))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        use std::io::{Read, Write};
        let ok = std::net::TcpStream::connect_timeout(
            &"127.0.0.1:8104".parse().unwrap(),
            std::time::Duration::from_secs(3),
        )
        .and_then(|mut c| {
            c.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
            let mut b = String::new();
            c.read_to_string(&mut b)?;
            Ok(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
        })
        .unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "info").to_lowercase()))
            .with(log::JsonLines::new(
                SERVICE,
                &env("LOG_PATH", "/var/log/seyalrun/recording-service.jsonl"),
            ))
            .init();
    }
    let ssl = match env("DB_SSLMODE", "require").as_str() {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => PgSslMode::Require,
    };
    let opts = PgConnectOptions::new()
        .host(&env("DB_HOST", "localhost"))
        .port(env("DB_PORT", "5432").parse().unwrap_or(5432))
        .username(&env("DB_USER", "seyalrun"))
        .password(&require("DB_PASSWORD"))
        .database(&env("TERMINAL_DB_NAME", "seyalrun_terminal"))
        .ssl_mode(ssl);
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_lazy_with(opts);
    let state = Arc::new(AppState {
        db,
        cfg: Cfg {
            service_jwt_secret: require("SERVICE_JWT_SECRET"),
            gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
            caller_keys: sr_servicetoken::signed::public_keys_from_env(&["terminal-service", "automation-service"]),
            identity_url: env("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
            terminal_url: env("TERMINAL_SERVICE_URL", "http://terminal-service:8103"),
            retention_days: env("RECORDING_RETENTION_DAYS", "90").parse().unwrap_or(90),
            tier_after_days: env("RECORDING_TIER_AFTER_DAYS", "7").parse().unwrap_or(7),
            inventory_url: env("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
            env_s3: s3::S3Target {
                bucket: env("S3_BUCKET", ""),
                region: env("S3_REGION", ""),
                access_key_id: env("S3_ACCESS_KEY_ID", ""),
                secret_access_key: env("S3_SECRET_ACCESS_KEY", ""),
                endpoint_url: env("S3_ENDPOINT_URL", ""),
            },
        },
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap(),
        started: Instant::now(),
        requests: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        backfill_before: std::sync::Mutex::new(None),
    });
    let bg = state.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = purge(&bg).await {
                tracing::error!("retention purge error: {e}");
            }
            match backfill_owners(&bg).await {
                Ok(n) if n > 0 => tracing::info!("recording owners backfilled: {n}"),
                Ok(_) => {}
                Err(e) => tracing::error!("recording owner backfill error: {e}"),
            }
            if let Err(e) = tier(&bg).await {
                tracing::error!("recording tier loop error: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
    let listener = tokio::net::TcpListener::bind(env("BIND", "0.0.0.0:8104"))
        .await
        .expect("bind");
    axum::serve(listener, app(state)).await.expect("serve");
}

#[cfg(test)]
mod tests {
    //! Route rule of core/tests/test_every_route_needs_a_user.py: no public route answers
    //! without a gateway-signed user, whatever else the caller holds.
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use tower::ServiceExt;

    const SECRET: &str = "test-secret";
    // api-gateway's public key from the seeded vectors (rust/crates/sr-servicetoken/tests/vectors).
    const GW_PUB: &str = "MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";

    // Seeded caller keys from the same vectors.
    const TERM_PRIV: &str = "MC4CAQAwBQYDK2VwBCIEIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD";
    const TERM_PUB: &str = "MCowBQYDK2VwAyEA7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    const AUTO_PRIV: &str = "MC4CAQAwBQYDK2VwBCIEIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";
    const AUTO_PUB: &str = "MCowBQYDK2VwAyEAgTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=";

    fn state() -> S {
        let opts = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(1)
            .database("x");
        Arc::new(AppState {
            db: PgPoolOptions::new().acquire_timeout(std::time::Duration::from_secs(1)).connect_lazy_with(opts),
            cfg: Cfg {
                service_jwt_secret: SECRET.into(),
                gateway_signing_pub: GW_PUB.into(),
                caller_keys: [("terminal-service", TERM_PUB), ("automation-service", AUTO_PUB)]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into(),
                identity_url: String::new(),
                terminal_url: String::new(),
                retention_days: 90,
                tier_after_days: 7,
                inventory_url: String::new(),
                env_s3: s3::S3Target::default(),
            },
            http: reqwest::Client::new(),
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            backfill_before: std::sync::Mutex::new(None),
        })
    }

    async fn call(path: &str, headers: &[(&str, String)]) -> (u16, String) {
        send("GET", path, headers).await
    }

    async fn send(method: &str, path: &str, headers: &[(&str, String)]) -> (u16, String) {
        send_body(method, path, headers, Body::empty()).await
    }

    async fn send_body(method: &str, path: &str, headers: &[(&str, String)], body: Body) -> (u16, String) {
        let mut b = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let resp = app(state())
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn svc_token() -> (&'static str, String) {
        (
            "x-service-token",
            sr_servicetoken::mint("api-gateway", SERVICE, SECRET, 60, None).unwrap(),
        )
    }

    #[tokio::test]
    async fn public_routes_need_a_gateway_signed_user() {
        for path in [
            "/api/v1/recordings",
            "/api/v1/recordings/abc",
            "/api/v1/recordings/abc/frames",
        ] {
            let (st, body) = call(path, &[]).await;
            assert_eq!(
                (st, body.contains("invalid service token")),
                (401, true),
                "{path}: no service token"
            );
            let (st, body) = call(path, &[svc_token()]).await;
            assert_eq!(
                (st, body.contains("missing user id")),
                (401, true),
                "{path}: service token alone"
            );
            // A user header nobody signed is dropped by the gateway layer, so it is no user.
            let (st, body) = call(
                path,
                &[
                    svc_token(),
                    ("x-user-id", "attacker".into()),
                    ("x-user-role", "superadmin".into()),
                ],
            )
            .await;
            assert_eq!(
                (st, body.contains("missing user id")),
                (401, true),
                "{path}: unsigned user header"
            );
            let (st, _) = call(
                path,
                &[svc_token(), ("x-gateway-identity", "forged.token.x".into())],
            )
            .await;
            assert_eq!(st, 403, "{path}: forged gateway identity");
        }
    }

    #[tokio::test]
    async fn health_and_metrics_stay_open_but_refuse_forged_identity() {
        assert_eq!(call("/metrics", &[]).await.0, 200);
        assert_eq!(
            call(
                "/health",
                &[("x-gateway-identity", "forged.token.x".into())]
            )
            .await
            .0,
            403
        );
    }

    #[tokio::test]
    async fn internal_routes_need_the_service_token_only() {
        assert_eq!(
            call("/api/v1/internal/housekeeping/purge", &[]).await.0,
            401
        );
        assert_eq!(
            call(
                "/api/v1/internal/recordings/s1/verify",
                &[("x-user-id", "u".into())]
            )
            .await
            .0,
            401
        );
    }

    /// Writing and purging recordings needs the one right service's own signature.
    #[tokio::test]
    async fn recording_writes_need_the_right_signed_caller() {
        let signed = |iss: &str, key: &str, callee: &str| {
            let (k, v) = sr_servicetoken::reader::read_header(iss, callee, key, None).unwrap().unwrap();
            (k, v)
        };
        for (path, svc, key, other, other_key) in [
            ("/api/v1/internal/recordings", "terminal-service", TERM_PRIV, "automation-service", AUTO_PRIV),
            ("/api/v1/internal/housekeeping/purge", "automation-service", AUTO_PRIV, "terminal-service", TERM_PRIV),
            ("/api/v1/internal/housekeeping/tier", "automation-service", AUTO_PRIV, "terminal-service", TERM_PRIV),
        ] {
            assert_eq!(send("POST", path, &[svc_token()]).await.0, 403, "{path}: shared token alone");
            for bad in [
                signed(other, other_key, SERVICE),
                signed(svc, other_key, SERVICE),
                signed(svc, key, "identity-service"),
            ] {
                assert_eq!(send("POST", path, &[svc_token(), bad]).await.0, 403, "{path}");
            }
            assert_eq!(send("POST", path, &[signed(svc, key, SERVICE)]).await.0, 401, "{path}: no service token");
            // Accepted: the request reaches the handler (no body or no database there).
            let st = send("POST", path, &[svc_token(), signed(svc, key, SERVICE)]).await.0;
            assert!(![401, 403, 503].contains(&st), "{path}: {st}");
        }
    }

    /// A long session is stored like a short one (this answered 413 above 2 MB).
    #[tokio::test]
    async fn a_large_recording_is_not_refused_for_its_size() {
        let frames: Vec<Value> = (0..2000).map(|i| json!({"t": i, "d": "x".repeat(4096)})).collect();
        let body = json!({"session_id": "s1", "frames": frames, "duration_seconds": 1.0}).to_string();
        assert!(body.len() > 8_000_000);
        let caller = sr_servicetoken::reader::read_header("terminal-service", SERVICE, TERM_PRIV, None).unwrap().unwrap();
        let (st, answer) = send_body(
            "POST",
            "/api/v1/internal/recordings",
            &[svc_token(), caller, ("content-type", "application/json".into())],
            Body::from(body),
        )
        .await;
        // read in full; there is no database here to store it in
        assert_eq!(st, 500, "{answer}");
    }
}
