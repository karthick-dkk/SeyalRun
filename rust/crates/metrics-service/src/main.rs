//! Rust port of core/services/metrics-service: the read-only dashboard aggregator
//! across the four SeyalRun databases.
//!
//! Same port (8107), routes, headers, status codes, JSON bodies (key order included)
//! and `detail` texts as the FastAPI service; it reads only the `v_metrics_*` views
//! (core/tests/test_metrics_views_contract.py). Logs go to stdout and to LOG_PATH as
//! JSON lines in libs/securelog's shape.

mod log;

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{on, MethodFilter},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgConnection, PgPoolOptions, PgSslMode},
    PgPool, Row,
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

const SERVICE: &str = "metrics-service";
/// Logger name Python uses for these messages (`logging.getLogger(__name__)` in app/main.py).
const LOGGER: &str = "app.main";

struct Cfg {
    service_jwt_secret: String,
    /// Public half of api-gateway's key: X-User-* headers are trusted only when signed with it.
    gateway_signing_pub: String,
    weak_credential_threshold: i32,
    dashboard_cache_ttl_seconds: i64,
}

struct Dbs {
    identity: PgPool,
    inventory: PgPool,
    terminal: PgPool,
    automation: PgPool,
}

struct AppState {
    dbs: Dbs,
    cfg: Cfg,
    started: Instant,
    requests: AtomicU64,
    errors: AtomicU64,
    /// Dashboard payload cache (E2): the dashboard is global, one short-TTL entry serves everyone.
    cache: Mutex<Option<(Instant, String)>>,
}
type S = Arc<AppState>;

fn env(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}

/// Numeric setting: an unparsable value refuses to start (pydantic would), never a silent default.
fn env_num<T: std::str::FromStr>(k: &str, d: T) -> T {
    match std::env::var(k).ok().filter(|v| !v.is_empty()) {
        None => d,
        Some(v) => v.trim().parse().unwrap_or_else(|_| {
            eprintln!("Refusing to start: {k} is not a valid number.");
            std::process::exit(1)
        }),
    }
}

fn require(k: &str) -> String {
    let v = std::env::var(k).unwrap_or_default();
    if v.trim().is_empty() {
        eprintln!("Refusing to start: required secret(s) unset or empty: {k}.");
        std::process::exit(1);
    }
    v
}

// ---- responses ------------------------------------------------------------

/// FastAPI/Starlette JSONResponse: compact separators, UTF-8 (ensure_ascii=False).
fn json_response(status: StatusCode, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"null".to_vec());
    raw_json(status, bytes)
}

fn raw_json(status: StatusCode, bytes: Vec<u8>) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response()
}

// FastAPI-shaped error: {"detail": "..."}
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json_response(self.0, &json!({ "detail": self.1 }))
    }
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
                    target: "libs.servicetoken.gateway",
                    "dropped identity headers sent without a gateway signature: {}",
                    dropped.join(",")
                );
            }
            next.run(req).await
        }
        Err(r) => {
            tracing::warn!(target: "libs.servicetoken.gateway", "refused a gateway identity token: {}", r.detail);
            // Python writes this body with plain json.dumps, so it has a space after the colon.
            let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
            let body = format!("{{\"detail\": {}}}", Value::String(r.detail));
            raw_json(status, body.into_bytes())
        }
    }
}

/// Header bytes as Python sees them (latin-1); None when absent.
fn header_latin1(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .map(|v| v.as_bytes().iter().map(|b| *b as char).collect())
}

/// `X-User-Id` survives only when api-gateway signed it (the identity layer above).
fn require_user(h: &HeaderMap) -> Result<(), ApiError> {
    match h.get("x-user-id") {
        Some(v) if !v.as_bytes().is_empty() => Ok(()),
        _ => Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "a signed-in user is required",
        )),
    }
}

/// A missing token is a 401 "missing service token" (not a 422), a bad one "invalid service token".
fn require_service_token(s: &AppState, h: &HeaderMap) -> Result<(), ApiError> {
    let tok = header_latin1(h, "x-service-token").unwrap_or_default();
    if tok.is_empty() {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "missing service token"));
    }
    sr_servicetoken::verify(&tok, SERVICE, &s.cfg.service_jwt_secret)
        .map(|_| ())
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "invalid service token"))
}

// ---- dashboard --------------------------------------------------------------

/// Python `datetime.isoformat()` of a UTC-aware value: microseconds only when non-zero.
fn iso(dt: DateTime<Utc>) -> String {
    if dt.timestamp_subsec_micros() == 0 {
        dt.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        dt.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
    }
}

fn iso_opt(dt: Option<DateTime<Utc>>) -> Value {
    dt.map_or(Value::Null, |d| Value::String(iso(d)))
}

/// Python `round()` of a float to an int: ties go to the even neighbour.
fn round_half_even(x: f64) -> i64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 && r % 2.0 != 0.0 {
        (r - x.signum()) as i64
    } else {
        r as i64
    }
}

/// The sub-object `k` of `m`, created when absent (Python `setdefault(k, {})`).
fn sub<'a>(m: &'a mut Map<String, Value>, k: &str) -> &'a mut Map<String, Value> {
    let v = m
        .entry(k.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !v.is_object() {
        *v = Value::Object(Map::new());
    }
    match v {
        Value::Object(o) => o,
        _ => unreachable!("an object was just ensured"),
    }
}

fn mark_degraded(result: &mut Map<String, Value>, panel: &str) {
    if let Some(Value::Array(a)) = result.get_mut("degraded") {
        if !a.iter().any(|x| x == panel) {
            a.push(json!(panel));
        }
    }
}

async fn scalar(c: &mut PgConnection, sql: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(sql).fetch_one(&mut *c).await
}
async fn scalar_ts(c: &mut PgConnection, sql: &str, ts: DateTime<Utc>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(sql)
        .bind(ts)
        .fetch_one(&mut *c)
        .await
}

async fn inventory_panel(
    db: &PgPool,
    now: DateTime<Utc>,
    weak_threshold: i32,
) -> Result<(Value, Value), sqlx::Error> {
    let mut c = db.acquire().await?;
    let c = &mut *c;
    let total = scalar(c, "SELECT COUNT(*) FROM v_metrics_hosts").await?;
    let enabled = scalar(
        c,
        "SELECT COUNT(*) FROM v_metrics_hosts WHERE enabled = true",
    )
    .await?;
    let reachable = scalar(
        c,
        "SELECT COUNT(*) FROM v_metrics_hosts WHERE is_reachable = true",
    )
    .await?;
    let cred_total = scalar(c, "SELECT COUNT(*) FROM v_metrics_credentials").await?;
    let weak = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM v_metrics_credentials WHERE strength_score IS NOT NULL AND strength_score < $1",
    )
    .bind(weak_threshold)
    .fetch_one(&mut *c)
    .await?;
    let rotation_due = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_rotation_policies WHERE enabled = true AND next_rotation_due IS NOT NULL AND next_rotation_due <= $1",
        now,
    )
    .await?;
    Ok((
        json!({"total": total, "enabled": enabled, "reachable": reachable}),
        json!({"total": cred_total, "weak": weak, "rotation_due": rotation_due}),
    ))
}

async fn sessions_panel(
    db: &PgPool,
    cutoff_24h: DateTime<Utc>,
) -> Result<(Value, Value), sqlx::Error> {
    let mut c = db.acquire().await?;
    let c = &mut *c;
    let active = scalar(
        c,
        "SELECT COUNT(*) FROM v_metrics_ssh_sessions WHERE status = 'active'",
    )
    .await?;
    let last24h = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_ssh_sessions WHERE started_at >= $1",
        cutoff_24h,
    )
    .await?;
    let failed24h = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_ssh_sessions WHERE status IN ('error','terminated') AND started_at >= $1",
        cutoff_24h,
    )
    .await?;
    let sessions = json!({"active": active, "last_24h": last24h, "failed_24h": failed24h});
    // A failing ACL query leaves the panel up with an empty list (as Python).
    let acl = match sqlx::query(
        "SELECT c.command_text, c.executed_at, s.username, s.host_name \
         FROM v_metrics_session_commands c JOIN v_metrics_ssh_sessions s ON s.id = c.session_id \
         WHERE c.action IN ('deny','denied_by_default') ORDER BY c.executed_at DESC LIMIT 10",
    )
    .fetch_all(&mut *c)
    .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| -> Result<Value, sqlx::Error> {
                Ok(json!({
                    "command": r.try_get::<Option<String>, _>(0)?,
                    "ts": iso_opt(r.try_get::<Option<DateTime<Utc>>, _>(1)?),
                    "user": r.try_get::<Option<String>, _>(2)?,
                    "host": r.try_get::<Option<String>, _>(3)?,
                }))
            })
            .collect::<Result<Vec<Value>, _>>()?,
        Err(_) => vec![],
    };
    Ok((sessions, Value::Array(acl)))
}

async fn compute_dashboard(s: &AppState) -> Value {
    let now = Utc::now();
    let cutoff_24h = now - Duration::hours(24);
    let week_cutoff = now - Duration::days(7);
    let today0 = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map_or(now, |t| t.and_utc());

    // Per-panel degraded tracking: a DB outage marks the affected panel degraded
    // instead of returning a fake zero that looks like real "all quiet" data.
    let mut result: Map<String, Value> = Map::new();
    result.insert("degraded".into(), json!([]));

    // Hosts + credentials from the inventory DB
    match inventory_panel(&s.dbs.inventory, now, s.cfg.weak_credential_threshold).await {
        Ok((hosts, creds)) => {
            result.insert("hosts".into(), hosts);
            result.insert("credentials".into(), creds);
        }
        Err(e) => {
            tracing::warn!(target: LOGGER, "inventory metrics degraded: {e}");
            mark_degraded(&mut result, "inventory");
            result.insert(
                "hosts".into(),
                json!({"total": 0, "enabled": 0, "reachable": 0, "degraded": true}),
            );
            result.insert(
                "credentials".into(),
                json!({"total": 0, "weak": 0, "rotation_due": 0, "degraded": true}),
            );
        }
    }

    // Sessions + ACL blocks from the terminal DB
    match sessions_panel(&s.dbs.terminal, cutoff_24h).await {
        Ok((sessions, acl)) => {
            result.insert("sessions".into(), sessions);
            result.insert("acl_blocks".into(), acl);
        }
        Err(e) => {
            tracing::warn!(target: LOGGER, "sessions metrics degraded: {e}");
            mark_degraded(&mut result, "sessions");
            result.insert(
                "sessions".into(),
                json!({"active": 0, "last_24h": 0, "failed_24h": 0, "degraded": true}),
            );
            result.insert("acl_blocks".into(), json!([]));
        }
    }

    // Job runs from the automation DB
    if let Err(e) = jobs_panel(&s.dbs.automation, &mut result, cutoff_24h).await {
        tracing::warn!(target: LOGGER, "jobs metrics degraded: {e}");
        mark_degraded(&mut result, "jobs");
        let jobs = sub(&mut result, "jobs");
        jobs.insert(
            "last_24h".into(),
            json!({"success": 0, "failed": 0, "running": 0}),
        );
        jobs.insert("degraded".into(), json!(true));
        result.insert("schedules".into(), json!({"upcoming": []}));
    }

    // Rich dashboard extras
    sub(&mut result, "jobs");
    let day_keys: Vec<String> = (0..7)
        .rev()
        .map(|i| {
            (now.date_naive() - Duration::days(i))
                .format("%Y-%m-%d")
                .to_string()
        })
        .collect();
    let mut activity: Vec<(i64, i64)> = vec![(0, 0); 7];

    if let Err(e) = jobs_detail(
        &s.dbs.automation,
        &mut result,
        &day_keys,
        &mut activity,
        today0,
        week_cutoff,
    )
    .await
    {
        tracing::warn!(target: LOGGER, "jobs detail degraded: {e}");
        mark_degraded(&mut result, "jobs");
        for k in ["recent_jobs", "top_playbooks", "recent_failures"] {
            result.entry(k.to_string()).or_insert_with(|| json!([]));
        }
    }

    if let Err(e) = sessions_detail(
        &s.dbs.terminal,
        &mut result,
        &day_keys,
        &mut activity,
        week_cutoff,
    )
    .await
    {
        tracing::warn!(target: LOGGER, "active sessions degraded: {e}");
        mark_degraded(&mut result, "sessions");
        result
            .entry("active_sessions".to_string())
            .or_insert_with(|| json!([]));
    }

    let act: Vec<Value> = day_keys
        .iter()
        .zip(&activity)
        .map(|(k, (j, se))| json!({"date": k, "jobs": j, "sessions": se}))
        .collect();
    result.insert("activity_7d".into(), Value::Array(act));
    Value::Object(result)
}

/// First jobs block: counts for the last 24h and the upcoming schedules. Fills `result`
/// as it goes, so a failure halfway leaves the same partial state Python does.
async fn jobs_panel(
    db: &PgPool,
    result: &mut Map<String, Value>,
    cutoff_24h: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let mut c = db.acquire().await?;
    let c = &mut *c;
    for st in ["success", "failed", "running"] {
        let n = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM v_metrics_job_runs WHERE status = $1 AND started_at >= $2",
        )
        .bind(st)
        .bind(cutoff_24h)
        .fetch_one(&mut *c)
        .await?;
        let jobs = sub(result, "jobs");
        sub(jobs, "last_24h").insert(st.into(), json!(n));
    }
    let rows = sqlx::query(
        "SELECT name, next_run_at FROM v_metrics_schedules WHERE enabled = true ORDER BY next_run_at LIMIT 5",
    )
    .fetch_all(&mut *c)
    .await?;
    sub(result, "jobs");
    let upcoming: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "name": r.try_get::<Option<String>, _>(0)?,
                "next_run_at": iso_opt(r.try_get::<Option<DateTime<Utc>>, _>(1)?),
            }))
        })
        .collect::<Result<Vec<Value>, _>>()?;
    result.insert("schedules".into(), json!({ "upcoming": upcoming }));
    Ok(())
}

async fn jobs_detail(
    db: &PgPool,
    result: &mut Map<String, Value>,
    day_keys: &[String],
    activity: &mut [(i64, i64)],
    today0: DateTime<Utc>,
    week_cutoff: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let mut c = db.acquire().await?;
    let c = &mut *c;
    let jobs_today = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE started_at >= $1",
        today0,
    )
    .await?;
    let jobs_week = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE started_at >= $1",
        week_cutoff,
    )
    .await?;
    let ok_week = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE status='success' AND started_at >= $1",
        week_cutoff,
    )
    .await?;
    let failed_week = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE status IN ('failed','error') AND started_at >= $1",
        week_cutoff,
    )
    .await?;
    let manual = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE triggered_by LIKE 'user:%' AND started_at >= $1",
        week_cutoff,
    )
    .await?;
    let auto = scalar_ts(
        c,
        "SELECT COUNT(*) FROM v_metrics_job_runs WHERE triggered_by NOT LIKE 'user:%' AND started_at >= $1",
        week_cutoff,
    )
    .await?;
    let done = ok_week + failed_week;
    let rate = if done > 0 {
        round_half_even(100.0 * ok_week as f64 / done as f64)
    } else {
        100
    };
    {
        let jobs = sub(result, "jobs");
        jobs.insert("today".into(), json!(jobs_today));
        jobs.insert("week".into(), json!(jobs_week));
        jobs.insert("ok_week".into(), json!(ok_week));
        jobs.insert("failed_week".into(), json!(failed_week));
        jobs.insert("success_rate".into(), json!(rate));
        jobs.insert("manual".into(), json!(manual));
        jobs.insert("auto".into(), json!(auto));
    }
    let rows = sqlx::query(
        "SELECT r.id, r.status, r.triggered_by, r.started_at, COALESCE(t.name, r.job_template_id) \
         FROM v_metrics_job_runs r LEFT JOIN v_metrics_job_templates t ON t.id=r.job_template_id \
         ORDER BY r.started_at DESC LIMIT 6",
    )
    .fetch_all(&mut *c)
    .await?;
    let recent: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Option<String>, _>(0)?,
                "status": r.try_get::<Option<String>, _>(1)?,
                "triggered_by": r.try_get::<Option<String>, _>(2)?,
                "ts": iso_opt(r.try_get::<Option<DateTime<Utc>>, _>(3)?),
                "playbook": r.try_get::<Option<String>, _>(4)?,
            }))
        })
        .collect::<Result<Vec<Value>, _>>()?;
    result.insert("recent_jobs".into(), Value::Array(recent));
    let rows = sqlx::query(
        "SELECT COALESCE(t.name, r.job_template_id) n, COUNT(*) c FROM v_metrics_job_runs r \
         LEFT JOIN v_metrics_job_templates t ON t.id=r.job_template_id GROUP BY n ORDER BY c DESC LIMIT 5",
    )
    .fetch_all(&mut *c)
    .await?;
    let top: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "name": r.try_get::<Option<String>, _>(0)?,
                "runs": r.try_get::<i64, _>(1)?,
            }))
        })
        .collect::<Result<Vec<Value>, _>>()?;
    result.insert("top_playbooks".into(), Value::Array(top));
    let rows = sqlx::query(
        "SELECT COALESCE(t.name, '(deleted)'), r.started_at FROM v_metrics_job_runs r \
         LEFT JOIN v_metrics_job_templates t ON t.id=r.job_template_id WHERE r.status IN ('failed','error') \
         ORDER BY r.started_at DESC LIMIT 5",
    )
    .fetch_all(&mut *c)
    .await?;
    let failures: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "playbook": r.try_get::<Option<String>, _>(0)?,
                "ts": iso_opt(r.try_get::<Option<DateTime<Utc>>, _>(1)?),
            }))
        })
        .collect::<Result<Vec<Value>, _>>()?;
    result.insert("recent_failures".into(), Value::Array(failures));
    let rows = sqlx::query(
        "SELECT to_char(date_trunc('day', started_at),'YYYY-MM-DD') d, COUNT(*) FROM v_metrics_job_runs \
         WHERE started_at >= $1 GROUP BY d",
    )
    .bind(week_cutoff)
    .fetch_all(&mut *c)
    .await?;
    for r in rows {
        let d = r.try_get::<Option<String>, _>(0)?;
        let n = r.try_get::<i64, _>(1)?;
        if let Some(d) = d {
            if let Some(i) = day_keys.iter().position(|k| *k == d) {
                activity[i].0 = n;
            }
        }
    }
    Ok(())
}

async fn sessions_detail(
    db: &PgPool,
    result: &mut Map<String, Value>,
    day_keys: &[String],
    activity: &mut [(i64, i64)],
    week_cutoff: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let mut c = db.acquire().await?;
    let c = &mut *c;
    let rows = sqlx::query(
        "SELECT username, host_name, started_at FROM v_metrics_ssh_sessions WHERE status='active' ORDER BY started_at DESC LIMIT 10",
    )
    .fetch_all(&mut *c)
    .await?;
    let active: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "user": r.try_get::<Option<String>, _>(0)?,
                "host": r.try_get::<Option<String>, _>(1)?,
                "since": iso_opt(r.try_get::<Option<DateTime<Utc>>, _>(2)?),
            }))
        })
        .collect::<Result<Vec<Value>, _>>()?;
    result.insert("active_sessions".into(), Value::Array(active));
    let rows = sqlx::query(
        "SELECT to_char(date_trunc('day', started_at),'YYYY-MM-DD') d, COUNT(*) FROM v_metrics_ssh_sessions \
         WHERE started_at >= $1 GROUP BY d",
    )
    .bind(week_cutoff)
    .fetch_all(&mut *c)
    .await?;
    for r in rows {
        let d = r.try_get::<Option<String>, _>(0)?;
        let n = r.try_get::<i64, _>(1)?;
        if let Some(d) = d {
            if let Some(i) = day_keys.iter().position(|k| *k == d) {
                activity[i].1 = n;
            }
        }
    }
    Ok(())
}

async fn dashboard(State(s): State<S>, h: HeaderMap) -> Response {
    // The user check comes first (route-level dependency), then the service token.
    if let Err(e) = require_user(&h).and_then(|_| require_service_token(&s, &h)) {
        return e.into_response();
    }
    let ttl = s.cfg.dashboard_cache_ttl_seconds as f64;
    if let Ok(g) = s.cache.lock() {
        if let Some((at, body)) = g.as_ref() {
            if at.elapsed().as_secs_f64() < ttl {
                return raw_json(StatusCode::OK, body.clone().into_bytes());
            }
        }
    }
    let result = compute_dashboard(&s).await;
    let body = serde_json::to_string(&result).unwrap_or_else(|_| "null".into());
    if let Ok(mut g) = s.cache.lock() {
        *g = Some((Instant::now(), body.clone()));
    }
    raw_json(StatusCode::OK, body.into_bytes())
}

async fn health() -> Response {
    json_response(StatusCode::OK, &json!({"status": "ok"}))
}

async fn metrics(State(s): State<S>) -> Response {
    // round(time.time() - started, 2)
    let up = (s.started.elapsed().as_secs_f64() * 100.0).round() / 100.0;
    json_response(
        StatusCode::OK,
        &json!({
            "requests_total": s.requests.load(Ordering::Relaxed),
            "errors_total": s.errors.load(Ordering::Relaxed),
            "uptime_seconds": up,
        }),
    )
}

// ---- routing as FastAPI/Starlette answers it ---------------------------------

const ROUTES: [&str; 3] = ["/api/v1/metrics/dashboard", "/health", "/metrics"];

/// 405 for a known path with another method (FastAPI: Allow lists the declared methods).
async fn method_not_allowed() -> Response {
    let mut r = ApiError(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed").into_response();
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET"));
    r
}

/// Unknown path: Starlette's `redirect_slashes` first (307 to the path with the trailing slash
/// stripped or added when that one exists), else FastAPI's 404.
async fn not_found(req: Request) -> Response {
    let path = req.uri().path();
    let alt = if path.ends_with('/') {
        path.trim_end_matches('/').to_string()
    } else {
        format!("{path}/")
    };
    if ROUTES.contains(&alt.as_str()) && req.method() != Method::CONNECT {
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let host = req
            .headers()
            .get(header::HOST)
            .map(|v| v.as_bytes().iter().map(|b| *b as char).collect::<String>());
        let loc = match host {
            Some(h) => format!("http://{h}{alt}{query}"),
            None => format!("{alt}{query}"),
        };
        if let Ok(v) = HeaderValue::from_str(&loc) {
            let mut r = Response::new(axum::body::Body::empty());
            *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
            r.headers_mut().insert(header::LOCATION, v);
            return r;
        }
    }
    ApiError(StatusCode::NOT_FOUND, "Not Found").into_response()
}

fn app(state: S) -> Router {
    Router::new()
        .route(
            "/api/v1/metrics/dashboard",
            on(MethodFilter::GET, dashboard)
                .head(method_not_allowed)
                .fallback(method_not_allowed),
        )
        .route(
            "/health",
            on(MethodFilter::GET, health)
                .head(method_not_allowed)
                .fallback(method_not_allowed),
        )
        .route(
            "/metrics",
            on(MethodFilter::GET, metrics)
                .head(method_not_allowed)
                .fallback(method_not_allowed),
        )
        .fallback(not_found)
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

fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let ok = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 8107)),
        std::time::Duration::from_secs(3),
    )
    .and_then(|mut c| {
        c.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        c.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
        let mut b = String::new();
        c.read_to_string(&mut b)?;
        Ok(b.starts_with("HTTP/1.1 200") || b.starts_with("HTTP/1.0 200"))
    })
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

fn pool(db_name: &str, ssl: PgSslMode, password: &str) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&env("DB_HOST", "localhost"))
        .port(env_num("DB_PORT", 5432u16))
        .username(&env("DB_USER", "seyalrun"))
        .password(password)
        .database(db_name)
        .ssl_mode(ssl);
    // Python: pool_size 10 + max_overflow 20, pre-ping. sqlx keeps retrying a refused connection
    // until the acquire timeout, where asyncpg fails at once; keep that wait short so a dead
    // database degrades its panels in seconds instead of hanging the dashboard.
    PgPoolOptions::new()
        .max_connections(30)
        .acquire_timeout(std::time::Duration::from_secs(env_num(
            "DB_ACQUIRE_TIMEOUT_SECONDS",
            2u64,
        )))
        .connect_lazy_with(opts)
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        healthcheck();
    }
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
        tracing_subscriber::registry()
            .with(EnvFilter::new(env("LOG_LEVEL", "info").to_lowercase()))
            .with(log::JsonLines::new(
                SERVICE,
                &env("LOG_PATH", "/var/log/seyalrun/metrics-service.jsonl"),
            ))
            .init();
    }
    if env("DB_ENGINE", "postgres") != "postgres" {
        eprintln!("Refusing to start: this build supports DB_ENGINE=postgres only.");
        std::process::exit(1);
    }
    let ssl = match env("DB_SSLMODE", "require").as_str() {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => PgSslMode::Require,
    };
    let password = require("DB_PASSWORD");
    let state = Arc::new(AppState {
        dbs: Dbs {
            identity: pool(
                &env("IDENTITY_DB_NAME", "seyalrun_identity"),
                ssl,
                &password,
            ),
            inventory: pool(
                &env("INVENTORY_DB_NAME", "seyalrun_inventory"),
                ssl,
                &password,
            ),
            terminal: pool(
                &env("TERMINAL_DB_NAME", "seyalrun_terminal"),
                ssl,
                &password,
            ),
            automation: pool(
                &env("AUTOMATION_DB_NAME", "seyalrun_automation"),
                ssl,
                &password,
            ),
        },
        cfg: Cfg {
            service_jwt_secret: require("SERVICE_JWT_SECRET"),
            gateway_signing_pub: env("GATEWAY_SIGNING_PUB", ""),
            weak_credential_threshold: env_num("WEAK_CREDENTIAL_THRESHOLD", 2),
            dashboard_cache_ttl_seconds: env_num("DASHBOARD_CACHE_TTL_SECONDS", 30),
        },
        started: Instant::now(),
        requests: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        cache: Mutex::new(None),
    });
    // Prewarm all four pools so the first dashboard call is not a cold start. Best effort:
    // an unready database must never stop startup, the dashboard degrades per panel.
    let d = &state.dbs;
    for (name, db) in [
        (env("IDENTITY_DB_NAME", "seyalrun_identity"), &d.identity),
        (env("INVENTORY_DB_NAME", "seyalrun_inventory"), &d.inventory),
        (env("TERMINAL_DB_NAME", "seyalrun_terminal"), &d.terminal),
        (
            env("AUTOMATION_DB_NAME", "seyalrun_automation"),
            &d.automation,
        ),
    ] {
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sqlx::query("SELECT 1").execute(db),
        )
        .await;
        match r {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(target: LOGGER, "prewarm {name} failed: {e}"),
            Err(_) => tracing::warn!(target: LOGGER, "prewarm {name} failed: timed out"),
        }
    }
    let listener = match tokio::net::TcpListener::bind(env("BIND", "0.0.0.0:8107")).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = axum::serve(listener, app(state)).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use tower::ServiceExt;

    const SECRET: &str = "test-secret";
    // api-gateway's public key from the seeded vectors (rust/crates/sr-servicetoken/tests/vectors).
    const GW_PUB: &str = "MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";

    /// Pools that point at a closed port: every panel degrades at once, like a full DB outage.
    fn dead_pool() -> PgPool {
        PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy_with(
                PgConnectOptions::new()
                    .host("127.0.0.1")
                    .port(1)
                    .database("x")
                    .ssl_mode(PgSslMode::Disable),
            )
    }

    fn state(ttl: i64) -> S {
        Arc::new(AppState {
            dbs: Dbs {
                identity: dead_pool(),
                inventory: dead_pool(),
                terminal: dead_pool(),
                automation: dead_pool(),
            },
            cfg: Cfg {
                service_jwt_secret: SECRET.into(),
                gateway_signing_pub: GW_PUB.into(),
                weak_credential_threshold: 2,
                dashboard_cache_ttl_seconds: ttl,
            },
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            cache: Mutex::new(None),
        })
    }

    async fn send(
        st: &S,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
    ) -> (u16, HeaderMap, String) {
        let mut b = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let resp = app(st.clone())
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let hdrs = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, hdrs, String::from_utf8_lossy(&body).into_owned())
    }

    fn svc_token(aud: &str) -> (&'static str, String) {
        (
            "x-service-token",
            sr_servicetoken::mint("api-gateway", aud, SECRET, 60, None).unwrap(),
        )
    }

    const DASH: &str = "/api/v1/metrics/dashboard";

    #[tokio::test]
    async fn dashboard_needs_a_signed_user_before_the_token() {
        let st = state(0);
        // nothing at all: the user check answers first
        let (c, _, b) = send(&st, "GET", DASH, &[]).await;
        assert_eq!(
            (c, b.as_str()),
            (401, r#"{"detail":"a signed-in user is required"}"#)
        );
        // a valid service token alone is not a user
        let (c, _, b) = send(&st, "GET", DASH, &[svc_token("metrics-service")]).await;
        assert_eq!(
            (c, b.as_str()),
            (401, r#"{"detail":"a signed-in user is required"}"#)
        );
        // an unsigned X-User-Id is dropped by the identity layer, so it is no user either
        let (c, _, b) = send(
            &st,
            "GET",
            DASH,
            &[
                svc_token("metrics-service"),
                ("x-user-id", "attacker".into()),
            ],
        )
        .await;
        assert_eq!(
            (c, b.as_str()),
            (401, r#"{"detail":"a signed-in user is required"}"#)
        );
        // forged gateway identity fails closed
        let (c, _, b) = send(
            &st,
            "GET",
            DASH,
            &[
                svc_token("metrics-service"),
                ("x-gateway-identity", "forged.token.x".into()),
            ],
        )
        .await;
        assert_eq!(
            (c, b.as_str()),
            (403, r#"{"detail": "gateway identity not accepted"}"#)
        );
    }

    #[tokio::test]
    async fn identity_key_unset_refuses_a_token_with_503() {
        let st = state(0);
        let st = Arc::new(AppState {
            cfg: Cfg {
                gateway_signing_pub: String::new(),
                service_jwt_secret: SECRET.into(),
                weak_credential_threshold: 2,
                dashboard_cache_ttl_seconds: 0,
            },
            dbs: Dbs {
                identity: st.dbs.identity.clone(),
                inventory: st.dbs.inventory.clone(),
                terminal: st.dbs.terminal.clone(),
                automation: st.dbs.automation.clone(),
            },
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            cache: Mutex::new(None),
        });
        let (c, _, b) = send(
            &st,
            "GET",
            "/health",
            &[("x-gateway-identity", "a.b.c".into())],
        )
        .await;
        assert_eq!(
            (c, b.as_str()),
            (
                503,
                r#"{"detail": "gateway identity key is not configured"}"#
            )
        );
    }

    #[tokio::test]
    async fn user_then_token_checks_in_order() {
        let st = state(0);
        let mut h = HeaderMap::new();
        h.insert("x-user-id", "u1".parse().unwrap());
        let e = require_service_token(&st, &h).unwrap_err();
        assert_eq!(
            (e.0, e.1),
            (StatusCode::UNAUTHORIZED, "missing service token")
        );
        h.insert("x-service-token", "not-a-token".parse().unwrap());
        let e = require_service_token(&st, &h).unwrap_err();
        assert_eq!(
            (e.0, e.1),
            (StatusCode::UNAUTHORIZED, "invalid service token")
        );
        // a token minted for another service is refused (wrong audience)
        let (_, other) = svc_token("posture-service");
        h.insert("x-service-token", other.parse().unwrap());
        let e = require_service_token(&st, &h).unwrap_err();
        assert_eq!(e.1, "invalid service token");
        // wrong secret
        let bad = sr_servicetoken::mint("api-gateway", SERVICE, "other-secret", 60, None).unwrap();
        h.insert("x-service-token", bad.parse().unwrap());
        assert_eq!(
            require_service_token(&st, &h).unwrap_err().1,
            "invalid service token"
        );
        let (_, good) = svc_token(SERVICE);
        h.insert("x-service-token", good.parse().unwrap());
        assert!(require_service_token(&st, &h).is_ok());
        // non-ASCII bytes in the token header are an invalid token, not a crash
        h.insert(
            "x-service-token",
            HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert_eq!(
            require_service_token(&st, &h).unwrap_err().1,
            "invalid service token"
        );
    }

    #[tokio::test]
    async fn db_outage_degrades_every_panel_never_a_fake_zero() {
        let st = state(0);
        let (c, hd, b) = send_dash(&st).await;
        assert_eq!(c, 200);
        assert_eq!(hd.get("content-type").unwrap(), "application/json");
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["degraded"], json!(["inventory", "sessions", "jobs"]));
        assert_eq!(v["hosts"]["degraded"], json!(true));
        assert_eq!(v["credentials"]["degraded"], json!(true));
        assert_eq!(v["sessions"]["degraded"], json!(true));
        assert_eq!(v["jobs"]["degraded"], json!(true));
        assert_eq!(
            v["jobs"]["last_24h"],
            json!({"success": 0, "failed": 0, "running": 0})
        );
        assert_eq!(v["schedules"], json!({"upcoming": []}));
        for k in [
            "acl_blocks",
            "recent_jobs",
            "top_playbooks",
            "recent_failures",
            "active_sessions",
        ] {
            assert_eq!(v[k], json!([]), "{k}");
        }
        assert_eq!(v["activity_7d"].as_array().unwrap().len(), 7);
        // key order is Python's insertion order
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "degraded",
                "hosts",
                "credentials",
                "sessions",
                "acl_blocks",
                "jobs",
                "schedules",
                "recent_jobs",
                "top_playbooks",
                "recent_failures",
                "active_sessions",
                "activity_7d"
            ]
        );
    }

    async fn send_dash(st: &S) -> (u16, HeaderMap, String) {
        // The signed user header is what api-gateway would have put there.
        let (k, v) = sr_servicetoken::gateway::gateway_identity_header(
            SERVICE,
            &[("X-User-Id", "u1"), ("X-User-Role", "admin")],
            TEST_GW_PRIV,
            "GET",
            DASH,
        )
        .unwrap()
        .unwrap();
        send(st, "GET", DASH, &[svc_token(SERVICE), (k, v)]).await
    }

    // Private half of GW_PUB (seeded vector key of sr-servicetoken).
    const TEST_GW_PRIV: &str = "MC4CAQAwBQYDK2VwBCIEIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";

    #[tokio::test]
    async fn dashboard_is_cached_for_the_ttl() {
        let st = state(60);
        let (c1, _, b1) = send_dash(&st).await;
        let (c2, _, b2) = send_dash(&st).await;
        assert_eq!((c1, c2), (200, 200));
        assert_eq!(b1, b2);
        assert!(st.cache.lock().unwrap().is_some());
        let st0 = state(0);
        send_dash(&st0).await;
        let first = st0.cache.lock().unwrap().as_ref().map(|(t, _)| *t);
        send_dash(&st0).await;
        let second = st0.cache.lock().unwrap().as_ref().map(|(t, _)| *t);
        assert_ne!(first, second, "ttl 0 recomputes every time");
    }

    #[tokio::test]
    async fn health_metrics_and_fastapi_style_errors() {
        let st = state(0);
        let (c, hd, b) = send(&st, "GET", "/health", &[]).await;
        assert_eq!((c, b.as_str()), (200, r#"{"status":"ok"}"#));
        assert_eq!(hd.get("content-type").unwrap(), "application/json");
        let (_, _, m) = send(&st, "GET", "/metrics", &[]).await;
        let m: Value = serde_json::from_str(&m).unwrap();
        // /health, then this request itself
        assert_eq!(m["requests_total"], json!(2));
        assert_eq!(m["errors_total"], json!(0));
        assert!(m["uptime_seconds"].is_number());
        let (c, _, b) = send(&st, "GET", "/nope", &[]).await;
        assert_eq!((c, b.as_str()), (404, r#"{"detail":"Not Found"}"#));
        let (c, hd, b) = send(&st, "POST", "/health", &[]).await;
        assert_eq!((c, b.as_str()), (405, r#"{"detail":"Method Not Allowed"}"#));
        assert_eq!(hd.get("allow").unwrap(), "GET");
        let (c, _, _) = send(&st, "HEAD", "/health", &[]).await;
        assert_eq!(c, 405, "FastAPI does not answer HEAD on a GET route");
        let (c, hd, _) = send(&st, "GET", "/health/", &[("host", "h:1".into())]).await;
        assert_eq!(c, 307);
        assert_eq!(hd.get("location").unwrap(), "http://h:1/health");
    }

    #[test]
    fn isoformat_matches_python() {
        let t = DateTime::parse_from_rfc3339("2026-12-09T10:11:12Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(iso(t), "2026-12-09T10:11:12+00:00");
        let t = t + Duration::microseconds(120);
        assert_eq!(iso(t), "2026-12-09T10:11:12.000120+00:00");
    }

    #[test]
    fn round_is_bankers_like_python() {
        // round(12.5) == 12, round(13.5) == 14, round(2.5) == 2, round(0.5) == 0, round(66.666) == 67
        assert_eq!(round_half_even(12.5), 12);
        assert_eq!(round_half_even(13.5), 14);
        assert_eq!(round_half_even(2.5), 2);
        assert_eq!(round_half_even(0.5), 0);
        assert_eq!(round_half_even(66.666), 67);
        assert_eq!(round_half_even(100.0), 100);
        assert_eq!(round_half_even(0.0), 0);
    }
}
