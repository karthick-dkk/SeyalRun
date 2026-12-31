//! Settings (app/config.py) and the shared application state.

use serde_json::Value;
use sqlx::PgPool;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "posture-service";

#[derive(Clone)]
pub struct Cfg {
    pub service_jwt_secret: String,
    pub gateway_signing_pub: String,
    pub posture_signing_key: String,
    pub identity_service_url: String,
    pub inventory_service_url: String,
    pub automation_service_url: String,
    pub zabbix_integration_service_url: String,
    pub posture_feed_trusted_keys: String,
    pub posture_feed_trusted_keys_file: String,
    pub posture_feed_max_bytes: i64,
    pub posture_feed_max_unpacked_bytes: i64,
    pub posture_feed_max_members: i64,
    pub posture_data_dir: String,
    pub posture_stale_hours: i64,
    pub posture_poll_interval_seconds: i64,
    pub posture_forget_hosts_seconds: i64,
    pub posture_collect_timeout_minutes: i64,
    pub posture_feed_stale_days: i64,
    pub posture_scan_max_bytes: i64,
    pub posture_scan_max_records: i64,
    pub posture_rollout_tick_seconds: i64,
    pub posture_step_timeout_minutes: i64,
    pub posture_policy_check_time: String,
    pub posture_policy_check_timezone: String,
    pub posture_policy_check_stagger_seconds: i64,
    pub posture_policy_run_timeout_minutes: i64,
}

/// What the audit middleware collects while a handler runs (`request.state.audit` / `audited`).
#[derive(Default)]
pub struct AuditState {
    pub details: Option<serde_json::Map<String, Value>>,
    pub audited: bool,
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub started: Instant,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    /// integration-state cache: (fetched at, value)
    pub integ: Mutex<Option<(Instant, Value)>>,
}
pub type S = Arc<AppState>;

impl AppState {
    pub fn new(db: PgPool, cfg: Cfg) -> Self {
        AppState {
            db,
            cfg,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .expect("http client"),
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            integ: Mutex::new(None),
        }
    }

    pub fn count_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// `mint("posture-service", aud, SERVICE_JWT_SECRET, subject=...)`.
    pub fn mint(&self, aud: &str, subject: Option<&str>) -> String {
        sr_servicetoken::mint(SERVICE, aud, &self.cfg.service_jwt_secret, 60, subject)
            .unwrap_or_default()
    }

    /// `_token(audience, subject)` of clients.py: the service token plus the signed-caller /
    /// read header the callee wants.
    pub fn headers_for(&self, aud: &str, subject: Option<&str>) -> Vec<(&'static str, String)> {
        let mut h = vec![("X-Service-Token", self.mint(aud, subject))];
        if aud == "automation-service" {
            if let Ok(Some(x)) = sr_servicetoken::signed::caller_header(
                SERVICE,
                sr_servicetoken::signed::AUTOMATION_INTERNAL_AUDIENCE,
                &self.cfg.posture_signing_key,
                subject,
            ) {
                h.push(x);
            }
        } else if aud == "inventory-service" {
            if let Ok(Some(x)) = sr_servicetoken::reader::read_header(
                SERVICE,
                "inventory-service",
                &self.cfg.posture_signing_key,
                subject,
            ) {
                h.push(x);
            }
        }
        h
    }
}

pub fn now_utc() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

/// Python's `datetime.isoformat()` for an aware UTC datetime.
pub fn iso(dt: &chrono::DateTime<chrono::Utc>) -> String {
    let micros = dt.timestamp_subsec_micros();
    if micros == 0 {
        dt.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        dt.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
    }
}
