//! Settings (app/config.py), shared state, the Redis handle and the calls every part of the
//! service makes to its neighbours (credential headers, service tokens, the audit forwarder).

use crate::exec::Registry;
use crate::fapi::{Fail, Res};
use redis::aio::ConnectionManager;
use serde_json::Value;
use sqlx::PgPool;
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "automation-service";

#[derive(Clone)]
pub struct Cfg {
    pub service_jwt_secret: String,
    /// Public half of api-gateway's key: X-User-* headers are trusted only when signed with it.
    pub gateway_signing_pub: String,
    /// Ed25519 key that signs this service's calls to inventory's credential secret route.
    pub automation_signing_key: String,
    /// Public halves of the keys that sign calls to this service's /internal endpoints
    /// (identity, inventory, zabbix-integration, posture); only the configured ones.
    pub caller_pubs: BTreeMap<String, String>,
    pub identity_service_url: String,
    pub inventory_service_url: String,
    pub recording_service_url: String,
    pub redis_url: String,
    pub job_exec_timeout_seconds: i64,
    pub max_output_lines: i64,
    pub ssh_known_hosts_path: String,
    pub es_url: String,
    pub es_index_prefix: String,
}

pub struct Redis {
    client: Option<redis::Client>,
    conn: tokio::sync::Mutex<Option<ConnectionManager>>,
}

impl Redis {
    pub fn new(url: &str) -> Self {
        Redis {
            client: redis::Client::open(url).ok(),
            conn: tokio::sync::Mutex::new(None),
        }
    }
    pub fn client(&self) -> Option<redis::Client> {
        self.client.clone()
    }
    /// A connection, or the unhandled error Python's redis client would have raised.
    pub async fn get(&self) -> Res<ConnectionManager> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_ref() {
            return Ok(c.clone());
        }
        let client = self.client.as_ref().ok_or(Fail::Unhandled)?;
        let c = tokio::time::timeout(
            Duration::from_secs(5),
            ConnectionManager::new(client.clone()),
        )
        .await
        .map_err(|_| Fail::Unhandled)?
        .map_err(|_| {
            tracing::error!(target: "app.runner", "redis connect failed");
            Fail::Unhandled
        })?;
        *g = Some(c.clone());
        Ok(c)
    }
    /// `PUBLISH channel message`.
    pub async fn publish(&self, channel: &str, message: &str) -> Res<()> {
        let mut c = self.get().await?;
        redis::cmd("PUBLISH")
            .arg(channel)
            .arg(message)
            .query_async::<i64>(&mut c)
            .await
            .map(|_| ())
            .map_err(|_| Fail::Unhandled)
    }
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub redis: Redis,
    pub started: Instant,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    /// Runs with a task behind them in THIS process (runner.LIVE_RUNS).
    pub live_runs: Mutex<HashSet<String>>,
    /// The executor registry (discover_plugins result), set once at startup.
    pub executors: OnceLock<Registry>,
    /// integration_state cache: (fetched at, value).
    pub integration: Mutex<(Option<Instant>, Option<Value>)>,
}
pub type S = Arc<AppState>;

impl AppState {
    pub fn new(db: PgPool, cfg: Cfg) -> Self {
        let redis = Redis::new(&cfg.redis_url);
        AppState {
            db,
            cfg,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
            redis,
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            live_runs: Mutex::new(HashSet::new()),
            executors: OnceLock::new(),
            integration: Mutex::new((None, None)),
        }
    }

    pub fn count_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// `mint("automation-service", aud, SERVICE_JWT_SECRET)`.
    pub fn token(&self, aud: &str) -> String {
        sr_servicetoken::mint(SERVICE, aud, &self.cfg.service_jwt_secret, 60, None)
            .unwrap_or_default()
    }

    /// `mint(..., subject=...)`.
    pub fn token_for(&self, aud: &str, subject: Option<&str>) -> String {
        sr_servicetoken::mint(SERVICE, aud, &self.cfg.service_jwt_secret, 60, subject)
            .unwrap_or_default()
    }

    /// credcaller.caller_headers(subject): X-Caller-Token for inventory's credential secret
    /// route; no key -> no header (inventory then refuses with 403).
    pub fn caller_headers(&self, subject: Option<&str>) -> Vec<(&'static str, String)> {
        sr_servicetoken::signed::caller_header(
            SERVICE,
            sr_servicetoken::signed::CREDENTIAL_AUDIENCE,
            &self.cfg.automation_signing_key,
            subject,
        )
        .ok()
        .flatten()
        .into_iter()
        .collect()
    }

    pub fn is_live(&self, run_id: &str) -> bool {
        self.live_runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(run_id)
    }
    pub fn live_add(&self, run_id: &str) {
        self.live_runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(run_id.to_string());
    }
    pub fn live_remove(&self, run_id: &str) {
        self.live_runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(run_id);
    }
    pub fn registry(&self) -> &Registry {
        self.executors.get().expect("executor registry")
    }
}

/// httpx's exception class name for a reqwest error (used in messages some routes echo).
pub fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        if e.is_connect() {
            "ConnectTimeout"
        } else {
            "ReadTimeout"
        }
    } else if e.is_connect() {
        "ConnectError"
    } else if e.is_decode() || e.is_body() {
        "ReadError"
    } else {
        "RemoteProtocolError"
    }
}
