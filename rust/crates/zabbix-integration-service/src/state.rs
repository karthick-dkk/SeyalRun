//! Settings (app/config.py), shared state, the Redis handle, the module switch
//! (libs/modules/client.py) and the upstream calls shared by several routes.

use crate::fapi::{Fail, Res};
use crate::pyval::{py_str, truthy};
use redis::aio::ConnectionManager;
use serde_json::Value;
use sqlx::PgPool;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "zabbix-integration-service";

#[derive(Clone)]
pub struct Cfg {
    pub service_jwt_secret: String,
    /// Public half of api-gateway's key: X-User-* headers are trusted only when signed with it.
    pub gateway_signing_pub: String,
    /// Ed25519 key signing this service's calls to automation-service /internal and the reads.
    pub zabbix_signing_key: String,
    pub automation_service_url: String,
    pub inventory_service_url: String,
    pub identity_service_url: String,
    pub zabbix_api_url: String,
    pub zabbix_api_token: String,
    pub zabbix_webhook_hmac_secret: String,
    pub job_exec_timeout_seconds: i64,
    pub webhook_rate_limit_per_minute: i64,
    pub webhook_replay_window_seconds: i64,
    pub zabbix_webhook_ip_allowlist: String,
    pub services_json: String,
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
            tracing::error!(target: "app.api.webhook", "redis connect failed");
            Fail::Unhandled
        })?;
        *g = Some(c.clone());
        Ok(c)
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
    modules: Mutex<(Option<HashSet<String>>, Option<Instant>)>,
    pub registry: tokio::sync::OnceCell<Vec<Value>>,
}
pub type S = Arc<AppState>;

impl AppState {
    pub fn new(db: PgPool, cfg: Cfg, redis_url: &str) -> Self {
        AppState {
            db,
            cfg,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
            redis: Redis::new(redis_url),
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            modules: Mutex::new((None, None)),
            registry: tokio::sync::OnceCell::new(),
        }
    }

    pub fn count_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// `mint(SERVICE, aud, SERVICE_JWT_SECRET)`.
    pub fn token(&self, aud: &str) -> String {
        sr_servicetoken::mint(SERVICE, aud, &self.cfg.service_jwt_secret, 60, None)
            .unwrap_or_default()
    }

    /// `caller_header(SERVICE, AUTOMATION_INTERNAL_AUDIENCE, ZABBIX_SIGNING_KEY)` (empty without a key).
    pub fn caller_header(&self) -> Option<(&'static str, String)> {
        sr_servicetoken::signed::caller_header(
            SERVICE,
            sr_servicetoken::signed::AUTOMATION_INTERNAL_AUDIENCE,
            &self.cfg.zabbix_signing_key,
            None,
        )
        .ok()
        .flatten()
    }

    /// `read_header(SERVICE, callee, ZABBIX_SIGNING_KEY)`.
    pub fn read_header(&self, callee: &str) -> Option<(&'static str, String)> {
        sr_servicetoken::reader::read_header(SERVICE, callee, &self.cfg.zabbix_signing_key, None)
            .ok()
            .flatten()
    }

    async fn fetch_disabled(&self) -> Option<HashSet<String>> {
        let url = format!("{}/api/v1/internal/modules", self.cfg.identity_service_url);
        let r = self
            .http
            .get(url)
            .header("X-Service-Token", self.token("identity-service"))
            .timeout(Duration::from_secs(4))
            .send()
            .await;
        let resp = match r {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(target: "libs.modules.client", "module state fetch failed: {}", err_name(&e));
                return None;
            }
        };
        if resp.status() != 200 {
            return None;
        }
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(target: "libs.modules.client", "module state fetch failed: {}", err_name(&e));
                return None;
            }
        };
        let doc = match crate::pyval::loads(&body) {
            Ok(d) => d,
            Err(_) => {
                tracing::warn!(target: "libs.modules.client", "module state fetch failed: JSONDecodeError");
                return None;
            }
        };
        let list = doc.get("disabled").cloned().unwrap_or(Value::Null);
        Some(match list {
            Value::Array(a) => a.iter().map(py_str).collect(),
            _ => HashSet::new(),
        })
    }

    /// `ModuleState.enabled(key)`: cached 20 s; a failed lookup keeps the last answer and, when
    /// there never was one, every module counts as on.
    pub async fn module_enabled(&self, key: &str) -> bool {
        debug_assert!(sr_modules::by_key(key).is_some());
        let stale = {
            let g = self.modules.lock().unwrap_or_else(|e| e.into_inner());
            g.0.is_none() || g.1.is_none_or(|t| t.elapsed() >= Duration::from_secs(20))
        };
        if stale {
            let fetched = self.fetch_disabled().await;
            let mut g = self.modules.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = fetched {
                g.0 = Some(f);
            }
            g.1 = Some(Instant::now());
        }
        let g = self.modules.lock().unwrap_or_else(|e| e.into_inner());
        !g.0.as_ref().is_some_and(|d| d.contains(key))
    }

    /// `_resolve_zabbix_creds`: the console's integration setting wins over `.env`.
    /// Only transport errors are swallowed; a malformed answer is an unhandled error, as in Python.
    pub async fn zabbix_creds(&self) -> Res<(String, String)> {
        let (mut db_url, mut db_token) = (String::new(), String::new());
        let mut req = self
            .http
            .get(format!(
                "{}/api/v1/internal/settings/integration",
                self.cfg.identity_service_url
            ))
            .header("X-Service-Token", self.token("identity-service"))
            .timeout(Duration::from_secs(4));
        if let Some((k, v)) = self.read_header("identity-service") {
            req = req.header(k, v);
        }
        let r = req.send().await;
        if let Ok(resp) = r {
            if resp.status() == 200 {
                if let Ok(body) = resp.bytes().await {
                    let d = crate::pyval::loads(&body).map_err(|_| Fail::Unhandled)?;
                    let Value::Object(d) = d else {
                        return Err(Fail::Unhandled);
                    };
                    let pick = |k: &str| -> Res<String> {
                        match d.get(k) {
                            None => Ok(String::new()),
                            Some(v) if !truthy(v) => Ok(String::new()),
                            Some(Value::String(s)) => Ok(crate::pyval::py_strip(s).to_string()),
                            Some(_) => Err(Fail::Unhandled),
                        }
                    };
                    db_url = pick("zabbix_api_url")?;
                    db_token = pick("zabbix_api_token")?;
                }
            }
        }
        let url = if db_url.is_empty() {
            crate::pyval::py_strip(&self.cfg.zabbix_api_url).to_string()
        } else {
            db_url
        };
        let tok = if db_token.is_empty() {
            crate::pyval::py_strip(&self.cfg.zabbix_api_token).to_string()
        } else {
            db_token
        };
        Ok((url, tok))
    }
}

/// httpx's exception class name for a reqwest error, as the 502 detail text reports it.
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
