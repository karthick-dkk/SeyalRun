//! Settings (pydantic `Settings` in config.py), shared state and the Redis helpers.

use crate::util::{self, Fail};
use redis::aio::MultiplexedConnection;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, RwLock,
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "api-gateway";

pub struct Cfg {
    pub service_name: String,
    pub log_level: String,
    pub log_path: String,
    pub service_jwt_secret: String,
    pub gateway_signing_key: String,
    pub redis_url: String,
    pub session_idle_minutes: i64,
    pub session_absolute_hours: i64,
    pub identity_url: String,
    pub inventory_url: String,
    pub terminal_url: String,
    pub terminal_ws_url: String,
    pub recording_url: String,
    pub automation_url: String,
    pub automation_ws_url: String,
    pub zabbix_integration_url: String,
    pub metrics_url: String,
    pub posture_url: String,
    pub zabbix_api_url: String,
    pub zabbix_console_url: String,
    pub frontend_origin: String,
    pub rate_limit_requests: i64,
    pub rate_limit_window_seconds: i64,
    /// Peers whose X-Real-IP names the client the rate limit is keyed on (review L-3).
    pub rate_limit_trusted_proxies: String,
    pub metrics_refresh_interval_seconds: u64,
}

fn env_or(k: &str, d: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| d.to_string())
}
/// A pydantic str field: a variable that is set (even empty) wins.
fn env_str(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}
fn env_int(k: &str, d: i64) -> Result<i64, String> {
    match std::env::var(k) {
        Ok(v) if !v.trim().is_empty() => v
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid integer for {k}")),
        _ => Ok(d),
    }
}

/// `http://host` -> `ws://host`, `https://host` -> `wss://host`.
pub fn ws_scheme(url: &str) -> String {
    for (http, ws) in [("https://", "wss://"), ("http://", "ws://")] {
        if let Some(rest) = url.strip_prefix(http) {
            return format!("{ws}{rest}");
        }
    }
    url.to_string()
}

impl Cfg {
    pub fn from_env() -> Result<Cfg, String> {
        let terminal_url = env_or("TERMINAL_SERVICE_URL", "http://terminal-service:8103");
        let automation_url = env_or("AUTOMATION_SERVICE_URL", "http://automation-service:8105");
        let secret = env_str("SERVICE_JWT_SECRET", "");
        sr_secrets::require_secrets(&[("service_jwt_secret", Some(secret.as_str()))])
            .map_err(|e| e.to_string())?;
        // An explicit *_WS_URL wins; otherwise the scheme follows the HTTP URL.
        let ws_or = |k: &str, http: &str| {
            let v = env_str(k, "");
            if v.is_empty() {
                ws_scheme(http)
            } else {
                v
            }
        };
        Ok(Cfg {
            service_name: env_or("SERVICE_NAME", "api-gateway"),
            log_level: env_or("LOG_LEVEL", "INFO"),
            log_path: env_str("LOG_PATH", "/var/log/seyalrun/api-gateway.jsonl"),
            service_jwt_secret: secret,
            gateway_signing_key: env_str("GATEWAY_SIGNING_KEY", ""),
            redis_url: env_or("REDIS_URL", "redis://redis:6379/0"),
            session_idle_minutes: env_int("SESSION_IDLE_MINUTES", 30)?,
            session_absolute_hours: env_int("SESSION_ABSOLUTE_HOURS", 8)?,
            identity_url: env_or("IDENTITY_SERVICE_URL", "http://identity-service:8101"),
            inventory_url: env_or("INVENTORY_SERVICE_URL", "http://inventory-service:8102"),
            terminal_ws_url: ws_or("TERMINAL_SERVICE_WS_URL", &terminal_url),
            terminal_url,
            recording_url: env_or("RECORDING_SERVICE_URL", "http://recording-service:8104"),
            automation_ws_url: ws_or("AUTOMATION_SERVICE_WS_URL", &automation_url),
            automation_url,
            zabbix_integration_url: env_or(
                "ZABBIX_INTEGRATION_SERVICE_URL",
                "http://zabbix-integration-service:8106",
            ),
            metrics_url: env_or("METRICS_SERVICE_URL", "http://metrics-service:8107"),
            posture_url: env_or("POSTURE_SERVICE_URL", "http://posture-service:8108"),
            zabbix_api_url: env_str("ZABBIX_API_URL", ""),
            zabbix_console_url: env_str("ZABBIX_CONSOLE_URL", ""),
            frontend_origin: env_str("FRONTEND_ORIGIN", "https://localhost"),
            rate_limit_requests: env_int("RATE_LIMIT_REQUESTS", 600)?,
            rate_limit_window_seconds: env_int("RATE_LIMIT_WINDOW_SECONDS", 60)?,
            rate_limit_trusted_proxies: env_str("RATE_LIMIT_TRUSTED_PROXIES", "edge-proxy,127.0.0.1,::1"),
            metrics_refresh_interval_seconds: env_int("METRICS_REFRESH_INTERVAL_SECONDS", 30)?
                .max(1) as u64,
        })
    }

    /// (base URL, WS base URL) by audience.
    pub fn ws_base(&self, which: &str) -> &str {
        if which == "terminal" {
            &self.terminal_ws_url
        } else {
            &self.automation_ws_url
        }
    }
}

/// The resolved caller (the `identity` dict of the Python gateway).
#[derive(Debug, Clone, Default)]
pub struct Identity {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub roles: Vec<String>,
    pub real_role: Option<String>,
    pub pwc: bool,
    pub mfa_pending: bool,
    pub mfa_setup_required: bool,
    pub kiosk_host_id: Option<String>,
    pub elevated_until: i64,
    pub scopes: Vec<String>,
    pub is_pat: bool,
    pub token_id: String,
    pub token_name: String,
}

impl Identity {
    /// `identity.get("roles") or [identity.get("role", "user")]`
    pub fn effective_roles(&self) -> Vec<String> {
        if self.roles.is_empty() {
            vec![self.role.clone()]
        } else {
            self.roles.clone()
        }
    }
}

struct Window {
    samples: VecDeque<f64>,
    total: u64,
    errors: u64,
}

pub struct McpCache {
    pub value: Option<Value>,
    pub at: Option<Instant>,
}
pub struct ModCache {
    pub value: Value,
    pub at: Option<Instant>,
}

pub struct App {
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub redis: Redis,
    pub started_wall: f64,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    pub role_perms: RwLock<HashMap<String, Value>>,
    pub role_cache: Mutex<HashMap<String, (Vec<String>, Instant)>>,
    pub platform: RwLock<Value>,
    pub zabbix_module: RwLock<Value>,
    pub mcp: tokio::sync::Mutex<McpCache>,
    pub modules: tokio::sync::Mutex<ModCache>,
    obs: Mutex<Vec<(String, Window)>>,
}

pub const REDIS_TIMEOUT: Duration = Duration::from_secs(5);

/// A lazily (re)connecting Redis handle: the gateway starts and keeps serving
/// (fail-closed sessions, fail-open rate limit) while Redis is down, like the
/// Python client.
pub struct Redis {
    client: redis::Client,
    conn: tokio::sync::Mutex<Option<MultiplexedConnection>>,
}

impl Redis {
    pub fn new(url: &str) -> Result<Redis, String> {
        Ok(Redis {
            client: redis::Client::open(url).map_err(|e| e.to_string())?,
            conn: tokio::sync::Mutex::new(None),
        })
    }
    async fn conn(&self) -> Result<MultiplexedConnection, ()> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_ref() {
            return Ok(c.clone());
        }
        let c = tokio::time::timeout(
            Duration::from_secs(3),
            self.client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        *g = Some(c.clone());
        Ok(c)
    }
    async fn reset(&self) {
        *self.conn.lock().await = None;
    }
    pub async fn query<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T, ()> {
        let mut c = self.conn().await?;
        match tokio::time::timeout(REDIS_TIMEOUT, cmd.query_async::<T>(&mut c)).await {
            Ok(Ok(v)) => Ok(v),
            _ => {
                self.reset().await;
                Err(())
            }
        }
    }
    pub async fn query_pipe<T: redis::FromRedisValue>(&self, p: &redis::Pipeline) -> Result<T, ()> {
        let mut c = self.conn().await?;
        match tokio::time::timeout(REDIS_TIMEOUT, p.query_async::<T>(&mut c)).await {
            Ok(Ok(v)) => Ok(v),
            _ => {
                self.reset().await;
                Err(())
            }
        }
    }
}

impl App {
    pub fn new(cfg: Cfg, http: reqwest::Client, redis: Redis) -> App {
        App {
            cfg,
            http,
            redis,
            started_wall: util::now_f64(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            role_perms: RwLock::new(HashMap::new()),
            role_cache: Mutex::new(HashMap::new()),
            platform: RwLock::new(Value::Object(Default::default())),
            zabbix_module: RwLock::new(Value::Object(Default::default())),
            mcp: tokio::sync::Mutex::new(McpCache {
                value: None,
                at: None,
            }),
            modules: tokio::sync::Mutex::new(ModCache {
                value: Value::Object(Default::default()),
                at: None,
            }),
            obs: Mutex::new(Vec::new()),
        }
    }

    pub fn count_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn count_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// 60 s HS256 service token for `audience` (never cached), or None if signing fails.
    pub fn mint(&self, audience: &str) -> Option<String> {
        sr_servicetoken::mint(SERVICE, audience, &self.cfg.service_jwt_secret, 60, None).ok()
    }
    pub fn token_or_fail(&self, audience: &str) -> Result<String, Fail> {
        self.mint(audience).ok_or(Fail::Internal)
    }

    // ---- Redis (every call bounded; an error is "store unreachable") ----------

    pub async fn redis_get(&self, key: &str) -> Result<Option<String>, ()> {
        self.redis.query(redis::cmd("GET").arg(key)).await
    }
    pub async fn redis_set_ex(&self, key: &str, val: &str, ex: i64) -> Result<(), ()> {
        self.redis
            .query::<()>(redis::cmd("SET").arg(key).arg(val).arg("EX").arg(ex))
            .await
    }
    /// SET ... EX ... XX: writes only if the key still exists. Ok(false) = it was gone.
    pub async fn redis_set_ex_xx(&self, key: &str, val: &str, ex: i64) -> Result<bool, ()> {
        self.redis
            .query::<Option<String>>(redis::cmd("SET").arg(key).arg(val).arg("EX").arg(ex).arg("XX"))
            .await
            .map(|r| r.is_some())
    }
    pub async fn redis_del(&self, key: &str) -> Result<(), ()> {
        self.redis
            .query::<i64>(redis::cmd("DEL").arg(key))
            .await
            .map(|_| ())
    }
    pub async fn redis_ping(&self) -> Result<(), String> {
        self.redis
            .query::<String>(&redis::cmd("PING"))
            .await
            .map(|_| ())
            .map_err(|_| "redis unavailable".to_string())
    }
    pub async fn redis_setex(&self, key: &str, ttl: i64, val: &str) -> Result<(), ()> {
        self.redis_set_ex(key, val, ttl).await
    }

    // ---- obs.py ---------------------------------------------------------------

    pub fn obs_record(&self, service: &str, ms: f64, is_error: bool) {
        let Ok(mut g) = self.obs.lock() else { return };
        let idx = match g.iter().position(|(s, _)| s == service) {
            Some(i) => i,
            None => {
                g.push((
                    service.to_string(),
                    Window {
                        samples: VecDeque::new(),
                        total: 0,
                        errors: 0,
                    },
                ));
                g.len() - 1
            }
        };
        let w = &mut g[idx].1;
        if w.samples.len() >= 500 {
            w.samples.pop_front();
        }
        w.samples.push_back(ms);
        w.total += 1;
        if is_error {
            w.errors += 1;
        }
    }

    /// Per-service {count, errors, avg_ms, p50_ms, p95_ms, max_ms, window}.
    pub fn obs_snapshot(&self) -> serde_json::Map<String, Value> {
        let mut out = serde_json::Map::new();
        let Ok(g) = self.obs.lock() else { return out };
        for (svc, w) in g.iter() {
            if w.samples.is_empty() {
                continue;
            }
            let mut arr: Vec<f64> = w.samples.iter().copied().collect();
            arr.sort_by(|a, b| a.total_cmp(b));
            let n = arr.len();
            let pct = |p: f64| -> f64 {
                let idx = (((p / 100.0) * (n as f64 - 1.0)).round_ties_even() as usize).min(n - 1);
                arr[idx]
            };
            out.insert(
                svc.clone(),
                serde_json::json!({
                    "count": w.total,
                    "errors": w.errors,
                    "avg_ms": util::round_to(arr.iter().sum::<f64>() / n as f64, 1),
                    "p50_ms": util::round_to(pct(50.0), 1),
                    "p95_ms": util::round_to(pct(95.0), 1),
                    "max_ms": util::round_to(arr[n - 1], 1),
                    "window": n,
                }),
            );
        }
        out
    }
}
