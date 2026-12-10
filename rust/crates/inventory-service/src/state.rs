//! Settings (app/config.py), shared state, the module switch (libs/modules/client.py).

use crate::pyval::py_str;
use crate::vault::Vault;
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

pub const SERVICE: &str = "inventory-service";

#[derive(Clone)]
pub struct Cfg {
    pub service_jwt_secret: String,
    pub gateway_signing_pub: String,
    pub inventory_signing_key: String,
    pub vault_field_secret: String,
    pub automation_signing_pub: String,
    pub terminal_signing_pub: String,
    pub posture_signing_pub: String,
    pub zabbix_signing_pub: String,
    pub identity_signing_pub: String,
    pub za_vault_password: String,
    pub za_vault_salt: String,
    pub kms_provider: String,
    pub vault_addr: String,
    pub vault_token: String,
    pub vault_role_id: String,
    pub vault_secret_id: String,
    pub vault_transit_mount: String,
    pub vault_transit_key: String,
    pub vault_namespace: String,
    pub vault_cacert: String,
    pub vault_transit_cache_seconds: f64,
    pub jwt_secret: String,
    pub jwt_algorithm: String,
    pub weak_credential_threshold: i64,
    pub rotation_default_days: i64,
    pub identity_service_url: String,
    pub automation_service_url: String,
    pub zabbix_api_url: String,
    pub zabbix_api_token: String,
    pub log_dir: String,
    pub log_ship_interval_seconds: f64,
    pub local_token_file: String,
}

impl Cfg {
    /// `public_keys(settings, services)`: the configured `<prefix>_signing_pub` of each service in `allowed`.
    pub fn public_keys(&self, allowed: &[&str]) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        for svc in allowed {
            let v = match *svc {
                "automation-service" => &self.automation_signing_pub,
                "terminal-service" => &self.terminal_signing_pub,
                "posture-service" => &self.posture_signing_pub,
                "zabbix-integration-service" => &self.zabbix_signing_pub,
                "identity-service" => &self.identity_signing_pub,
                _ => continue,
            };
            if !v.is_empty() {
                out.insert((*svc).to_string(), v.clone());
            }
        }
        out
    }
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Cfg,
    pub http: reqwest::Client,
    pub vault: Vault,
    pub local_token: String,
    pub started: Instant,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    modules: Mutex<(Option<HashSet<String>>, Option<Instant>)>,
}
pub type S = Arc<AppState>;

impl AppState {
    pub fn new(db: PgPool, cfg: Cfg, vault: Vault, local_token: String) -> Self {
        AppState {
            db,
            cfg,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
            vault,
            local_token,
            started: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            modules: Mutex::new((None, None)),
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

    /// `caller_header(SERVICE, audience, INVENTORY_SIGNING_KEY)` (None without a key).
    pub fn caller_header(&self, audience: &str) -> crate::fapi::Res<Option<(&'static str, String)>> {
        sr_servicetoken::signed::caller_header(SERVICE, audience, &self.cfg.inventory_signing_key, None)
            .map_err(|_| crate::fapi::Fail::Unhandled)
    }

    /// `read_header(SERVICE, callee, INVENTORY_SIGNING_KEY)`.
    pub fn read_header(&self, callee: &str) -> crate::fapi::Res<Option<(&'static str, String)>> {
        sr_servicetoken::reader::read_header(SERVICE, callee, &self.cfg.inventory_signing_key, None)
            .map_err(|_| crate::fapi::Fail::Unhandled)
    }

    async fn fetch_disabled(&self) -> Option<HashSet<String>> {
        let url = format!("{}/api/v1/internal/modules", self.cfg.identity_service_url);
        let resp = match self
            .http
            .get(url)
            .header("X-Service-Token", self.token("identity-service"))
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(target: "libs.modules.client", "module state fetch failed: {}", err_name(&e));
                return None;
            }
        };
        if resp.status() != 200 {
            return None;
        }
        let body = resp.bytes().await.ok()?;
        let doc = match crate::pyval::loads(&body) {
            Ok(d) => d,
            Err(_) => {
                tracing::warn!(target: "libs.modules.client", "module state fetch failed: JSONDecodeError");
                return None;
            }
        };
        Some(match doc.get("disabled") {
            Some(Value::Array(a)) => a.iter().map(py_str).collect(),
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
}

/// httpx's exception class name for a reqwest error.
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
