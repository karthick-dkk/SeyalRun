//! app/vault.py + the three key providers (app/plugins/kms/*) + libs/vaultkeys/transit.py.
//!
//! The record formats are sr-vaultkeys / sr-secrets (byte-compatible with Python both ways); this file
//! adds what they leave out: provider selection by the name a wrapped DEK carries, and the Vault Transit
//! HTTP client (login, retries, circuit breaker, DEK cache).

use crate::state::Cfg;
use serde_json::{json, Value};
use sr_vaultkeys::{
    data_key, payload_of, provider_of, tag, KeyProvider, SealedVault, VaultError, ENV_PROVIDER,
    SEALED_PROVIDER, TRANSIT_PROVIDER,
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The ways a key operation fails, as the callers distinguish them.
#[derive(Debug, Clone)]
pub enum VErr {
    /// `VaultSealed`: a state to report (503 `vault_sealed`).
    Sealed(String),
    /// `KeyServiceUnavailable` / `KeyServiceDenied` (503 `vault_unavailable`).
    Unavailable(String),
    /// `VaultDecryptError`: the key is there but the secret does not open.
    Decrypt(String),
    /// `ValueError` / `InvalidTag` from below the envelope.
    Value(String),
    /// `VaultConfigError` (a RuntimeError): vault_transit used without its settings; nothing
    /// catches it, so it ends as a 500 (or 422 in rewrap's catch-all unwrap).
    Config(String),
}

impl From<VaultError> for VErr {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::Sealed(m) => VErr::Sealed(m),
            VaultError::KeyServiceUnavailable(m) | VaultError::KeyServiceDenied(m) => {
                VErr::Unavailable(m)
            }
            other => VErr::Value(other.to_string()),
        }
    }
}

const DEK_LEN: usize = 32;
const RETRY_DELAYS: [f64; 2] = [0.2, 0.6];
const BREAKER: Duration = Duration::from_secs(5);
const CACHE_MAX: usize = 2048;
const PROBE_TTL: Duration = Duration::from_secs(10);

const DECRYPT_MSG: &str = "credential could not be decrypted — vault key mismatch. If ZA_VAULT_PASSWORD/ZA_VAULT_SALT were changed, re-encrypt existing rows with ops/rotate-vault-key.sh (using the OLD key).";
const ENVELOPE_MSG: &str = "credential could not be decrypted — its wrapped DEK does not open under the key provider that wrapped it (wrong vault key, or that provider is not loaded).";

pub struct Transit {
    addr: String,
    key: String,
    mount: String,
    namespace: String,
    role_id: String,
    secret_id: String,
    cache_seconds: f64,
    http: reqwest::Client,
    token: Mutex<String>,
    cache: Mutex<HashMap<String, (Vec<u8>, Instant)>>,
    down_until: Mutex<Option<Instant>>,
    probe: Mutex<(Option<Instant>, bool)>,
    /// `VaultConfigError` raised by `client()` on first use when the settings are incomplete
    /// (only possible when vault_transit is not the active provider: start-up checks that one).
    unconfigured: Option<String>,
}

impl Transit {
    fn new(c: &Cfg) -> Result<Self, String> {
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs_f64(3.0));
        if !c.vault_cacert.is_empty() {
            let pem = std::fs::read(&c.vault_cacert).map_err(|e| e.to_string())?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| e.to_string())?;
            b = b.tls_built_in_root_certs(false).add_root_certificate(cert);
        }
        Ok(Transit {
            addr: c.vault_addr.trim_end_matches('/').to_string(),
            key: c.vault_transit_key.clone(),
            mount: c.vault_transit_mount.clone(),
            namespace: c.vault_namespace.clone(),
            role_id: c.vault_role_id.clone(),
            secret_id: c.vault_secret_id.clone(),
            cache_seconds: c.vault_transit_cache_seconds,
            http: b.build().map_err(|e| e.to_string())?,
            token: Mutex::new(c.vault_token.clone()),
            cache: Mutex::new(HashMap::new()),
            down_until: Mutex::new(None),
            probe: Mutex::new((None, false)),
            unconfigured: {
                let p = sr_vaultkeys::TransitConfig {
                    addr: c.vault_addr.clone(),
                    key: c.vault_transit_key.clone(),
                    token: c.vault_token.clone(),
                    role_id: c.vault_role_id.clone(),
                    secret_id: c.vault_secret_id.clone(),
                }
                .problems();
                (!p.is_empty()).then(|| format!("KMS_PROVIDER=vault_transit but {}", p.join("; ")))
            },
        })
    }

    fn configured(&self) -> Result<(), VErr> {
        match &self.unconfigured {
            Some(m) => Err(VErr::Config(m.clone())),
            None => Ok(()),
        }
    }

    fn approle(&self) -> bool {
        !self.role_id.is_empty() && !self.secret_id.is_empty()
    }

    fn req(&self, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.http.post(format!("{}{}", self.addr, path));
        if !self.namespace.is_empty() {
            r = r.header("X-Vault-Namespace", &self.namespace);
        }
        r
    }

    async fn login(&self) -> Result<(), VErr> {
        let resp = self
            .req("/v1/auth/approle/login")
            .json(&json!({"role_id": self.role_id, "secret_id": self.secret_id}))
            .send()
            .await
            // a transport failure here is an httpx.HTTPError in `_post`'s try: retried like any other
            .map_err(|e| VErr::Value(format!("transport: {}", err_class(&e))))?;
        if resp.status() != 200 {
            return Err(VErr::Unavailable(format!(
                "Vault refused the AppRole login ({})",
                resp.status().as_u16()
            )));
        }
        let v: Value = resp.json().await.map_err(|_| VErr::Value("bad login answer".into()))?;
        let t = v["auth"]["client_token"].as_str().unwrap_or("").to_string();
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = t;
        Ok(())
    }

    /// One call with the retry and renewal rules of `TransitClient._post`.
    async fn post(&self, path: &str, body: Value) -> Result<Value, VErr> {
        if self
            .down_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| Instant::now() < t)
        {
            return Err(VErr::Unavailable(
                "Vault is unreachable (failing fast after a recent failure)".into(),
            ));
        }
        let mut relogged = false;
        let mut attempt = 0usize;
        loop {
            let why;
            let tok_empty = self.token.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
            let sent = async {
                if tok_empty && self.approle() {
                    self.login().await?;
                }
                let tok = self.token.lock().unwrap_or_else(|e| e.into_inner()).clone();
                self.req(path)
                    .header("X-Vault-Token", tok)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| VErr::Value(format!("transport: {}", err_class(&e))))
            }
            .await;
            match sent {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if code == 200 {
                        let v: Value = resp
                            .json()
                            .await
                            .map_err(|_| VErr::Value("bad Vault answer".into()))?;
                        return Ok(v["data"].clone());
                    }
                    if code == 403 {
                        if self.approle() && !relogged {
                            relogged = true;
                            self.token.lock().unwrap_or_else(|e| e.into_inner()).clear();
                            continue;
                        }
                        tracing::error!(target: "libs.vaultkeys.transit", "Vault denied {path} (403): token expired, revoked, or policy changed");
                        return Err(VErr::Unavailable(
                            "Vault denied the request: check the token and its policy".into(),
                        ));
                    }
                    if code < 500 {
                        let detail = resp
                            .json::<Value>()
                            .await
                            .ok()
                            .and_then(|v| {
                                v["errors"].as_array().map(|a| {
                                    a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; ")
                                })
                            })
                            .unwrap_or_default();
                        let d: String = detail.chars().take(200).collect();
                        return Err(VErr::Value(format!("Vault rejected the request ({code}): {d}")));
                    }
                    why = format!("answered {code}");
                }
                Err(VErr::Value(m)) if m.starts_with("transport: ") => {
                    why = format!("is unreachable ({})", &m["transport: ".len()..]);
                }
                Err(e) => return Err(e),
            }
            if attempt >= RETRY_DELAYS.len() {
                tracing::error!(target: "libs.vaultkeys.transit", "Vault {why} after {} attempts", attempt + 1);
                *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + BREAKER);
                return Err(VErr::Unavailable(format!("Vault {why}")));
            }
            tokio::time::sleep(Duration::from_secs_f64(RETRY_DELAYS[attempt])).await;
            attempt += 1;
        }
    }

    pub async fn wrap(&self, dek: &[u8]) -> Result<String, VErr> {
        use base64::Engine;
        self.configured()?;
        let data = self
            .post(
                &format!("/v1/{}/encrypt/{}", self.mount, self.key),
                json!({"plaintext": base64::engine::general_purpose::STANDARD.encode(dek)}),
            )
            .await?;
        let ct = data["ciphertext"].as_str().ok_or_else(|| VErr::Value("no ciphertext".into()))?;
        Ok(tag(TRANSIT_PROVIDER, ct))
    }

    pub async fn unwrap(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, VErr> {
        use base64::Engine;
        self.configured()?;
        let ciphertext = payload_of(wrapped, TRANSIT_PROVIDER)?;
        let now = Instant::now();
        if let Some((dek, until)) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(wrapped) {
            if *until > now {
                return Ok(Zeroizing::new(dek.clone()));
            }
        }
        let data = self
            .post(
                &format!("/v1/{}/decrypt/{}", self.mount, self.key),
                json!({"ciphertext": ciphertext}),
            )
            .await?;
        let b64 = data["plaintext"].as_str().ok_or_else(|| VErr::Value("no plaintext".into()))?;
        let dek = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| VErr::Value("bad plaintext".into()))?;
        if self.cache_seconds > 0.0 {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.len() >= CACHE_MAX {
                c.retain(|_, v| v.1 > now);
                if c.len() >= CACHE_MAX {
                    c.clear();
                }
            }
            c.insert(
                wrapped.to_string(),
                (dek.clone(), now + Duration::from_secs_f64(self.cache_seconds)),
            );
        }
        Ok(Zeroizing::new(dek))
    }

    /// "unsealed" when Vault serves us, "unavailable" when it does not; probed at most every 10 s.
    pub async fn state(&self) -> &'static str {
        {
            let p = self.probe.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = p.0 {
                if t.elapsed() <= PROBE_TTL {
                    return if p.1 { "unsealed" } else { "unavailable" };
                }
            }
        }
        let ok = self.probe_once().await;
        *self.probe.lock().unwrap_or_else(|e| e.into_inner()) = (Some(Instant::now()), ok);
        if ok {
            "unsealed"
        } else {
            "unavailable"
        }
    }

    async fn probe_once(&self) -> bool {
        use base64::Engine;
        let probe = [0u8; 32];
        let Ok(wrapped) = self.wrap(&probe).await else {
            return false;
        };
        let Ok(ct) = payload_of(&wrapped, TRANSIT_PROVIDER) else {
            return false;
        };
        match self
            .post(
                &format!("/v1/{}/decrypt/{}", self.mount, self.key),
                json!({"ciphertext": ct}),
            )
            .await
        {
            Ok(d) => d["plaintext"]
                .as_str()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                .is_some_and(|b| b == probe),
            Err(_) => false,
        }
    }
}

fn err_class(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ConnectTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "HTTPError"
    }
}

pub struct Vault {
    pub kms: String,
    kek: Zeroizing<Vec<u8>>,
    env: sr_vaultkeys::EnvProvider,
    pub sealed: Mutex<SealedVault>,
    transit: Transit,
}

impl Vault {
    /// Fails closed like `_key_provider()` at import: an unknown KMS_PROVIDER, or vault_transit without its settings.
    pub fn new(c: &Cfg) -> Result<Self, String> {
        let kek = sr_secrets::derive_key(&c.za_vault_password, &c.za_vault_salt)
            .map_err(|e| e.to_string())?;
        let known = [ENV_PROVIDER, SEALED_PROVIDER, TRANSIT_PROVIDER];
        if !known.contains(&c.kms_provider.as_str()) {
            return Err(format!(
                "KMS_PROVIDER={:?} is not a key provider this service has (available: env, sealed, vault_transit). Refusing to start rather than fall back to the .env key.",
                c.kms_provider
            ));
        }
        if c.kms_provider == TRANSIT_PROVIDER {
            let problems = sr_vaultkeys::TransitConfig {
                addr: c.vault_addr.clone(),
                key: c.vault_transit_key.clone(),
                token: c.vault_token.clone(),
                role_id: c.vault_role_id.clone(),
                secret_id: c.vault_secret_id.clone(),
            }
            .problems();
            if !problems.is_empty() {
                return Err(format!("KMS_PROVIDER=vault_transit but {}", problems.join("; ")));
            }
        }
        Ok(Vault {
            kms: c.kms_provider.clone(),
            env: sr_vaultkeys::EnvProvider::new(&kek),
            kek: Zeroizing::new(kek.to_vec()),
            sealed: Mutex::new(SealedVault::default()),
            transit: Transit::new(c)?,
        })
    }

    pub fn transit(&self) -> &Transit {
        &self.transit
    }

    /// `encrypt()`: the single-KEK format.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, VErr> {
        sr_secrets::encrypt_secret(plaintext, &self.kek).map_err(|e| VErr::Value(e.to_string()))
    }

    /// `decrypt()`.
    pub fn decrypt(&self, ciphertext: &str) -> Result<String, VErr> {
        sr_secrets::decrypt_secret(ciphertext, &self.kek)
            .map(|s| s.to_string())
            .map_err(|_| VErr::Decrypt(DECRYPT_MSG.into()))
    }

    pub async fn wrap_with(&self, provider: &str, dek: &[u8]) -> Result<String, VErr> {
        match provider {
            ENV_PROVIDER => Ok(self.env.wrap(dek)?),
            SEALED_PROVIDER => Ok(self.sealed.lock().unwrap_or_else(|e| e.into_inner()).wrap(dek)?),
            TRANSIT_PROVIDER => self.transit.wrap(dek).await,
            other => Err(VErr::Value(format!("no key provider named {other:?}"))),
        }
    }

    /// The provider that wrapped this DEK unwraps it.
    pub async fn unwrap_any(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, VErr> {
        let name = provider_of(wrapped)?;
        match name.as_str() {
            ENV_PROVIDER => Ok(self.env.unwrap(wrapped)?),
            SEALED_PROVIDER => Ok(self.sealed.lock().unwrap_or_else(|e| e.into_inner()).unwrap(wrapped)?),
            TRANSIT_PROVIDER => self.transit.unwrap(wrapped).await,
            other => Err(VErr::Value(format!(
                "wrapped key belongs to the {} provider, which is not loaded",
                crate::pyval::py_repr(&json!(other))
            ))),
        }
    }

    /// `encrypt_envelope`: (ciphertext, wrapped_dek), the DEK wrapped by the active provider.
    pub async fn encrypt_envelope(
        &self,
        plaintext: &str,
        purpose: Option<&str>,
    ) -> Result<(String, String), VErr> {
        let mut dek = Zeroizing::new(vec![0u8; DEK_LEN]);
        getrandom::getrandom(&mut dek).map_err(|_| VErr::Value("random source failed".into()))?;
        let key = data_key(&dek, purpose)?;
        let ct = sr_secrets::encrypt_secret(plaintext, &key).map_err(|e| VErr::Value(e.to_string()))?;
        let wrapped = self.wrap_with(&self.kms, &dek).await?;
        Ok((ct, wrapped))
    }

    /// `decrypt_envelope`: sealed / unavailable pass through, anything else is `VaultDecryptError`.
    pub async fn decrypt_envelope(
        &self,
        ciphertext: &str,
        wrapped: &str,
        purpose: Option<&str>,
    ) -> Result<String, VErr> {
        let opened = async {
            let dek = self.unwrap_any(wrapped).await?;
            let key = data_key(&dek, purpose)?;
            sr_secrets::decrypt_secret(ciphertext, &key)
                .map(|s| s.to_string())
                .map_err(|e| VErr::Value(e.to_string()))
        }
        .await;
        match opened {
            Err(VErr::Value(_)) => Err(VErr::Decrypt(ENVELOPE_MSG.into())),
            other => other,
        }
    }

    /// `seal_field`: the 3.0 format under `env`, an envelope under any other provider.
    pub async fn seal_field(&self, plaintext: &str) -> Result<(String, Option<String>), VErr> {
        if self.kms == ENV_PROVIDER {
            return Ok((self.encrypt(plaintext)?, None));
        }
        let (c, d) = self.encrypt_envelope(plaintext, None).await?;
        Ok((c, Some(d)))
    }

    pub async fn open_field(&self, ciphertext: &str, dek: Option<&str>) -> Result<String, VErr> {
        match dek {
            Some(d) if !d.is_empty() => self.decrypt_envelope(ciphertext, d, None).await,
            _ => self.decrypt(ciphertext),
        }
    }

    /// `vault_status(meta)` (app/api/vault_admin.py).
    pub async fn status(&self, meta: Option<&Meta>) -> Value {
        let (entered, threshold, state, ready_sealed) = {
            let mut v = self.sealed.lock().unwrap_or_else(|e| e.into_inner());
            let (e, t) = v.progress();
            (e, t, v.state(), !v.sealed())
        };
        let mut sealed = serde_json::Map::new();
        sealed.insert("state".into(), json!(state));
        sealed.insert("shares_entered".into(), json!(entered));
        sealed.insert("threshold".into(), json!(threshold));
        if let Some(m) = meta {
            sealed.insert("shares".into(), json!(m.shares));
        }
        if self.kms != SEALED_PROVIDER {
            let st = if self.kms == TRANSIT_PROVIDER {
                self.transit.state().await
            } else {
                "unsealed"
            };
            return json!({"provider": self.kms, "state": st, "ready": st == "unsealed", "sealed_vault": Value::Object(sealed)});
        }
        let mut out = serde_json::Map::new();
        out.insert("provider".into(), json!(self.kms));
        out.insert("state".into(), json!(state));
        out.insert("ready".into(), json!(ready_sealed));
        for (k, v) in sealed.clone() {
            out.insert(k, v);
        }
        out.insert("sealed_vault".into(), Value::Object(sealed));
        Value::Object(out)
    }

    pub fn state_name(&self) -> &'static str {
        self.sealed.lock().unwrap_or_else(|e| e.into_inner()).state()
    }
}

/// A row of za_vault_meta: what the sealed vault needs to recognise its own key.
#[derive(Debug, Clone)]
pub struct Meta {
    pub provider: String,
    pub key_check: String,
    pub threshold: i32,
    pub shares: i32,
}
