//! Port of `core/libs/vaultkeys/{__init__,rewrap,transit}.py`.
//!
//! Ported (pure crypto and record formats, byte-compatible with Python in both directions):
//! the `kp1:<provider>:<payload>` wrapped-DEK text, `provider_of`/`tag`/`payload_of`, HKDF-SHA256
//! sub-keys (`data_key`, `key_check_value`, the sealed wrap key), `SealedVault` (seal state, share
//! entry, wrap/unwrap with AAD `kp1:sealed`), the env provider's wrap format, envelope
//! encrypt/decrypt, provider selection, the re-wrap rules (`LOCATIONS`, `shape`, `at_target`,
//! `convert`, `opens`) and `TransitConfig::problems`.
//!
//! Left out: the HTTP client for Vault Transit (`transit.TransitClient`: login, retries, circuit
//! breaker, DEK cache). Rust code reaches Transit through the [`KeyProvider`] trait; the payload
//! of a `kp1:vault_transit:` row is Vault's opaque `vault:v1:...` ciphertext, so a Rust
//! implementation only needs [`tag`]/[`payload_of`] around its own HTTP calls.
//!
//! Known differences from Python, on the side of rejecting more: strict base64 (see sr-secrets).
#![forbid(unsafe_code)]

use hkdf::Hkdf;
use sha2::Sha256;
use sr_secrets::{decrypt_secret, encrypt_secret, CryptoError};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PREFIX: &str = "kp1";
pub const ENV_PROVIDER: &str = "env";
pub const SEALED_PROVIDER: &str = "sealed";
pub const TRANSIT_PROVIDER: &str = "vault_transit";
pub const MASTER_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const DEK_LEN: usize = 32;
pub const PENDING_SHARE_TTL: f64 = 15.0 * 60.0;
pub const IDENTITY_FIELD: &str = "identity-field";

/// The Python exception classes, as one enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// `VaultSealed`
    Sealed(String),
    /// `KeyServiceUnavailable`
    KeyServiceUnavailable(String),
    /// `KeyServiceDenied`
    KeyServiceDenied(String),
    /// `KeyCheckFailed`
    KeyCheckFailed(String),
    /// `ShareRejected`
    ShareRejected(String),
    /// `VaultConfigError`
    Config(String),
    /// Python `ValueError`: malformed or foreign wrapped key, failed authentication.
    Value(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Sealed(m)
            | VaultError::KeyServiceUnavailable(m)
            | VaultError::KeyServiceDenied(m)
            | VaultError::KeyCheckFailed(m)
            | VaultError::ShareRejected(m)
            | VaultError::Config(m)
            | VaultError::Value(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for VaultError {}

fn val(m: &str) -> VaultError {
    VaultError::Value(m.to_string())
}
fn crypto(e: CryptoError) -> VaultError {
    VaultError::Value(e.to_string())
}

// ── wrapped-DEK text ────────────────────────────────────────────────────────

/// Which provider wrapped this DEK. Unprefixed text is the 3.0 `env` format.
pub fn provider_of(wrapped: &str) -> Result<String, VaultError> {
    if let Some(rest) = wrapped.strip_prefix("kp1:") {
        let mut it = rest.splitn(2, ':');
        let (p, payload) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
        if p.is_empty() || payload.is_empty() {
            return Err(val("malformed wrapped key"));
        }
        return Ok(p.to_string());
    }
    Ok(ENV_PROVIDER.to_string())
}

pub fn tag(provider: &str, payload: &str) -> String {
    format!("{PREFIX}:{provider}:{payload}")
}

pub fn payload_of(wrapped: &str, provider: &str) -> Result<String, VaultError> {
    if provider_of(wrapped)? != provider || !wrapped.starts_with("kp1:") {
        return Err(VaultError::Value(format!(
            "wrapped key does not belong to the {provider} provider"
        )));
    }
    Ok(wrapped.splitn(3, ':').nth(2).unwrap_or("").to_string())
}

// ── key derivation ──────────────────────────────────────────────────────────

fn derive(master: &[u8], label: &[u8]) -> Zeroizing<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut out = Zeroizing::new(vec![0u8; 32]);
    // 32 bytes is always within HKDF-SHA256's limit.
    let _ = hk.expand(label, &mut out);
    out
}

/// The key that encrypts a secret, given its unwrapped DEK: the DEK itself (purpose `None`, as in
/// 3.0) or HKDF(dek, "seyalrun/kp1/purpose/" + purpose). Purpose must be ASCII, as in Python.
pub fn data_key(dek: &[u8], purpose: Option<&str>) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match purpose {
        None => Ok(Zeroizing::new(dek.to_vec())),
        Some(p) if p.is_ascii() => {
            let mut label = b"seyalrun/kp1/purpose/".to_vec();
            label.extend_from_slice(p.as_bytes());
            Ok(derive(dek, &label))
        }
        Some(_) => Err(val("purpose must be ASCII")),
    }
}

/// Hex of HKDF(master, "seyalrun/kp1/sealed/kcv").
pub fn key_check_value(master_key: &[u8]) -> String {
    to_hex(&derive(master_key, b"seyalrun/kp1/sealed/kcv"))
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Make a master key; returns (recovery share texts, key check value). The key is dropped.
pub fn new_master_key(
    shares: usize,
    threshold: usize,
) -> Result<(Vec<String>, String), VaultError> {
    let mut key = Zeroizing::new(vec![0u8; MASTER_KEY_LEN]);
    getrandom::getrandom(&mut key).map_err(|_| val("random source failed"))?;
    let parts = sr_keyshares::split(&key, shares, threshold).map_err(VaultError::Value)?;
    let texts = parts
        .iter()
        .map(|(x, y)| sr_keyshares::encode_share(*x as i64, y, threshold as i64))
        .collect();
    Ok((texts, key_check_value(&key)))
}

// ── providers ───────────────────────────────────────────────────────────────

/// A place that can wrap and unwrap DEKs (`libs.pluginbase.KeyProvider`). Vault Transit is
/// reached by implementing this over HTTP; this crate does not.
pub trait KeyProvider {
    fn wrap(&self, dek: &[u8]) -> Result<String, VaultError>;
    fn unwrap(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

/// The default provider: AES-256-GCM (dbcore format) over the base64 text of the DEK, under the
/// scrypt-derived `.env` key. Wrapped text is unprefixed (3.0 format).
pub struct EnvProvider {
    kek: Zeroizing<Vec<u8>>,
}

impl EnvProvider {
    pub fn new(kek: &[u8]) -> Self {
        Self {
            kek: Zeroizing::new(kek.to_vec()),
        }
    }
}

impl KeyProvider for EnvProvider {
    fn wrap(&self, dek: &[u8]) -> Result<String, VaultError> {
        use base64::Engine;
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(dek));
        encrypt_secret(&b64, &self.kek).map_err(crypto)
    }
    fn unwrap(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        use base64::Engine;
        let text = decrypt_secret(wrapped, &self.kek).map_err(crypto)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| val("malformed wrapped key"))
    }
}

/// Fails closed: an unknown name is an error, never a fall back to `env`.
pub fn active_provider<'a, P>(
    providers: &'a HashMap<String, P>,
    name: &str,
) -> Result<&'a P, VaultError> {
    providers.get(name).ok_or_else(|| {
        let mut known: Vec<&str> = providers.keys().map(String::as_str).collect();
        known.sort_unstable();
        let known = if known.is_empty() { "none loaded".to_string() } else { known.join(", ") };
        VaultError::Config(format!(
            "KMS_PROVIDER={name:?} is not a key provider this service has (available: {known}). Refusing to start rather than fall back to the .env key."
        ))
    })
}

/// The provider that wrapped this DEK, whichever provider is active now.
pub fn provider_for<'a, P>(
    providers: &'a HashMap<String, P>,
    wrapped: &str,
) -> Result<&'a P, VaultError> {
    let name = provider_of(wrapped)?;
    providers.get(&name).ok_or_else(|| {
        VaultError::Value(format!(
            "wrapped key belongs to the {name:?} provider, which is not loaded"
        ))
    })
}

/// `encrypt_envelope`: a fresh DEK encrypts `plaintext`; returns (ciphertext, wrapped DEK).
pub fn encrypt_envelope(
    plaintext: &str,
    purpose: Option<&str>,
    provider: &dyn KeyProvider,
) -> Result<(String, String), VaultError> {
    let mut dek = Zeroizing::new(vec![0u8; DEK_LEN]);
    getrandom::getrandom(&mut dek).map_err(|_| val("random source failed"))?;
    let key = data_key(&dek, purpose)?;
    let ct = encrypt_secret(plaintext, &key).map_err(crypto)?;
    Ok((ct, provider.wrap(&dek)?))
}

/// `decrypt_envelope`: unwrap the DEK with `provider`, open the ciphertext.
pub fn decrypt_envelope(
    ciphertext: &str,
    wrapped_dek: &str,
    purpose: Option<&str>,
    provider: &dyn KeyProvider,
) -> Result<Zeroizing<String>, VaultError> {
    let dek = provider.unwrap(wrapped_dek)?;
    let key = data_key(&dek, purpose)?;
    decrypt_secret(ciphertext, &key).map_err(crypto)
}

// ── sealed vault ────────────────────────────────────────────────────────────

fn sealed_aad() -> Vec<u8> {
    format!("{PREFIX}:{SEALED_PROVIDER}").into_bytes()
}

/// Seal state for one process. `clock` returns seconds (monotonic).
pub struct SealedVault {
    clock: Box<dyn Fn() -> f64 + Send>,
    kcv: Option<String>,
    threshold: i64,
    wrap_key: Option<Zeroizing<Vec<u8>>>,
    pending: BTreeMap<i64, Zeroizing<Vec<u8>>>,
    pending_since: f64,
}

impl Default for SealedVault {
    fn default() -> Self {
        let start = std::time::Instant::now();
        Self::with_clock(Box::new(move || start.elapsed().as_secs_f64()))
    }
}

impl SealedVault {
    pub fn with_clock(clock: Box<dyn Fn() -> f64 + Send>) -> Self {
        Self {
            clock,
            kcv: None,
            threshold: 0,
            wrap_key: None,
            pending: BTreeMap::new(),
            pending_since: 0.0,
        }
    }

    pub fn configure(&mut self, kcv: &str, threshold: i64) {
        if self.kcv.as_deref() != Some(kcv) {
            self.seal();
        }
        self.kcv = Some(kcv.to_string());
        self.threshold = threshold;
    }
    pub fn initialised(&self) -> bool {
        self.kcv.is_some()
    }
    pub fn sealed(&self) -> bool {
        self.wrap_key.is_none()
    }
    pub fn state(&self) -> &'static str {
        if !self.initialised() {
            "uninitialised"
        } else if self.sealed() {
            "sealed"
        } else {
            "unsealed"
        }
    }
    pub fn progress(&mut self) -> (usize, i64) {
        self.expire_pending();
        (self.pending.len(), self.threshold)
    }
    pub fn seal(&mut self) {
        self.wrap_key = None;
        self.pending.clear();
    }
    pub fn forget(&mut self) {
        self.seal();
        self.kcv = None;
        self.threshold = 0;
    }
    fn expire_pending(&mut self) {
        if !self.pending.is_empty() && (self.clock)() - self.pending_since > PENDING_SHARE_TTL {
            self.pending.clear();
        }
    }

    /// Take one recovery share. `Ok(true)` once unsealed. Rejected shares keep what was entered;
    /// a wrong key (`KeyCheckFailed`) drops it.
    pub fn submit_share(&mut self, text: &str) -> Result<bool, VaultError> {
        let kcv = match &self.kcv {
            None => {
                return Err(VaultError::Sealed(
                    "the vault has not been initialised".into(),
                ))
            }
            Some(k) => k.clone(),
        };
        if !self.sealed() {
            return Ok(true);
        }
        let (x, y, k) = sr_keyshares::decode_share(text).map_err(VaultError::ShareRejected)?;
        if k != self.threshold || y.len() != MASTER_KEY_LEN {
            return Err(VaultError::ShareRejected(
                "share is from a different vault".into(),
            ));
        }
        self.expire_pending();
        if self.pending.contains_key(&x) {
            return Err(VaultError::ShareRejected(
                "this share was already entered".into(),
            ));
        }
        if self.pending.is_empty() {
            self.pending_since = (self.clock)();
        }
        self.pending.insert(x, Zeroizing::new(y));
        if (self.pending.len() as i64) < self.threshold {
            return Ok(false);
        }
        let parts: Vec<(i64, Vec<u8>)> =
            self.pending.iter().map(|(x, y)| (*x, y.to_vec())).collect();
        let candidate = Zeroizing::new(sr_keyshares::combine(&parts).map_err(VaultError::Value)?);
        self.pending.clear();
        if !ct_str_eq(&key_check_value(&candidate), &kcv) {
            return Err(VaultError::KeyCheckFailed(
                "these shares do not open this vault".into(),
            ));
        }
        self.wrap_key = Some(derive(&candidate, b"seyalrun/kp1/sealed/wrap"));
        Ok(true)
    }

    fn key(&self) -> Result<&Zeroizing<Vec<u8>>, VaultError> {
        self.wrap_key.as_ref().ok_or_else(|| {
            VaultError::Sealed(
                if self.initialised() {
                    "the vault is sealed"
                } else {
                    "the vault has not been initialised"
                }
                .into(),
            )
        })
    }

    /// Wrap with a caller-chosen nonce (tests and cross-checks only).
    pub fn wrap_with_nonce(
        &self,
        dek: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<String, VaultError> {
        use base64::Engine;
        let raw =
            sr_secrets::seal_with_nonce(dek, self.key()?, nonce, &sealed_aad()).map_err(crypto)?;
        Ok(tag(
            SEALED_PROVIDER,
            &base64::engine::general_purpose::STANDARD.encode(raw),
        ))
    }
}

impl KeyProvider for SealedVault {
    fn wrap(&self, dek: &[u8]) -> Result<String, VaultError> {
        use base64::Engine;
        let raw = sr_secrets::seal(dek, self.key()?, &sealed_aad()).map_err(crypto)?;
        Ok(tag(
            SEALED_PROVIDER,
            &base64::engine::general_purpose::STANDARD.encode(raw),
        ))
    }
    fn unwrap(&self, wrapped: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        use base64::Engine;
        let key = self.key()?;
        let payload = payload_of(wrapped, SEALED_PROVIDER)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(payload.as_bytes())
            .map_err(|_| val("malformed wrapped key"))?;
        sr_secrets::open(&raw, key, &sealed_aad())
            .map_err(|_| val("wrapped key does not open under this vault's master key"))
    }
}

// ── transit (config only) ───────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct TransitConfig {
    pub addr: String,
    pub key: String,
    pub token: String,
    pub role_id: String,
    pub secret_id: String,
}

impl TransitConfig {
    /// What is wrong with this configuration, in `transit.TransitConfig.problems` wording.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.addr.is_empty() {
            out.push("VAULT_ADDR is not set".to_string());
        } else if !(self.addr.starts_with("https://") || self.addr.starts_with("http://")) {
            out.push("VAULT_ADDR must start with https:// (or http:// for a lab)".to_string());
        }
        if self.token.is_empty() && !(!self.role_id.is_empty() && !self.secret_id.is_empty()) {
            out.push("set VAULT_TOKEN, or VAULT_ROLE_ID and VAULT_SECRET_ID (AppRole)".to_string());
        }
        if self.key.is_empty() {
            out.push("VAULT_TRANSIT_KEY is empty".to_string());
        }
        out
    }
}

// ── rewrap rules ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub db: &'static str,
    pub table: &'static str,
    pub pk: &'static str,
    pub secret_col: &'static str,
    pub dek_col: &'static str,
    /// "envelope" or "single": what a row looks like under the env provider.
    pub env_form: &'static str,
    pub purpose: Option<&'static str>,
}

const fn loc(
    db: &'static str,
    table: &'static str,
    secret_col: &'static str,
    dek_col: &'static str,
    env_form: &'static str,
    purpose: Option<&'static str>,
) -> Location {
    Location {
        db,
        table,
        pk: "id",
        secret_col,
        dek_col,
        env_form,
        purpose,
    }
}

/// Every column that holds a secret (`rewrap.LOCATIONS`).
pub const LOCATIONS: [Location; 8] = [
    loc(
        "inventory",
        "za_credentials",
        "secret_ciphertext",
        "wrapped_dek",
        "envelope",
        None,
    ),
    loc(
        "inventory",
        "za_credential_history",
        "secret_ciphertext",
        "wrapped_dek",
        "envelope",
        None,
    ),
    loc(
        "inventory",
        "za_credential_templates",
        "secret_ciphertext",
        "wrapped_dek",
        "envelope",
        None,
    ),
    loc(
        "inventory",
        "za_log_backend_config",
        "es_api_key",
        "es_api_key_dek",
        "single",
        None,
    ),
    loc(
        "inventory",
        "za_log_backend_config",
        "s3_secret_access_key",
        "s3_secret_access_key_dek",
        "single",
        None,
    ),
    loc(
        "identity",
        "za_users",
        "totp_secret",
        "totp_secret_dek",
        "single",
        Some(IDENTITY_FIELD),
    ),
    loc(
        "identity",
        "za_mail_settings",
        "smtp_password",
        "smtp_password_dek",
        "single",
        Some(IDENTITY_FIELD),
    ),
    loc(
        "identity",
        "za_mail_settings",
        "graph_client_secret",
        "graph_client_secret_dek",
        "single",
        Some(IDENTITY_FIELD),
    ),
];

/// "empty", "single", or the provider name of the wrapped DEK.
pub fn shape(secret: Option<&str>, dek: Option<&str>) -> Result<String, VaultError> {
    if secret.is_none_or(str::is_empty) {
        return Ok("empty".into());
    }
    match dek {
        None | Some("") => Ok("single".into()),
        Some(d) => provider_of(d),
    }
}

pub fn at_target(
    l: &Location,
    secret: Option<&str>,
    dek: Option<&str>,
    target: &str,
) -> Result<bool, VaultError> {
    let s = shape(secret, dek)?;
    if s == "empty" {
        return Ok(true);
    }
    if target == ENV_PROVIDER {
        if l.env_form == "single" {
            return Ok(s == "single");
        }
        return Ok(s == "single" || s == ENV_PROVIDER);
    }
    Ok(s == target)
}

/// Everything the rules need done for them (`rewrap.Crypto`).
pub trait RewrapCrypto {
    fn env_key(&self) -> &[u8];
    /// Ask the running vault to re-wrap a DEK for `provider` without handing the DEK out.
    fn rewrap(&self, wrapped_dek: &str, provider: &str) -> Result<String, VaultError>;
    /// `Ok(false)`: does not open; `Err`: the vault could not be asked.
    fn check(
        &self,
        ciphertext: &str,
        wrapped_dek: &str,
        purpose: Option<&str>,
    ) -> Result<bool, VaultError>;
    fn new_dek(&self) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

fn env_wrap(dek: &[u8], c: &dyn RewrapCrypto) -> Result<String, VaultError> {
    EnvProvider::new(c.env_key()).wrap(dek)
}

fn env_unwrap(wrapped: &str, c: &dyn RewrapCrypto) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    EnvProvider::new(c.env_key()).unwrap(wrapped)
}

/// New (secret, dek) for a row that is not at the target. The plaintext is unchanged.
pub fn convert(
    l: &Location,
    secret: &str,
    dek: Option<&str>,
    target: &str,
    c: &dyn RewrapCrypto,
) -> Result<(String, Option<String>), VaultError> {
    let s = shape(Some(secret), dek)?;
    if s == "empty" || at_target(l, Some(secret), dek, target)? {
        return Ok((secret.to_string(), dek.map(str::to_string)));
    }
    if target != ENV_PROVIDER {
        if s == "single" {
            let new = c.new_dek()?;
            let plain = decrypt_secret(secret, c.env_key()).map_err(crypto)?;
            let sealed = encrypt_secret(&plain, &data_key(&new, l.purpose)?).map_err(crypto)?;
            return Ok((sealed, Some(c.rewrap(&env_wrap(&new, c)?, target)?)));
        }
        let d = dek.ok_or_else(|| val("missing wrapped key"))?;
        return Ok((secret.to_string(), Some(c.rewrap(d, target)?)));
    }
    let d = dek.ok_or_else(|| val("missing wrapped key"))?;
    let env_wrapped = if s == ENV_PROVIDER {
        d.to_string()
    } else {
        c.rewrap(d, ENV_PROVIDER)?
    };
    if l.env_form == "envelope" {
        return Ok((secret.to_string(), Some(env_wrapped)));
    }
    let plain = decrypt_secret(secret, &data_key(&env_unwrap(&env_wrapped, c)?, l.purpose)?)
        .map_err(crypto)?;
    Ok((encrypt_secret(&plain, c.env_key()).map_err(crypto)?, None))
}

/// Whether a stored secret can be read right now. A sealed or unreachable vault is an `Err`,
/// not `Ok(false)`.
pub fn opens(
    l: &Location,
    secret: Option<&str>,
    dek: Option<&str>,
    c: &dyn RewrapCrypto,
) -> Result<bool, VaultError> {
    match shape(secret, dek)?.as_str() {
        "empty" => Ok(true),
        "single" => Ok(decrypt_secret(secret.unwrap_or(""), c.env_key()).is_ok()),
        _ => c.check(secret.unwrap_or(""), dek.unwrap_or(""), l.purpose),
    }
}

#[cfg(test)]
mod tests;
