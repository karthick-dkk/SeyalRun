//! app/vault.py: MFA seeds and mail credentials. `KMS_PROVIDER=env`: AES-256-GCM under the
//! ZA_VAULT key in this process; anything else: inventory-service's vault seals/opens a
//! per-field DEK (`<field>` + `<field>_dek`).

use crate::{fapi::Fail, util, S};
use axum::http::{header::HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub const FIELD_AUDIENCE: &str = "inventory-service/vault-field";
const READY_TTL: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub enum VaultErr {
    Sealed,
    Unavailable(String),
    /// Crypto failure (wrong key, malformed ciphertext): Python raises, FastAPI answers 500.
    Other(String),
}

impl std::fmt::Display for VaultErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultErr::Sealed => f.write_str("the vault is sealed"),
            VaultErr::Unavailable(m) | VaultErr::Other(m) => f.write_str(m),
        }
    }
}

impl From<VaultErr> for Fail {
    fn from(e: VaultErr) -> Fail {
        match e {
            VaultErr::Sealed => {
                let mut r = crate::fapi::json_response(
                    503,
                    &json!({"detail": "Vault is sealed. Ask an admin to unseal it.", "code": "vault_sealed"}),
                );
                r.headers_mut()
                    .insert("x-vault-state", HeaderValue::from_static("sealed"));
                Fail::Resp(Box::new(r))
            }
            VaultErr::Unavailable(_) => Fail::Resp(Box::new(crate::fapi::json_response(
                503,
                &json!({"detail": "Vault service is unreachable. Try again shortly.", "code": "vault_unavailable"}),
            ))),
            VaultErr::Other(m) => {
                tracing::error!("vault: {m}");
                Fail::Unhandled
            }
        }
    }
}

pub fn uses_central_vault(s: &S) -> bool {
    s.cfg.kms_provider != "env"
}

fn key(s: &S) -> Result<Vec<u8>, VaultErr> {
    sr_secrets::derive_key(&s.cfg.za_vault_password, &s.cfg.za_vault_salt)
        .map(|k| k.to_vec())
        .map_err(|e| VaultErr::Other(format!("{e:?}")))
}

pub fn encrypt(s: &S, pt: &str) -> Result<String, VaultErr> {
    sr_secrets::encrypt_secret(pt, &key(s)?).map_err(|e| VaultErr::Other(format!("{e:?}")))
}
pub fn decrypt(s: &S, ct: &str) -> Result<String, VaultErr> {
    sr_secrets::decrypt_secret(ct, &key(s)?)
        .map(|z| z.to_string())
        .map_err(|e| VaultErr::Other(format!("{e:?}")))
}

async fn vault_call(s: &S, method: &str, path: &str, body: Option<Value>) -> Result<Value, VaultErr> {
    let tok = sr_servicetoken::mint(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.service_jwt_secret,
        sr_servicetoken::DEFAULT_TTL_SECONDS,
        None,
    )
    .map_err(|e| VaultErr::Unavailable(e.0))?;
    let url = format!("{}/api/v1/internal/vault{path}", s.cfg.inventory_service_url);
    let mut rb = s
        .http
        .request(method.parse().unwrap_or(reqwest::Method::GET), url)
        .timeout(Duration::from_secs(5))
        .header("X-Service-Token", tok);
    if path == "/seal-field" || path == "/open-field" {
        if s.cfg.vault_field_secret.is_empty() {
            return Err(VaultErr::Unavailable("VAULT_FIELD_SECRET is not set".into()));
        }
        let t = sr_servicetoken::mint(
            crate::SERVICE,
            FIELD_AUDIENCE,
            &s.cfg.vault_field_secret,
            sr_servicetoken::DEFAULT_TTL_SECONDS,
            None,
        )
        .map_err(|e| VaultErr::Unavailable(e.0))?;
        rb = rb.header(HeaderName::from_static("x-vault-field-token"), t);
    }
    if let Some(b) = body {
        rb = rb.header("content-type", "application/json").body(b.to_string());
    }
    let resp = rb
        .send()
        .await
        .map_err(|_| VaultErr::Unavailable("the vault service is unreachable".into()))?;
    let st = resp.status().as_u16();
    if st == 503
        && resp
            .headers()
            .get("x-vault-state")
            .and_then(|v| v.to_str().ok())
            == Some("sealed")
    {
        return Err(VaultErr::Sealed);
    }
    if st != 200 {
        return Err(VaultErr::Unavailable(format!(
            "the vault service answered {st}"
        )));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| VaultErr::Unavailable(e.to_string()))
}

/// (ciphertext, wrapped_dek or None); store both.
pub async fn seal_field(s: &S, pt: &str) -> Result<(String, Option<String>), VaultErr> {
    if !uses_central_vault(s) {
        return Ok((encrypt(s, pt)?, None));
    }
    let out = vault_call(s, "POST", "/seal-field", Some(json!({"plaintext": pt}))).await?;
    let ct = out["ciphertext"].as_str().ok_or_else(|| VaultErr::Unavailable("bad vault reply".into()))?;
    let dek = out["wrapped_dek"].as_str().map(str::to_string);
    Ok((ct.to_string(), dek))
}

pub async fn open_field(s: &S, ct: &str, dek: Option<&str>) -> Result<String, VaultErr> {
    match dek.filter(|d| !d.is_empty()) {
        None => decrypt(s, ct),
        Some(d) => {
            let out = vault_call(
                s,
                "POST",
                "/open-field",
                Some(json!({"ciphertext": ct, "wrapped_dek": d})),
            )
            .await?;
            out["plaintext"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| VaultErr::Unavailable("bad vault reply".into()))
        }
    }
}

/// Sign-in asks this first so a sealed vault is reported as such, not as a wrong MFA code.
pub async fn require_vault_open(s: &S) -> Result<(), VaultErr> {
    if !uses_central_vault(s) {
        return Ok(());
    }
    if s.vault_ready_at
        .lock()
        .unwrap()
        .is_some_and(|t| t.elapsed() < READY_TTL)
    {
        return Ok(());
    }
    let st = vault_call(s, "GET", "/status", None).await?;
    if !util::truthy(st.get("ready")) {
        if st.get("state").and_then(Value::as_str) == Some("unavailable") {
            return Err(VaultErr::Unavailable("the key service is unreachable".into()));
        }
        return Err(VaultErr::Sealed);
    }
    *s.vault_ready_at.lock().unwrap() = Some(Instant::now());
    Ok(())
}
