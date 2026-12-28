//! Rust port of `core/libs/servicetoken`: short-lived HS256 JWTs for
//! service-to-service calls. Wire-compatible with the Python implementation
//! (same claims: iss, aud, iat, exp, optional sub), so Python and Rust
//! services can call each other during the migration.
//!
//! - this file: HS256 service tokens (`token.py`);
//! - [`signed`]: per-service Ed25519 caller tokens (`signed.py`);
//! - [`gateway`]: gateway-signed user identity headers (`gateway.py`);
//! - [`reader`]: `user_or_caller` / `<callee>/read` (`reader.py`).

pub mod gateway;
pub mod reader;
pub mod signed;

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_TTL_SECONDS: u64 = 60;

#[derive(Debug)]
pub struct ServiceTokenError(pub String);

/// A refusal to put on the wire as `{"detail": detail}` with HTTP `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub detail: String,
}
impl Refusal {
    pub fn new(status: u16, detail: impl Into<String>) -> Self {
        Refusal {
            status,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    // PyJWT only requires what the validator asks for (aud, exp); iss/iat are optional.
    #[serde(default)]
    pub iss: String,
    pub aud: String,
    #[serde(default)]
    pub iat: u64,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn mint(
    issuer: &str,
    audience: &str,
    secret: &str,
    ttl_seconds: u64,
    subject: Option<&str>,
) -> Result<String, ServiceTokenError> {
    let iat = now();
    let claims = Claims {
        iss: issuer.into(),
        aud: audience.into(),
        iat,
        exp: iat + ttl_seconds,
        sub: subject.map(str::to_owned),
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| ServiceTokenError(e.to_string()))
}

pub fn verify(
    token: &str,
    expected_audience: &str,
    secret: &str,
) -> Result<Claims, ServiceTokenError> {
    let mut v = Validation::new(Algorithm::HS256);
    v.set_audience(&[expected_audience]);
    v.set_required_spec_claims(&["exp", "aud"]);
    v.leeway = 0; // PyJWT default: no leeway
    decode::<Claims>(token, &DecodingKey::from_secret(secret.as_bytes()), &v)
        .map(|d| d.claims)
        .map_err(|e| ServiceTokenError(e.to_string()))
}

impl std::fmt::Display for ServiceTokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ServiceTokenError {}

#[cfg(test)]
mod tests {
    use super::*;

    // Minted by PyJWT 2.x: {"iss":"api-gateway","aud":"recording-service","iat":1,"exp":4102444800},
    // secret "interop-secret", HS256. Proves a Python-minted token verifies here.
    const PY_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJhcGktZ2F0ZXdheSIsImF1ZCI6InJlY29yZGluZy1zZXJ2aWNlIiwiaWF0IjoxLCJleHAiOjQxMDI0NDQ4MDB9.JuoFuQWmRov9ybEJpcXCjIVdH91RZkQvJy5S8md7SDA";

    #[test]
    fn roundtrip() {
        let t = mint("a", "b", "s", 60, Some("u1")).unwrap();
        let c = verify(&t, "b", "s").unwrap();
        assert_eq!((c.iss.as_str(), c.sub.as_deref()), ("a", Some("u1")));
    }
    #[test]
    fn wrong_audience_secret_and_expiry_rejected() {
        let t = mint("a", "b", "s", 60, None).unwrap();
        assert!(verify(&t, "other", "s").is_err());
        assert!(verify(&t, "b", "wrong").is_err());
        let expired = mint("a", "b", "s", 0, None).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(verify(&expired, "b", "s").is_err());
    }
    #[test]
    fn token_without_iss_and_iat_verifies_like_pyjwt() {
        let c = Claims {
            iss: String::new(),
            aud: "b".into(),
            iat: 0,
            exp: now() + 60,
            sub: None,
        };
        let t = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &serde_json::json!({"aud": c.aud, "exp": c.exp}),
            &EncodingKey::from_secret(b"s"),
        )
        .unwrap();
        assert!(verify(&t, "b", "s").is_ok());
    }
    #[test]
    fn python_minted_token_verifies() {
        let c = verify(PY_TOKEN, "recording-service", "interop-secret").unwrap();
        assert_eq!(c.iss, "api-gateway");
    }
}
