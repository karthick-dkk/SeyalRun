//! app/security.py: Argon2id password and PAT hashing (argon2-cffi defaults: t=3, m=64 MiB,
//! p=4, 32-byte tag, 16-byte salt), PAT generation.

use crate::S;
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::Engine;
use rand::RngCore;

const PAT_PREFIX: &str = "sr_";

fn hasher() -> Argon2<'static> {
    let p = Params::new(65536, 3, 4, Some(32)).expect("argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
}

/// `PasswordHasher().hash(pw)`: encoded `$argon2id$v=19$m=65536,t=3,p=4$...`.
pub fn hash_password_sync(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let salt = SaltString::encode_b64(&salt).expect("salt");
    hasher()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string()
}

/// `PasswordHasher().verify(hash, pw)` with every failure folded into false.
pub fn verify_sync(password: &str, hash: &str) -> bool {
    if hash.is_empty() {
        return false;
    }
    match PasswordHash::new(hash) {
        // verify_password reads the parameters from the stored hash.
        Ok(ph) => Argon2::default()
            .verify_password(password.as_bytes(), &ph)
            .is_ok(),
        Err(_) => false,
    }
}

pub async fn hash_password(password: &str) -> String {
    let p = password.to_string();
    tokio::task::spawn_blocking(move || hash_password_sync(&p))
        .await
        .expect("hash task")
}

pub async fn verify_password(password: &str, hash: &str) -> bool {
    let (p, h) = (password.to_string(), hash.to_string());
    tokio::task::spawn_blocking(move || verify_sync(&p, &h))
        .await
        .unwrap_or(false)
}

/// `"sr_" + secrets.token_urlsafe(32)`.
pub fn generate_pat() -> String {
    format!("{PAT_PREFIX}{}", token_urlsafe(32))
}

/// `secrets.token_urlsafe(n)`: n random bytes, unpadded URL-safe base64.
pub fn token_urlsafe(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `raw_token[: len("sr_") + 6]` (by characters).
pub fn pat_prefix(raw: &str) -> String {
    raw.chars().take(PAT_PREFIX.len() + 6).collect()
}

pub async fn hash_pat(s: &S, raw: &str) -> String {
    hash_password(&format!("{raw}{}", s.cfg.api_token_pepper)).await
}

pub async fn verify_pat(s: &S, raw: &str, hash: &str) -> bool {
    verify_password(&format!("{raw}{}", s.cfg.api_token_pepper), hash).await
}
