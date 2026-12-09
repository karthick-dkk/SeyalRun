//! Port of `core/libs/secrets/{__init__,scope}.py` and of `core/libs/dbcore/crypto.py`.
//!
//! `libs/secrets` itself holds no cryptography (a startup check and the service/secret scope
//! map). The secret text format every row uses lives in `libs/dbcore/crypto.py`, so it is ported
//! here too: `base64( nonce(12) || AES-256-GCM ciphertext || tag(16) )`, no associated data, key
//! from scrypt(N=2^14, r=8, p=1, 32 bytes) over `ZA_VAULT_PASSWORD` and `ZA_VAULT_SALT` (hex).
//!
//! Known differences from Python, all on the side of rejecting more:
//! - the base64 decoder is strict (standard alphabet, padding required); Python's `b64decode`
//!   silently drops characters outside the alphabet. Text Python itself wrote always decodes.
//! - only 32-byte keys are accepted (Python's AESGCM also takes 16 and 24).
#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::Zeroizing;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// Why a secret could not be sealed or opened. The text never carries key or plaintext bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Key is not 32 bytes, or password/salt unusable.
    BadKey(&'static str),
    /// Text is not valid base64 or is too short to hold a nonce and a tag.
    Malformed,
    /// Authentication failed: wrong key or tampered data.
    Auth,
    /// Decrypted bytes are not UTF-8.
    NotUtf8,
    Rng,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CryptoError::BadKey(m) => m,
            CryptoError::Malformed => "malformed ciphertext",
            CryptoError::Auth => "authentication failed",
            CryptoError::NotUtf8 => "plaintext is not UTF-8",
            CryptoError::Rng => "random source failed",
        })
    }
}
impl std::error::Error for CryptoError {}

/// Python `bytes.fromhex`: pairs of hex digits, ASCII whitespace allowed between pairs.
fn from_hex_py(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    let val = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
            continue;
        }
        let hi = val(b[i])?;
        let lo = val(*b.get(i + 1)?)?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    Some(out)
}

/// `derive_key`: 256-bit AES key from the vault password and hex salt via scrypt.
pub fn derive_key(
    vault_password: &str,
    vault_salt_hex: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if vault_password.is_empty() || vault_salt_hex.is_empty() {
        return Err(CryptoError::BadKey(
            "ZA_VAULT_PASSWORD and ZA_VAULT_SALT must both be set",
        ));
    }
    let salt = from_hex_py(vault_salt_hex).ok_or(CryptoError::BadKey("salt is not hex"))?;
    let params =
        scrypt::Params::new(14, 8, 1, KEY_LEN).map_err(|_| CryptoError::BadKey("scrypt params"))?;
    let mut out = Zeroizing::new(vec![0u8; KEY_LEN]);
    scrypt::scrypt(vault_password.as_bytes(), &salt, &params, &mut out)
        .map_err(|_| CryptoError::BadKey("scrypt failed"))?;
    Ok(out)
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm, CryptoError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::BadKey("key must be 32 bytes"))
}

/// Seal with a caller-chosen nonce and optional associated data. Test and interop use only:
/// never reuse a nonce under one key.
pub fn seal_with_nonce(
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ct = cipher(key)?
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Auth)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `nonce || ciphertext || tag` for `plaintext`, fresh random nonce.
pub fn seal(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| CryptoError::Rng)?;
    seal_with_nonce(plaintext, key, &nonce, aad)
}

/// Inverse of [`seal`]. Never panics on short or hostile input.
pub fn open(raw: &[u8], key: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if raw.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let (nonce, ct) = raw.split_at(NONCE_LEN);
    cipher(key)?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Auth)
}

/// `encrypt_secret`: base64 text.
pub fn encrypt_secret(plaintext: &str, key: &[u8]) -> Result<String, CryptoError> {
    Ok(STANDARD.encode(seal(plaintext.as_bytes(), key, b"")?))
}

/// `decrypt_secret`: opens text written by [`encrypt_secret`] or by Python.
pub fn decrypt_secret(ciphertext_b64: &str, key: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    let raw = STANDARD
        .decode(ciphertext_b64.as_bytes())
        .map_err(|_| CryptoError::Malformed)?;
    let pt = open(&raw, key, b"")?;
    String::from_utf8(pt.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::NotUtf8)
}

// ── scope.py ────────────────────────────────────────────────────────────────

pub const SERVICES: [&str; 10] = [
    "identity-service",
    "inventory-service",
    "terminal-service",
    "recording-service",
    "api-gateway",
    "automation-service",
    "zabbix-integration-service",
    "metrics-service",
    "posture-service",
    "mcp-server",
];

fn all_but_mcp() -> BTreeSet<&'static str> {
    SERVICES
        .iter()
        .copied()
        .filter(|s| *s != "mcp-server")
        .collect()
}

fn set(items: &[&'static str]) -> BTreeSet<&'static str> {
    items.iter().copied().collect()
}

/// Which services may hold each secret (`HOLDERS` in scope.py).
pub fn holders() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let all = all_but_mcp();
    let mut m = BTreeMap::new();
    let mut ins = |k: &'static str, v: BTreeSet<&'static str>| {
        m.insert(k, v);
    };
    let mut no_gw = all.clone();
    no_gw.remove("api-gateway");
    ins("DB_PASSWORD", no_gw);
    ins(
        "REDIS_URL",
        set(&[
            "api-gateway",
            "automation-service",
            "identity-service",
            "terminal-service",
            "zabbix-integration-service",
        ]),
    );
    ins("REDIS_PASSWORD", set(&[]));
    ins(
        "JWT_SECRET",
        set(&["identity-service", "inventory-service"]),
    );
    ins("SERVICE_JWT_SECRET", all);
    ins("API_TOKEN_PEPPER", set(&["identity-service"]));
    ins(
        "ZA_VAULT_PASSWORD",
        set(&["identity-service", "inventory-service"]),
    );
    ins(
        "ZA_VAULT_SALT",
        set(&["identity-service", "inventory-service"]),
    );
    ins(
        "VAULT_FIELD_SECRET",
        set(&["identity-service", "inventory-service"]),
    );
    ins("AUTOMATION_SIGNING_KEY", set(&["automation-service"]));
    ins("TERMINAL_SIGNING_KEY", set(&["terminal-service"]));
    ins("IDENTITY_SIGNING_KEY", set(&["identity-service"]));
    ins("INVENTORY_SIGNING_KEY", set(&["inventory-service"]));
    ins("ZABBIX_SIGNING_KEY", set(&["zabbix-integration-service"]));
    ins("POSTURE_SIGNING_KEY", set(&["posture-service"]));
    ins("GATEWAY_SIGNING_KEY", set(&["api-gateway"]));
    ins(
        "ZABBIX_API_TOKEN",
        set(&[
            "identity-service",
            "inventory-service",
            "zabbix-integration-service",
        ]),
    );
    ins(
        "ZABBIX_WEBHOOK_HMAC_SECRET",
        set(&["zabbix-integration-service"]),
    );
    ins("ZABBIX_MODULE_SECRET", set(&["identity-service"]));
    ins("VAULT_TOKEN", set(&["inventory-service"]));
    ins("VAULT_SECRET_ID", set(&["inventory-service"]));
    ins("S3_ACCESS_KEY_ID", set(&["recording-service"]));
    ins("S3_SECRET_ACCESS_KEY", set(&["recording-service"]));
    m
}

/// Secrets this service must not receive, sorted.
pub fn withheld_from(service: &str) -> Vec<&'static str> {
    holders()
        .into_iter()
        .filter(|(_, h)| !h.contains(service))
        .map(|(k, _)| k)
        .collect()
}

// ── __init__.py ─────────────────────────────────────────────────────────────

/// Raised at startup when one or more required secrets are unset or empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingSecretError(pub String);

impl fmt::Display for MissingSecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for MissingSecretError {}

/// Python `str.isspace` set: Unicode White_Space plus U+001C..U+001F.
fn py_blank(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// `require_secrets`: `fields` are (settings attribute name, value or None when unset).
/// The message names the upper-case env vars, sorted, exactly as Python does.
pub fn require_secrets(fields: &[(&str, Option<&str>)]) -> Result<(), MissingSecretError> {
    let mut missing: Vec<String> = fields
        .iter()
        .filter(|(_, v)| v.is_none_or(py_blank))
        .map(|(n, _)| n.to_uppercase())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    missing.sort();
    Err(MissingSecretError(format!(
        "Refusing to start: required secret(s) unset or empty: {}. Set them in .env (e.g. generate with `openssl rand -hex 32`, or `openssl rand -hex 16` for *_SALT).",
        missing.join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn round_trip_and_empty_and_unicode() {
        for pt in ["", "hunter2", "pässwörd ✓ 日本語", &"x".repeat(100_000)] {
            let ct = encrypt_secret(pt, &KEY).unwrap();
            assert_eq!(decrypt_secret(&ct, &KEY).unwrap().as_str(), pt);
        }
    }

    #[test]
    fn fixed_vector_layout() {
        let raw = seal_with_nonce(b"abc", &KEY, &[1u8; 12], b"").unwrap();
        assert_eq!(raw.len(), 12 + 3 + 16);
        assert_eq!(&raw[..12], &[1u8; 12]);
        assert_eq!(open(&raw, &KEY, b"").unwrap().as_slice(), b"abc");
    }

    #[test]
    fn rejects_wrong_key_tamper_truncation_garbage() {
        let ct = encrypt_secret("secret", &KEY).unwrap();
        assert_eq!(
            decrypt_secret(&ct, &[8u8; 32]).unwrap_err(),
            CryptoError::Auth
        );
        let mut raw = STANDARD.decode(&ct).unwrap();
        for i in 0..raw.len() {
            let mut t = raw.clone();
            t[i] ^= 1;
            assert!(decrypt_secret(&STANDARD.encode(&t), &KEY).is_err());
        }
        for n in 0..raw.len() {
            assert!(decrypt_secret(&STANDARD.encode(&raw[..n]), &KEY).is_err());
        }
        raw.push(0);
        assert!(decrypt_secret(&STANDARD.encode(&raw), &KEY).is_err());
        for bad in ["", "!!!", "====", "AAAA", "\u{0}", "é"] {
            assert!(decrypt_secret(bad, &KEY).is_err());
        }
        assert!(decrypt_secret(&ct, &[1u8; 31]).is_err());
        assert!(encrypt_secret("x", &[]).is_err());
    }

    #[test]
    fn non_utf8_plaintext_rejected() {
        let raw = seal(&[0xff, 0xfe], &KEY, b"").unwrap();
        assert_eq!(
            decrypt_secret(&STANDARD.encode(raw), &KEY).unwrap_err(),
            CryptoError::NotUtf8
        );
    }

    #[test]
    fn derive_key_inputs() {
        assert!(derive_key("", "00").is_err());
        assert!(derive_key("pw", "").is_err());
        assert!(derive_key("pw", "zz").is_err());
        assert!(derive_key("pw", "abc").is_err());
        let a = derive_key("pw", "00112233").unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(a, derive_key("pw", "00 11 22 33").unwrap());
        assert_ne!(a, derive_key("pw2", "00112233").unwrap());
    }

    #[test]
    fn scope_map() {
        assert!(withheld_from("api-gateway").contains(&"DB_PASSWORD"));
        assert!(!withheld_from("identity-service").contains(&"JWT_SECRET"));
        assert!(withheld_from("mcp-server").contains(&"SERVICE_JWT_SECRET"));
        assert!(withheld_from("recording-service")
            .windows(2)
            .all(|w| w[0] < w[1]));
    }

    #[test]
    fn require_secrets_message() {
        assert!(require_secrets(&[("jwt_secret", Some("x"))]).is_ok());
        let e = require_secrets(&[
            ("zeta", None),
            ("jwt_secret", Some(" \t\u{1c}")),
            ("ok", Some("v")),
        ])
        .unwrap_err();
        assert!(e.0.contains("JWT_SECRET, ZETA."));
    }
}
