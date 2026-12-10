//! Private keys the way the Python service handles them:
//! - `import_private_key`: asyncssh.import_private_key(data, passphrase) (what _ssh_exec /
//!   _host_session log in with), including asyncssh's format detection and its error texts;
//! - `openssh_public_line`: cryptography's load_ssh_private_key(data, password=None) followed by
//!   public_bytes(OpenSSH) (account_push / rotate_secret);
//! - `generate_private_key`: asyncssh.generate_private_key(alg).export_private_key().
//!
//! The actual key maths is ssh-key's (re-exported by russh); only the decisions and messages
//! around it are ported.

use super::ssh::SshError;
use base64::Engine;
use russh::keys::ssh_key::{
    self,
    private::{EcdsaKeypair, KeypairData, RsaKeypair},
    Algorithm, EcdsaCurve, LineEnding, PrivateKey, PublicKey,
};
use serde_json::Value;

fn kie(msg: impl Into<String>) -> SshError {
    SshError::new("KeyImportError", msg)
}
fn kee(msg: impl Into<String>) -> SshError {
    SshError::new("KeyEncryptionError", msg)
}

// ------------------------------------------------------------------ binascii.a2b_base64

/// CPython's non-strict `binascii.a2b_base64`: characters outside the alphabet are skipped,
/// complete padding ends the data. Err = the binascii.Error text.
pub fn a2b_base64(data: &[u8]) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let (mut quad_pos, mut left, mut pads, mut count) = (0u8, 0u8, 0usize, 0usize);
    for &c in data {
        if c == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos as usize + pads >= 4 {
                    return Ok(out);
                }
            }
            continue;
        }
        let Some(v) = val(c) else { continue };
        pads = 0;
        count += 1;
        match quad_pos {
            0 => {
                quad_pos = 1;
                left = v;
            }
            1 => {
                quad_pos = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    match quad_pos {
        0 => Ok(out),
        1 => Err(format!(
            "Invalid base64-encoded string: number of data characters ({count}) cannot be 1 more than a multiple of 4"
        )),
        _ => Err("Incorrect padding".into()),
    }
}

fn b64_wrapped(label: &str, der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

// ------------------------------------------------------------------ SSH packet reader

struct Packet<'a> {
    b: &'a [u8],
}
impl<'a> Packet<'a> {
    fn u32(&mut self) -> Option<u32> {
        if self.b.len() < 4 {
            return None;
        }
        let v = u32::from_be_bytes([self.b[0], self.b[1], self.b[2], self.b[3]]);
        self.b = &self.b[4..];
        Some(v)
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.b.len() < n {
            return None;
        }
        let (s, rest) = self.b.split_at(n);
        self.b = rest;
        Some(s)
    }
}

// ------------------------------------------------------------------ DER structure check

/// asyncssh's der_decode accepts exactly one complete DER value (constructed values are
/// decoded recursively). Only the structure is checked here.
fn der_ok(data: &[u8]) -> bool {
    fn one(d: &[u8]) -> Option<usize> {
        let mut i = 0;
        let tag = *d.get(i)?;
        i += 1;
        if tag & 0x1f == 0x1f {
            loop {
                let b = *d.get(i)?;
                i += 1;
                if b & 0x80 == 0 {
                    break;
                }
            }
        }
        let l0 = *d.get(i)?;
        i += 1;
        let len = if l0 < 0x80 {
            l0 as usize
        } else if l0 == 0x80 {
            return None;
        } else {
            let n = (l0 & 0x7f) as usize;
            if n > 4 {
                return None;
            }
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | *d.get(i)? as usize;
                i += 1;
            }
            v
        };
        let end = i.checked_add(len)?;
        if end > d.len() {
            return None;
        }
        if tag & 0x20 != 0 {
            let mut j = i;
            while j < end {
                j += one(&d[j..end])?;
            }
        }
        Some(end)
    }
    one(data) == Some(data.len())
}

// ------------------------------------------------------------------ PKCS#1 PEM decryption

fn pbkdf1_md5(pass: &[u8], salt: &[u8], key_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_size {
        let mut c = md5::Context::new();
        c.consume(&prev);
        c.consume(pass);
        c.consume(salt);
        prev = c.compute().0.to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_size);
    out
}

fn pkcs1_decrypt(data: &[u8], alg: &[u8], iv: &[u8], pass: &str) -> Option<Vec<u8>> {
    use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
    let key_size = match alg {
        b"AES-128-CBC" => 16,
        b"AES-192-CBC" => 24,
        b"AES-256-CBC" => 32,
        // DES-CBC / DES-EDE3-CBC: not available in this build (residual difference).
        _ => return None,
    };
    if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 || iv.len() < 8 {
        return None;
    }
    let key = pbkdf1_md5(pass.as_bytes(), &iv[..8], key_size);
    let mut buf = data.to_vec();
    let ok = match key_size {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .is_ok(),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(&key, iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .is_ok(),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .is_ok(),
    };
    if !ok {
        return None;
    }
    let pad = *buf.last()? as usize;
    if !(1..=16).contains(&pad) || buf[buf.len() - pad..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    buf.truncate(buf.len() - pad);
    Some(buf)
}

// ------------------------------------------------------------------ import_private_key

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_CIPHERS: [&str; 16] = [
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
    "aes256-cbc",
    "aes192-cbc",
    "aes128-cbc",
    "3des-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "seed-cbc@ssh.com",
    "arcfour256",
    "arcfour128",
    "arcfour",
];
/// asyncssh's private key algorithms; the first five are the ones this build can use.
const RUST_ALGS: [&str; 5] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
];

fn rstrip_ascii(b: &[u8]) -> &[u8] {
    let mut e = b.len();
    while e > 0 && matches!(b[e - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        e -= 1;
    }
    &b[..e]
}
fn strip_ascii(b: &[u8]) -> &[u8] {
    let r = rstrip_ascii(b);
    let mut s = 0;
    while s < r.len() && matches!(r[s], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        s += 1;
    }
    &r[s..]
}

/// misc.match_base64: the footer `-----END <rest>` on its own line (trailing whitespace
/// allowed), searched from `start`. Returns (body, ()).
fn find_footer<'a>(data: &'a [u8], start: usize, rest: &[u8]) -> Option<&'a [u8]> {
    let mut footer = b"-----END".to_vec();
    footer.extend_from_slice(rest);
    let mut pos = start;
    while pos <= data.len() {
        // `^` in MULTILINE mode: at the start or right after a newline.
        let line_start = pos == 0 || data[pos - 1] == b'\n';
        if line_start && data[pos..].starts_with(&footer) {
            let mut j = pos + footer.len();
            while j < data.len() && matches!(data[j], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                j += 1;
            }
            // `[ \t\n\r\f\v]*$` can always backtrack to a newline or the end; it fails only
            // when non-whitespace follows on the same line.
            let mut k = pos + footer.len();
            let mut ok = false;
            while k <= j {
                if k == data.len() || data[k] == b'\n' {
                    ok = true;
                    break;
                }
                k += 1;
            }
            if ok {
                return Some(&data[start..pos]);
            }
        }
        match data[pos..].iter().position(|&c| c == b'\n') {
            Some(i) => pos += i + 1,
            None => break,
        }
    }
    None
}

fn openssh_private(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey, SshError> {
    let invalid = || kie("Invalid OpenSSH private key");
    if !data.starts_with(OPENSSH_MAGIC) {
        return Err(kie("Unrecognized OpenSSH private key type"));
    }
    let mut p = Packet {
        b: &data[OPENSSH_MAGIC.len()..],
    };
    let cipher = p.string().ok_or_else(invalid)?;
    let kdf = p.string().ok_or_else(invalid)?;
    let _kdf_data = p.string().ok_or_else(invalid)?;
    let nkeys = p.u32().ok_or_else(invalid)?;
    let _pubkey = p.string().ok_or_else(invalid)?;
    let key_data = p.string().ok_or_else(invalid)?;
    if nkeys != 1 {
        return Err(invalid());
    }
    if cipher != b"none" {
        if passphrase.is_none() {
            return Err(kie("Passphrase must be specified to import encrypted private keys"));
        }
        let name = String::from_utf8_lossy(cipher);
        if !OPENSSH_CIPHERS.contains(&name.as_ref()) {
            return Err(kee(format!("Unknown cipher: {name}")));
        }
        if kdf != b"bcrypt" {
            return Err(kee(format!("Unknown kdf: {}", String::from_utf8_lossy(kdf))));
        }
        // The Python image has no bcrypt module: every encrypted OpenSSH key fails here.
        return Err(kee("OpenSSH private key encryption requires bcrypt with KDF support"));
    }
    let mut k = Packet { b: key_data };
    let c1 = k.u32().ok_or_else(invalid)?;
    let c2 = k.u32().ok_or_else(invalid)?;
    if c1 != c2 {
        return Err(invalid());
    }
    let alg = k.string().ok_or_else(invalid)?;
    let alg = String::from_utf8_lossy(alg);
    if !RUST_ALGS.contains(&alg.as_ref()) {
        // ssh-dss, ssh-ed448, ecdsa-sha2-1.3.132.0.10 and sk-* keys import in asyncssh but
        // cannot be used by this build (residual difference); anything else is unknown there too.
        return Err(kie("Unknown OpenSSH private key algorithm"));
    }
    PrivateKey::from_bytes(data).map_err(|_| invalid())
}

fn pem_private(
    pem_name: &[u8],
    headers: &[(Vec<u8>, Vec<u8>)],
    mut data: Vec<u8>,
    passphrase: Option<&str>,
) -> Result<PrivateKey, SshError> {
    if pem_name == b"OPENSSH" {
        return openssh_private(&data, passphrase);
    }
    let header = |k: &[u8]| {
        headers
            .iter()
            .rev()
            .find(|(h, _)| h.as_slice() == k)
            .map(|(_, v)| v.clone())
    };
    if header(b"Proc-Type").as_deref() == Some(b"4,ENCRYPTED".as_slice()) {
        let Some(pass) = passphrase else {
            return Err(kie("Passphrase must be specified to import encrypted private keys"));
        };
        let dek = header(b"DEK-Info").unwrap_or_default();
        let parts: Vec<&[u8]> = dek.split(|&c| c == b',').collect();
        if parts.len() != 2 {
            return Err(kie("Invalid PEM encryption params"));
        }
        let iv = hex::decode(parts[1]).map_err(|_| kie("Invalid PEM encryption params"))?;
        data = pkcs1_decrypt(&data, parts[0], &iv, pass)
            .ok_or_else(|| kie("Unable to decrypt PKCS#1 private key"))?;
    }
    if !der_ok(&data) {
        return Err(kie("Invalid PEM private key"));
    }
    let name = String::from_utf8_lossy(pem_name).to_string();
    match name.as_str() {
        "ENCRYPTED" => {
            let Some(pass) = passphrase else {
                return Err(kie("Passphrase must be specified to import encrypted private keys"));
            };
            let pem = b64_wrapped("ENCRYPTED PRIVATE KEY", &data);
            russh::keys::decode_secret_key(&pem, Some(pass))
                .map_err(|_| kie("Unable to decrypt PKCS#8 private key"))
        }
        "" => russh::keys::decode_secret_key(&b64_wrapped("PRIVATE KEY", &data), None)
            .map_err(|_| kie("Invalid PKCS#8 private key")),
        "RSA" | "EC" => russh::keys::decode_secret_key(
            &b64_wrapped(&format!("{name} PRIVATE KEY"), &data),
            None,
        )
        .map_err(|_| kie(format!("Invalid {name} private key"))),
        // DSA keys import in asyncssh but cannot be used by this build (residual difference).
        "DSA" => Err(kie("Invalid DSA private key")),
        _ => Err(kie(format!("Unknown PEM key type: {name}"))),
    }
}

/// asyncssh.import_private_key(data, passphrase=passphrase). A secret value that is not a
/// string is passed by the callers as `None`.
pub fn import_private_key(data: &str, passphrase: Option<&str>) -> Result<PrivateKey, SshError> {
    if !data.is_ascii() {
        return Err(kie("Invalid encoding for key"));
    }
    let d = data.as_bytes();
    let mut start = 0usize;
    loop {
        let nl = d[start..].iter().position(|&c| c == b'\n');
        let end = nl.map(|i| start + i + 1);
        let line = rstrip_ascii(match end {
            Some(e) => &d[start..e],
            None => &d[start..],
        });
        const KT: &[u8] = b" PRIVATE KEY-----";
        if line.starts_with(b"-----BEGIN ") && line.ends_with(KT) {
            let name_end = line.len().saturating_sub(KT.len());
            let pem_name = if name_end > 11 {
                strip_ascii(&line[11..name_end])
            } else {
                &b""[..]
            };
            let after = end.unwrap_or(d.len());
            let body = find_footer(d, after, &line[10..]).ok_or_else(|| kie("Missing PEM footer"))?;
            // _parse_pem: "Key: value" header lines, then base64.
            let mut headers = Vec::new();
            let mut s = 0usize;
            loop {
                let e = body[s..].iter().position(|&c| c == b'\n').map(|i| s + i + 1);
                let l = rstrip_ascii(match e {
                    Some(e) => &body[s..e],
                    None => &body[s..],
                });
                if let Some(c) = l.iter().position(|&c| c == b':') {
                    headers.push((strip_ascii(&l[..c]).to_vec(), strip_ascii(&l[c + 1..]).to_vec()));
                } else {
                    break;
                }
                s = e.unwrap_or(body.len());
            }
            let raw = a2b_base64(&body[s..]).map_err(|_| kie("Invalid PEM data"))?;
            return pem_private(pem_name, &headers, raw, passphrase);
        }
        match end {
            Some(e) => start = e,
            None => break,
        }
    }
    Err(kie("Invalid private key"))
}

/// The key a credential's secret dict logs in with: asyncssh.import_private_key(
/// secret.get("private_key", ""), passphrase=secret.get("passphrase")).
pub fn key_of_secret(secret: &Value) -> Result<PrivateKey, SshError> {
    let data = match secret.get("private_key") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        // asyncssh would raise on a non-str/bytes value; it is never a valid key.
        Some(_) => return Err(kie("Invalid private key")),
    };
    let pass = secret.get("passphrase").and_then(|v| v.as_str());
    import_private_key(&data, pass)
}

// ------------------------------------------------------------------ cryptography

/// cryptography's `load_ssh_private_key(data.encode(), password=None)` then
/// `public_key().public_bytes(OpenSSH, OpenSSH)`. Err = str(exception).
pub fn openssh_public_line(data: &str) -> Result<String, String> {
    const START: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";
    let not = || "Not OpenSSH private key format".to_string();
    let s = data.find(START).ok_or_else(not)?;
    let rest = &data[s + START.len()..];
    let e = rest.find(END).ok_or_else(not)?;
    let raw = a2b_base64(rest[..e].as_bytes())?;
    if !raw.starts_with(OPENSSH_MAGIC) {
        return Err(not());
    }
    let mut p = Packet {
        b: &raw[OPENSSH_MAGIC.len()..],
    };
    let cipher = p.string().ok_or_else(not)?;
    if cipher != b"none" {
        return Err("Key is password-protected, but password was not provided.".into());
    }
    let _kdf = p.string();
    let _kdfo = p.string();
    let _n = p.u32();
    let _pubk = p.string();
    if let Some(kd) = p.string() {
        let mut k = Packet { b: kd };
        let _ = (k.u32(), k.u32());
        if let Some(alg) = k.string() {
            let alg = String::from_utf8_lossy(alg).to_string();
            if !RUST_ALGS.contains(&alg.as_str()) && alg != "ssh-dss" {
                return Err(format!("Unsupported key type: b{}", py_bytes_quote(&alg)));
            }
        }
    }
    let key = PrivateKey::from_bytes(&raw).map_err(|e| format!("{e}"))?;
    public_line(key.public_key())
}

fn py_bytes_quote(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', "\\'"))
    }
}

/// "alg base64" without a comment.
pub fn public_line(k: &PublicKey) -> Result<String, String> {
    PublicKey::new(k.key_data().clone(), "")
        .to_openssh()
        .map_err(|e| format!("{e}"))
}

// ------------------------------------------------------------------ asyncssh.generate_private_key

/// `type(x).__name__` of a JSON value as Python sees it after json.loads.
pub fn py_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            let t = n.to_string();
            if t.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// asyncssh.generate_private_key(key_type).export_private_key().decode() and the key's
/// OpenSSH public line. Err = str(exception) as the runner would print it. CPU-heavy (RSA):
/// call from spawn_blocking.
pub fn generate_private_key(key_type: &Value) -> Result<(String, String), String> {
    let alg = match key_type {
        Value::String(s) => s.as_str(),
        other => {
            return Err(format!("'{}' object has no attribute 'encode'", py_type(other)));
        }
    };
    let mut rng = rand::rngs::OsRng;
    let data: KeypairData = match alg {
        "ssh-ed25519" => KeypairData::from(ssh_key::private::Ed25519Keypair::random(&mut rng)),
        "ssh-rsa" => KeypairData::from(RsaKeypair::random(&mut rng, 2048).map_err(|e| format!("{e}"))?),
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let curve = match alg {
                "ecdsa-sha2-nistp256" => EcdsaCurve::NistP256,
                "ecdsa-sha2-nistp384" => EcdsaCurve::NistP384,
                _ => EcdsaCurve::NistP521,
            };
            KeypairData::from(EcdsaKeypair::random(&mut rng, curve).map_err(|e| format!("{e}"))?)
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" | "sk-ssh-ed25519@openssh.com" => {
            return Err("Security key support not available".into())
        }
        // asyncssh can also make ssh-dss, ssh-ed448 and ecdsa-sha2-1.3.132.0.10 keys; this build
        // cannot (residual difference, reported as unsupported here).
        "ssh-dss" | "ssh-ed448" | "ecdsa-sha2-1.3.132.0.10" => {
            return Err(format!("Key type not supported by this build: {alg}"))
        }
        _ => return Err(format!("Unknown algorithm: {alg}")),
    };
    let key = PrivateKey::new(data, "").map_err(|e| format!("{e}"))?;
    let pem = key.to_openssh(LineEnding::LF).map_err(|e| format!("{e}"))?;
    let public = public_line(key.public_key())?;
    Ok((pem.to_string(), public))
}

/// `Algorithm` of a usable key (for host-key algorithm preferences).
pub fn sig_algorithms(alg: &Algorithm) -> Vec<Algorithm> {
    use russh::keys::HashAlg;
    match alg {
        Algorithm::Rsa { .. } => vec![
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa { hash: None },
        ],
        other => vec![other.clone()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Vec<Value> {
        include_str!("../../tests/b1_keys.jsonl")
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Every recorded asyncssh/cryptography outcome, replayed.
    #[test]
    fn keys_match_python() {
        let (mut n, mut bad) = (0, Vec::new());
        for r in rows() {
            if let Some(alg) = r.get("gen") {
                // asyncssh's export layout == ssh-key's: decode + re-encode is identical.
                let pem = r["key"].as_str().unwrap();
                let k = import_private_key(pem, None).unwrap_or_else(|e| panic!("{alg}: {}", e.msg));
                assert_eq!(k.to_openssh(LineEnding::LF).unwrap().as_str(), pem, "{alg}");
                assert_eq!(
                    public_line(k.public_key()).unwrap(),
                    r["pub"].as_str().unwrap().trim(),
                    "{alg}"
                );
                n += 1;
                continue;
            }
            let case = r["case"].as_str().unwrap();
            let key = r["key"].as_str().unwrap();
            let pass = r["passphrase"].as_str();
            let got = match import_private_key(key, pass) {
                Ok(k) => serde_json::json!({"ok": public_line(k.public_key()).unwrap()}),
                Err(e) => serde_json::json!({"err": e.msg, "type": e.py_type}),
            };
            let want = &r["import"];
            let want = if let Some(ok) = want.get("ok") {
                // asyncssh's export_public_key ends with the comment-less line
                serde_json::json!({"ok": ok.as_str().unwrap().split(' ').take(2).collect::<Vec<_>>().join(" ")})
            } else {
                want.clone()
            };
            n += 1;
            if got != want {
                bad.push(format!("import {case}: got {got} want {want}"));
            }
            let got = match openssh_public_line(key) {
                Ok(p) => serde_json::json!({"ok": p}),
                Err(e) => serde_json::json!({"err": e}),
            };
            let mut want = r["load"].clone();
            if let Some(o) = want.as_object_mut() {
                o.remove("type");
            }
            n += 1;
            if got != want {
                bad.push(format!("load {case}: got {got} want {want}"));
            }
        }
        assert!(bad.is_empty(), "{} of {n} differ:\n{}", bad.len(), bad.join("\n"));
        eprintln!("keys_match_python: {n} outcomes identical");
    }

    #[test]
    fn generate_matches_asyncssh_rules() {
        for (alg, ok) in [
            ("ssh-ed25519", true),
            ("ssh-rsa", true),
            ("ecdsa-sha2-nistp256", true),
            ("ecdsa-sha2-nistp384", true),
            ("ecdsa-sha2-nistp521", true),
        ] {
            let (pem, public) = generate_private_key(&Value::String(alg.into())).unwrap();
            assert_eq!(ok, true);
            assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
            assert!(public.starts_with(&format!("{alg} ")));
            assert_eq!(openssh_public_line(&pem).unwrap(), public);
            assert!(import_private_key(&pem, None).is_ok());
        }
        for (v, e) in [
            (serde_json::json!("ed25519"), "Unknown algorithm: ed25519"),
            (serde_json::json!("rsa"), "Unknown algorithm: rsa"),
            (serde_json::json!(""), "Unknown algorithm: "),
            (serde_json::json!(null), "'NoneType' object has no attribute 'encode'"),
            (serde_json::json!(1), "'int' object has no attribute 'encode'"),
            (serde_json::json!("sk-ssh-ed25519@openssh.com"), "Security key support not available"),
        ] {
            assert_eq!(generate_private_key(&v).unwrap_err(), e);
        }
    }

    #[test]
    fn base64_lenient() {
        assert_eq!(a2b_base64(b"aGVs bG8=").unwrap(), b"hello");
        assert_eq!(a2b_base64(b"aGVsbG8=junk").unwrap(), b"hello");
        assert_eq!(a2b_base64(b"aGVsbG8").unwrap_err(), "Incorrect padding");
        assert!(a2b_base64(b"a").unwrap_err().contains("cannot be 1 more"));
    }
}
