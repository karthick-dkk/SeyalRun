//! Port of `core/libs/keyshares/__init__.py`. Share text: `srk1-<k>-<x>-<base32>-<check>`.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const PREFIX: &str = "srk1";
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B; // AES polynomial, low byte of 0x11B
        }
        b >>= 1;
    }
    r
}

fn gf_inv(a: u8) -> Result<u8, String> {
    if a == 0 {
        return Err("no inverse of 0 in GF(256)".into());
    }
    let (mut r, mut a, mut e) = (1u8, a, 254u32);
    while e != 0 {
        if e & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        e >>= 1;
    }
    Ok(r)
}

/// Split `secret` into `n` shares, any `k` of which rebuild it (random polynomial per byte).
pub fn split(secret: &[u8], n: usize, k: usize) -> Result<Vec<(u8, Vec<u8>)>, String> {
    if !(2 <= k && k <= n && n <= 255) {
        return Err("need 2 <= threshold <= shares <= 255".into());
    }
    if secret.is_empty() {
        return Err("empty secret".into());
    }
    let mut rnd = vec![0u8; secret.len() * (k - 1)];
    getrandom::getrandom(&mut rnd).map_err(|e| e.to_string())?;
    let mut shares = Vec::with_capacity(n);
    for x in 1..=n as u8 {
        let mut ys = Vec::with_capacity(secret.len());
        for (i, &b) in secret.iter().enumerate() {
            let mut y = 0u8;
            for c in (0..k).rev() {
                let coeff = if c == 0 { b } else { rnd[i * (k - 1) + c - 1] };
                y = gf_mul(y, x) ^ coeff;
            }
            ys.push(y);
        }
        shares.push((x, ys));
    }
    Ok(shares)
}

/// Lagrange at 0 over `k` or more distinct shares.
pub fn combine(shares: &[(i64, Vec<u8>)]) -> Result<Vec<u8>, String> {
    if shares.len() < 2 {
        return Err("need at least two shares".into());
    }
    let mut xs: Vec<i64> = shares.iter().map(|s| s.0).collect();
    let all = xs.len();
    xs.sort_unstable();
    xs.dedup();
    if xs.len() != all || shares.iter().any(|s| !(1..=255).contains(&s.0)) {
        return Err("shares must have distinct x values in 1..255".into());
    }
    let length = shares[0].1.len();
    if shares.iter().any(|s| s.1.len() != length) {
        return Err("shares are of different lengths".into());
    }
    let mut out = vec![0u8; length];
    for (i, (xi, yi)) in shares.iter().enumerate() {
        let (mut num, mut den) = (1u8, 1u8);
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j {
                num = gf_mul(num, *xj as u8);
                den = gf_mul(den, (*xj as u8) ^ (*xi as u8));
            }
        }
        let basis = gf_mul(num, gf_inv(den)?);
        for b in 0..length {
            out[b] ^= gf_mul(yi[b], basis);
        }
    }
    Ok(out)
}

fn check(body: &str) -> String {
    hex::encode(Sha256::digest(body.as_bytes()))[..8].to_string()
}

fn b32_encode(y: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in y {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out.to_lowercase()
}

/// Python `base64.b32decode(s.upper() + pad)`: A-Z2-7 only; lengths 1, 3 and 6 mod 8 are invalid.
fn b32_decode(s: &str) -> Result<Vec<u8>, String> {
    if !matches!(s.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return Err("Incorrect padding".into());
    }
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.to_uppercase().bytes() {
        let v = B32
            .iter()
            .position(|&x| x == c)
            .ok_or("Non-base32 digit found")? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((acc >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
        acc &= (1 << bits) - 1;
    }
    Ok(out)
}

pub fn encode_share(x: i64, y: &[u8], k: i64) -> String {
    let body = format!("{PREFIX}-{k}-{x}-{}", b32_encode(y));
    format!("{body}-{}", check(&body))
}

/// Returns (x, y, threshold); Err on a malformed or mistyped share.
pub fn decode_share(text: &str) -> Result<(i64, Vec<u8>, i64), String> {
    let t: String = text.split_whitespace().collect::<String>().to_lowercase();
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 || parts[0] != PREFIX {
        return Err("not a SeyalRun recovery share".into());
    }
    let body = parts[..4].join("-");
    // Python hashes `body.encode("ascii")` (UnicodeEncodeError on anything else), then
    // `secrets.compare_digest(str, str)`, which raises TypeError for a non-ASCII checksum.
    if !body.is_ascii() {
        return Err(
            "UnicodeEncodeError: 'ascii' codec can't encode character: ordinal not in range(128)"
                .into(),
        );
    }
    if !parts[4].is_ascii() {
        return Err(
            "TypeError: comparing strings with non-ASCII characters is not supported".into(),
        );
    }
    if !bool::from(check(&body).as_bytes().ct_eq(parts[4].as_bytes())) {
        return Err("share checksum does not match (typing error?)".into());
    }
    let num = |s: &str| -> Result<i64, String> {
        s.strip_prefix('+')
            .unwrap_or(s)
            .parse::<i64>()
            .map_err(|_| "share is malformed".to_string())
    };
    let (k, x) = (num(parts[1])?, num(parts[2])?);
    let y = b32_decode(parts[3]).map_err(|_| "share is malformed".to_string())?;
    if !(2..=255).contains(&k) || !(1..=255).contains(&x) {
        return Err("share is malformed".into());
    }
    Ok((x, y, k))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_combine_roundtrip_and_threshold() {
        let secret: Vec<u8> = (0u8..32).collect();
        let sh = split(&secret, 5, 3).unwrap();
        let pick = |ix: &[usize]| {
            ix.iter()
                .map(|&i| (sh[i].0 as i64, sh[i].1.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(combine(&pick(&[0, 2, 4])).unwrap(), secret);
        assert_eq!(combine(&pick(&[1, 3, 4, 0])).unwrap(), secret);
        assert_ne!(combine(&pick(&[0, 1])).unwrap(), secret);
    }
    #[test]
    fn share_text_roundtrip() {
        let y: Vec<u8> = (1u8..=32).collect();
        let t = encode_share(3, &y, 2);
        assert!(t.starts_with("srk1-2-3-"));
        assert_eq!(decode_share(&t).unwrap(), (3, y.clone(), 2));
        let mut bad = t.clone();
        bad.insert(12, 'a');
        assert!(decode_share(&bad).is_err());
    }
    #[test]
    fn gf_matches_aes() {
        assert_eq!(gf_mul(0x57, 0x83), 0xC1); // FIPS-197 example
        assert_eq!(gf_mul(0x53, gf_inv(0x53).unwrap()), 1);
    }
}
