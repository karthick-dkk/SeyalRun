//! Cross-check driver for rust/parity/vault_cross.py. Reads one command per line on stdin,
//! tab-separated, every free-form argument hex encoded; answers `OK\t<hex...>` or `ERR`.
//! Never prints key material except what the command is asked to return. Not for production.
use sr_vaultkeys::{decrypt_envelope, encrypt_envelope, EnvProvider, KeyProvider, SealedVault};
use std::io::{BufRead, Write};

fn h(s: &str) -> Option<Vec<u8>> {
    if s == "-" {
        return Some(vec![]);
    }
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn text(s: &str) -> Option<String> {
    String::from_utf8(h(s)?).ok()
}
fn hx(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unseal(kcv: &str, k: i64, shares: &str) -> Option<SealedVault> {
    let mut v = SealedVault::default();
    v.configure(kcv, k);
    for s in shares.split(',').filter(|s| !s.is_empty()) {
        v.submit_share(s).ok()?;
    }
    if v.sealed() {
        None
    } else {
        Some(v)
    }
}

fn run(a: &[&str]) -> Option<String> {
    let arg = |i: usize| a.get(i).copied();
    match *a.first()? {
        "dec_secret" => {
            let pt = sr_secrets::decrypt_secret(&text(arg(2)?)?, &h(arg(1)?)?).ok()?;
            Some(hx(pt.as_bytes()))
        }
        "enc_secret" => sr_secrets::encrypt_secret(&text(arg(2)?)?, &h(arg(1)?)?)
            .ok()
            .map(|c| hx(c.as_bytes())),
        "derive_key" => sr_secrets::derive_key(&text(arg(1)?)?, &text(arg(2)?)?)
            .ok()
            .map(|k| hx(&k)),
        "data_key" => {
            let p = if arg(2)? == "-" {
                None
            } else {
                Some(text(arg(2)?)?)
            };
            sr_vaultkeys::data_key(&h(arg(1)?)?, p.as_deref())
                .ok()
                .map(|k| hx(&k))
        }
        "kcv" => Some(sr_vaultkeys::key_check_value(&h(arg(1)?)?)),
        "provider_of" => sr_vaultkeys::provider_of(&text(arg(1)?)?)
            .ok()
            .map(|p| hx(p.as_bytes())),
        "payload_of" => sr_vaultkeys::payload_of(&text(arg(1)?)?, &text(arg(2)?)?)
            .ok()
            .map(|p| hx(p.as_bytes())),
        // sealed_unwrap kcv k shares wrapped
        "sealed_unwrap" => {
            let v = unseal(arg(1)?, arg(2)?.parse().ok()?, arg(3)?)?;
            v.unwrap(&text(arg(4)?)?).ok().map(|d| hx(&d))
        }
        // sealed_wrap kcv k shares dek
        "sealed_wrap" => {
            let v = unseal(arg(1)?, arg(2)?.parse().ok()?, arg(3)?)?;
            v.wrap(&h(arg(4)?)?).ok().map(|w| hx(w.as_bytes()))
        }
        "env_unwrap" => EnvProvider::new(&h(arg(1)?)?)
            .unwrap(&text(arg(2)?)?)
            .ok()
            .map(|d| hx(&d)),
        "env_wrap" => EnvProvider::new(&h(arg(1)?)?)
            .wrap(&h(arg(2)?)?)
            .ok()
            .map(|w| hx(w.as_bytes())),
        // open_env kek ct wrapped purpose
        "open_env" => {
            let p = if arg(4)? == "-" {
                None
            } else {
                Some(text(arg(4)?)?)
            };
            let pt = decrypt_envelope(
                &text(arg(2)?)?,
                &text(arg(3)?)?,
                p.as_deref(),
                &EnvProvider::new(&h(arg(1)?)?),
            )
            .ok()?;
            Some(hx(pt.as_bytes()))
        }
        // seal_env kek pt purpose -> ct '\t' wrapped
        "seal_env" => {
            let p = if arg(3)? == "-" {
                None
            } else {
                Some(text(arg(3)?)?)
            };
            let (c, w) = encrypt_envelope(
                &text(arg(2)?)?,
                p.as_deref(),
                &EnvProvider::new(&h(arg(1)?)?),
            )
            .ok()?;
            Some(format!("{}\t{}", hx(c.as_bytes()), hx(w.as_bytes())))
        }
        _ => None,
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let parts: Vec<&str> = line.split('\t').collect();
        let _ = match run(&parts) {
            Some(r) => writeln!(out, "OK\t{r}"),
            None => writeln!(out, "ERR"),
        };
        let _ = out.flush();
    }
}
