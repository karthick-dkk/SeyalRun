//! Reference-URL hygiene (port of `app/refs.py`).
//!
//! Finding references come from untrusted files and the UI renders them as links, so
//! only plain web links survive: scheme http or https and a host. `urlsplit` semantics
//! (CPython 3.12.16) are reproduced for everything that decides acceptance: scheme
//! detection, `//` netloc extraction, the bracketed-host checks and the NFKC netloc check.
//!
//! KNOWN-DIFF: none known; bracketed IPv6 hosts are validated with `std`'s parser plus
//! Python's `%scope` rule.

use crate::pyval::py_strip;
use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_REFS: usize = 50;
pub const MAX_URL_LEN: usize = 2000;

/// Code points whose NFKC form contains one of `/ ? # @ :` (the non-ASCII netloc check).
const NFKC_DELIMS: [u32; 19] = [
    0x2047, 0x2048, 0x2049, 0x2100, 0x2101, 0x2105, 0x2106, 0x2a74, 0xfe13, 0xfe16, 0xfe55,
    0xfe56, 0xfe5f, 0xfe6b, 0xff03, 0xff0f, 0xff1a, 0xff1f, 0xff20,
];

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// `IPv6Address(text)` validity: `std`'s parser plus Python's `%scope` rule.
fn ipv6_ok(h: &str) -> bool {
    if h.contains('/') {
        return false;
    }
    let addr = match h.split_once('%') {
        Some((a, scope)) => {
            if scope.is_empty() || scope.contains('%') {
                return false;
            }
            a
        }
        None => h,
    };
    addr.parse::<Ipv6Addr>().is_ok()
}

/// `ipaddress.ip_address(text)` succeeds (IPv4 or IPv6).
pub fn is_ip_address(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok() || ipv6_ok(text)
}

fn bracketed_host_ok(h: &str) -> bool {
    if let Some(rest) = h.strip_prefix('v') {
        // \Av[a-fA-F0-9]+\..+\Z
        let hex = rest.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        if hex == 0 {
            return false;
        }
        let after: Vec<char> = rest[hex..].chars().collect();
        return after.first() == Some(&'.') && after.len() >= 2 && !after[1..].contains(&'\n');
    }
    ipv6_ok(h)
}

/// What `urlsplit(url)` decides for acceptance: `Some((scheme, netloc))`, or `None` where
/// it raises `ValueError`.
fn split_scheme_netloc(url: &str) -> Option<(String, String)> {
    let mut rest = url.trim_start_matches(|c: char| c <= ' ');
    let cleaned: String;
    if rest.contains(['\t', '\r', '\n']) {
        cleaned = rest.replace(['\t', '\r', '\n'], "");
        rest = &cleaned;
    }
    let mut scheme = String::new();
    if let Some(i) = rest.find(':') {
        let first = rest.chars().next();
        if i > 0
            && first.is_some_and(|c| c.is_ascii_alphabetic())
            && rest[..i].chars().all(is_scheme_char)
        {
            scheme = rest[..i].to_lowercase();
            rest = &rest[i + 1..];
        }
    }
    let mut netloc = String::new();
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = after[..end].to_string();
        let (lb, rb) = (netloc.contains('['), netloc.contains(']'));
        if lb != rb {
            return None;
        }
        if lb && rb {
            let host = netloc.split_once('[')?.1;
            let host = host.split_once(']').map_or(host, |(h, _)| h);
            if !bracketed_host_ok(host) {
                return None;
            }
        }
    }
    if !netloc.is_ascii()
        && netloc
            .chars()
            .any(|c| NFKC_DELIMS.contains(&(c as u32)))
    {
        return None;
    }
    Some((scheme, netloc))
}

/// `safe_url` for a string value.
pub fn safe_url(value: &str) -> Option<String> {
    let url = py_strip(value);
    if url.is_empty() || url.chars().count() > MAX_URL_LEN {
        return None;
    }
    if url.chars().any(|c| (c as u32) < 0x21 || c == '\x7f') {
        return None;
    }
    let (scheme, netloc) = split_scheme_netloc(url)?;
    if (scheme != "http" && scheme != "https") || netloc.is_empty() {
        return None;
    }
    Some(url.to_string())
}

/// `safe_url` for any decoded JSON value (non-strings are rejected).
pub fn safe_url_value(value: &Value) -> Option<String> {
    value.as_str().and_then(safe_url)
}

/// `safe_urls(values, limit)`: order-preserving, de-duplicated, at most `limit` entries.
pub fn safe_urls_limit<'a, I>(values: I, limit: usize) -> Vec<String>
where
    I: IntoIterator<Item = Option<&'a str>>,
{
    let mut out: Vec<String> = Vec::new();
    for v in values {
        if let Some(u) = v.and_then(safe_url) {
            if !out.contains(&u) {
                out.push(u);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    out
}

/// `safe_urls(values)` with the default limit of [`MAX_REFS`]. `None` entries stand for
/// non-string values.
pub fn safe_urls<'a, I>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = Option<&'a str>>,
{
    safe_urls_limit(values, MAX_REFS)
}

/// `safe_urls` over decoded JSON values.
pub fn safe_urls_json<'a, I>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a Value>,
{
    safe_urls(values.into_iter().map(Value::as_str))
}
