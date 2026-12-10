//! Helpers shared by the patching routes (app/api/patching.py `_bad`, `_audit_critical`,
//! `_commit_unique`, `_get`, `_editors`) and Python's `ipaddress` for the proxy rules.

use crate::audit;
use crate::db::{self, is_unique_violation};
use crate::deps::Caller;
use crate::fapi::{http, Fail, Res};
use crate::pystr::clip;
use crate::Ctx;
use serde_json::{Map, Value};

pub async fn audit_critical(c: &Ctx, caller: &Caller, action: &str, rtype: &str, rid: &str, details: Value) -> Res<()> {
    let r = audit::log_action(&c.s, Some(&caller.user_id), &caller.username, action, rtype, &clip(rid, 36), details, &clip(&caller.ip, 64), Some("success"), true).await;
    if r.is_err() {
        return http(503, "the change could not be recorded in the audit log and was not made");
    }
    c.mark_audited();
    Ok(())
}

/// `_commit_unique`: a unique violation is a 409 "<what> already exists".
pub fn unique<T>(r: Result<T, sqlx::Error>, what: &str) -> Res<T> {
    match r {
        Ok(v) => Ok(v),
        Err(e) if is_unique_violation(&e) => http(409, format!("{what} already exists")),
        Err(e) => Err(db::dberr(e)),
    }
}

pub async fn get(c: &Ctx, table: &str, id: &str, what: &str) -> Res<Map<String, Value>> {
    match db::get_row(&c.s.db, table, "id", id).await? {
        Some(r) => Ok(r),
        None => http(404, format!("{what} not found")),
    }
}

pub fn editors(existing: Option<&Value>, user_id: &str) -> Value {
    let mut out: Vec<Value> = match existing {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    if !out.iter().any(|v| v.as_str() == Some(user_id)) {
        out.push(Value::String(user_id.to_string()));
    }
    Value::Array(out)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn bad<T>(detail: impl Into<String>) -> Res<T> {
    Err(Fail::Http(400, detail.into()))
}

// ── Python's ipaddress, enough for the proxy rules ──────────────────────────

/// `str(ipaddress.IPv6Address)` as Python 3.12 prints it (always hex groups, longest zero run compressed).
pub fn v6_str(a: &std::net::Ipv6Addr) -> String {
    let seg = a.segments();
    let (mut best, mut best_len, mut i) = (usize::MAX, 0usize, 0usize);
    while i < 8 {
        if seg[i] == 0 {
            let s = i;
            while i < 8 && seg[i] == 0 {
                i += 1;
            }
            if i - s > best_len && i - s > 1 {
                best = s;
                best_len = i - s;
            }
        } else {
            i += 1;
        }
    }
    let hexs: Vec<String> = seg.iter().map(|g| format!("{g:x}")).collect();
    if best == usize::MAX {
        return hexs.join(":");
    }
    let head = hexs[..best].join(":");
    let tail = hexs[best + best_len..].join(":");
    format!("{head}::{tail}")
}

/// Python `ipaddress.ip_address` for a str: a canonical address text, or None.
pub fn ip_address(s: &str) -> Option<String> {
    if let Ok(a) = s.parse::<std::net::Ipv4Addr>() {
        return Some(a.to_string());
    }
    if let Ok(a) = s.parse::<std::net::Ipv6Addr>() {
        return Some(v6_str(&a));
    }
    None
}

fn v4_prefix_from_mask(m: u32) -> Option<u32> {
    // a valid netmask is ones then zeros
    let inv = !m;
    if inv & inv.wrapping_add(1) == 0 {
        Some(m.count_ones())
    } else {
        None
    }
}

/// Python `ipaddress.ip_network(s, strict=False)` for "addr/mask", canonical text.
pub fn ip_network(s: &str) -> Option<String> {
    let (addr, mask) = match s.split_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (s, None),
    };
    if mask.is_some_and(|m| m.contains('/')) {
        return None;
    }
    if let Ok(a) = addr.parse::<std::net::Ipv4Addr>() {
        let prefix = match mask {
            None => 32,
            Some(m) => {
                if !m.is_empty() && m.is_ascii() && m.bytes().all(|b| b.is_ascii_digit()) {
                    let p: u32 = m.parse().ok()?;
                    if p > 32 {
                        return None;
                    }
                    p
                } else if let Ok(mm) = m.parse::<std::net::Ipv4Addr>() {
                    let v = u32::from(mm);
                    match v4_prefix_from_mask(v) {
                        Some(p) => p,
                        None => match v4_prefix_from_mask(!v) {
                            Some(p) => p,
                            None => return None,
                        },
                    }
                } else {
                    return None;
                }
            }
        };
        let mask_bits: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let net = u32::from(a) & mask_bits;
        return Some(format!("{}/{}", std::net::Ipv4Addr::from(net), prefix));
    }
    if let Ok(a) = addr.parse::<std::net::Ipv6Addr>() {
        let prefix: u32 = match mask {
            None => 128,
            Some(m) => {
                if !m.is_empty() && m.is_ascii() && m.bytes().all(|b| b.is_ascii_digit()) {
                    let p: u32 = m.parse().ok()?;
                    if p > 128 {
                        return None;
                    }
                    p
                } else {
                    return None;
                }
            }
        };
        let mask_bits: u128 = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
        let net = u128::from(a) & mask_bits;
        return Some(format!("{}/{}", v6_str(&std::net::Ipv6Addr::from(net)), prefix));
    }
    None
}
