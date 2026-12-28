//! The address the rate limit is keyed on (4.2 security review L-3).
//!
//! Every request reaches the gateway through edge-proxy, so the TCP peer is the proxy's
//! address for everybody: a rate limit keyed on it puts every anonymous caller in ONE bucket.
//! edge-proxy overwrites X-Real-IP with the address it accepted the connection from; that
//! header is believed only when the peer is the edge proxy (RATE_LIMIT_TRUSTED_PROXIES:
//! addresses, CIDRs or host names). Anything else falls back to the peer address.
//!
//! Python: core/services/api-gateway/app/clientip.py. Shared cases:
//! tests/client_ip_cases.json.
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const RESOLVE_TTL: Duration = Duration::from_secs(30);

fn addr(text: &str) -> Option<IpAddr> {
    text.parse().ok()
}

fn in_net(peer: IpAddr, entry: &str) -> bool {
    let Some((base, bits)) = entry.split_once('/') else {
        return false;
    };
    // Python's ip_network takes "/24" only as plain digits here (netmask forms are not used).
    let (Some(base), Ok(bits)) = (addr(base.trim()), bits.trim().parse::<u32>()) else {
        return false;
    };
    if !bits_plain(entry) {
        return false;
    }
    match (peer, base) {
        (IpAddr::V4(p), IpAddr::V4(b)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(p) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(p), IpAddr::V6(b)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(p) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

fn bits_plain(entry: &str) -> bool {
    entry
        .split_once('/')
        .is_some_and(|(_, b)| !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()))
}

fn is_trusted(peer: IpAddr, entry: &str) -> bool {
    let entry = entry.trim();
    if entry.contains('/') {
        in_net(peer, entry)
    } else {
        addr(entry) == Some(peer)
    }
}

/// `real_ip` (the X-Real-IP header) when `peer` is a trusted proxy and the header is one
/// address; else `peer`.
pub fn client_ip(peer: &str, real_ip: Option<&str>, trusted: &[String]) -> String {
    let Some(p) = addr(peer) else {
        return peer.to_string();
    };
    if !trusted.iter().any(|t| is_trusted(p, t)) {
        return peer.to_string();
    }
    let named = real_ip.unwrap_or("").trim();
    if addr(named).is_some() {
        named.to_string()
    } else {
        peer.to_string()
    }
}

pub fn entries(spec: &str) -> Vec<String> {
    spec.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        .collect()
}

fn is_literal(entry: &str) -> bool {
    entry.contains('/') || addr(entry).is_some()
}

tokio::task_local! {
    /// The client address of the request being served: what a Personal Access Token is
    /// checked against (its owner's login IP restrictions, review L-2). Set in main::dispatch.
    pub static CURRENT: String;
}

pub fn current() -> String {
    CURRENT.try_with(Clone::clone).unwrap_or_default()
}

type Cache = tokio::sync::Mutex<Option<(String, Instant, Vec<String>)>>;
static CACHE: OnceLock<Cache> = OnceLock::new();

/// `spec` with its host names resolved (cached for RESOLVE_TTL). A name that does not
/// resolve trusts nobody: the limit is then keyed on the peer, as before.
pub async fn trusted(spec: &str) -> Vec<String> {
    let mut g = CACHE.get_or_init(|| tokio::sync::Mutex::new(None)).lock().await;
    if let Some((s, at, v)) = g.as_ref() {
        if s == spec && at.elapsed() < RESOLVE_TTL {
            return v.clone();
        }
    }
    let mut out = Vec::new();
    for e in entries(spec) {
        if is_literal(&e) {
            out.push(e);
            continue;
        }
        if let Ok(found) = tokio::net::lookup_host((e.as_str(), 0)).await {
            let mut ips: Vec<String> = found.map(|a| a.ip().to_string()).collect();
            ips.sort();
            ips.dedup();
            out.extend(ips);
        }
    }
    *g = Some((spec.to_string(), Instant::now(), out.clone()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cases() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../tests/client_ip_cases.json")).unwrap();
        let cases = doc["cases"].as_array().unwrap();
        assert!(cases.len() >= 19);
        for c in cases {
            let trusted: Vec<String> = c["trusted"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let got = client_ip(
                c["peer"].as_str().unwrap(),
                c["header"].as_str(),
                &trusted,
            );
            assert_eq!(got, c["want"].as_str().unwrap(), "{}", c["name"]);
        }
    }

    #[tokio::test]
    async fn names_are_resolved_and_literals_kept() {
        let t = trusted("10.0.0.0/8, localhost ,192.0.2.1,no-such-host.invalid").await;
        assert!(t.contains(&"10.0.0.0/8".to_string()) && t.contains(&"192.0.2.1".to_string()));
        assert!(t.iter().any(|a| a == "127.0.0.1" || a == "::1"), "{t:?}");
        assert!(!t.iter().any(|a| a.contains("invalid")));
        assert_eq!(client_ip("127.0.0.1", Some("203.0.113.9"), &trusted("127.0.0.1,::1").await), "203.0.113.9");
    }

    #[test]
    fn the_rate_limit_is_keyed_on_it() {
        let src = include_str!("handlers.rs");
        assert!(src.contains("clientip::client_ip(&ctx.peer_ip"));
        assert!(src.contains(r#"format!("{}:{}", client_ip, user_key)"#));
    }
}
