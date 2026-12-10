//! Helpers private to the internal/tokens/audit route group: inventory lookups (fail-closed),
//! Python `datetime.fromisoformat`, pydantic datetime parsing, CIDR parsing.

use crate::{fapi::VErr, S};
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Utc};
use ipnet::IpNet;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    str::FromStr,
    time::Duration,
};

async fn inv_get(s: &S, path: &str, query: Vec<(String, String)>) -> Option<Value> {
    let tok = sr_servicetoken::mint(
        crate::SERVICE,
        "inventory-service",
        &s.cfg.service_jwt_secret,
        sr_servicetoken::DEFAULT_TTL_SECONDS,
        None,
    )
    .ok()?;
    let resp = s
        .http
        .get(crate::util::with_params(format!("{}{}", s.cfg.inventory_service_url, path), &query))
        .timeout(Duration::from_secs(5))
        .header("X-Service-Token", tok)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let b = resp.bytes().await.ok()?;
    crate::pyval::loads(&b).ok()
}

fn str_set(v: Option<&Value>) -> Option<BTreeSet<String>> {
    match v {
        None | Some(Value::Null) => Some(BTreeSet::new()),
        Some(Value::Array(a)) => {
            let mut o = BTreeSet::new();
            for x in a {
                match x {
                    Value::String(s) => {
                        o.insert(s.clone());
                    }
                    Value::Array(_) | Value::Object(_) => return None, // unhashable
                    other => {
                        o.insert(crate::pyval::py_str(other));
                    }
                }
            }
            Some(o)
        }
        Some(Value::String(s)) if s.is_empty() => Some(BTreeSet::new()),
        _ => None,
    }
}

/// Hosts in these groups (and below), or None when inventory could not answer.
pub async fn group_members_or_none(s: &S, groups: &BTreeSet<String>) -> Option<BTreeSet<String>> {
    let joined = groups.iter().cloned().collect::<Vec<_>>().join(",");
    let v = inv_get(s, "/api/v1/internal/host-group-members", vec![("group_ids".into(), joined)]).await?;
    let o = v.as_object()?;
    let hosts = o.get("host_ids").filter(|x| crate::pyval::truthy(x));
    str_set(hosts)
}

/// Fails closed: no answer => no hosts.
pub async fn hosts_in_groups(s: &S, groups: &BTreeSet<String>) -> BTreeSet<String> {
    if groups.is_empty() {
        return BTreeSet::new();
    }
    match group_members_or_none(s, groups).await {
        Some(f) => f,
        None => {
            tracing::warn!("host-group expansion failed - group grants will not apply");
            BTreeSet::new()
        }
    }
}

async fn tag_members_or_none(
    s: &S,
    selectors: &BTreeSet<String>,
    host_id: Option<&str>,
) -> Option<BTreeMap<String, BTreeSet<String>>> {
    let mut q: Vec<(String, String)> = selectors.iter().map(|x| ("selectors".to_string(), x.clone())).collect();
    if let Some(h) = host_id.filter(|h| !h.is_empty()) {
        q.push(("host_id".into(), h.to_string()));
    }
    let v = inv_get(s, "/api/v1/internal/host-tag-members", q).await?;
    let o = v.as_object()?;
    let by = match o.get("selectors") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(x) if !crate::pyval::truthy(x) => serde_json::Map::new(),
        _ => return None,
    };
    let mut out = BTreeMap::new();
    for sel in selectors {
        let hs = by.get(sel).filter(|x| crate::pyval::truthy(x));
        out.insert(sel.clone(), str_set(hs)?);
    }
    Some(out)
}

/// {selector: hosts whose effective tags match}; fails closed.
pub async fn hosts_by_tags(
    s: &S,
    selectors: &BTreeSet<String>,
    host_id: Option<&str>,
) -> BTreeMap<String, BTreeSet<String>> {
    if selectors.is_empty() {
        return BTreeMap::new();
    }
    match tag_members_or_none(s, selectors, host_id).await {
        Some(f) => f,
        None => {
            tracing::warn!("host-tag expansion failed - tag grants will not apply");
            selectors.iter().map(|x| (x.clone(), BTreeSet::new())).collect()
        }
    }
}

// ---------------------------------------------------------------- CIDR

/// `ipaddress.ip_network(cidr, strict=False)`.
pub fn parse_net(c: &str) -> Option<IpNet> {
    if let Ok(n) = IpNet::from_str(c) {
        return Some(n);
    }
    if let Ok(a) = IpAddr::from_str(c) {
        return Some(IpNet::from(a));
    }
    // IPv4 "addr/netmask" or "addr/hostmask"
    let (a, m) = c.split_once('/')?;
    let a = std::net::Ipv4Addr::from_str(a).ok()?;
    let m = std::net::Ipv4Addr::from_str(m).ok()?;
    let mv = u32::from(m);
    let plen = if mv.leading_ones() + mv.trailing_zeros() == 32 {
        mv.leading_ones()
    } else {
        let inv = !mv;
        if inv.leading_ones() + inv.trailing_zeros() == 32 {
            inv.leading_zeros()
        } else {
            return None;
        }
    };
    ipnet::Ipv4Net::new(a, plen as u8).ok().map(IpNet::V4)
}

// ---------------------------------------------------------------- fromisoformat

fn digits(c: &[char], from: usize, n: usize) -> Option<u32> {
    if from + n > c.len() {
        return None;
    }
    let mut v = 0u32;
    for ch in &c[from..from + n] {
        v = v * 10 + ch.to_digit(10).filter(|_| ch.is_ascii_digit())?;
    }
    Some(v)
}

/// Python 3.12 `datetime.fromisoformat` (the forms an ACL check could plausibly receive).
/// Returns the wall-clock value in its own zone (not converted) and the offset if given.
pub fn py_fromisoformat(s: &str) -> Option<(NaiveDateTime, Option<i32>)> {
    let c: Vec<char> = s.chars().collect();
    if c.len() < 7 {
        return None;
    }
    let (date, mut i) = if c[4] == '-' {
        if c.get(5) == Some(&'W') {
            let y = digits(&c, 0, 4)?;
            let w = digits(&c, 6, 2)?;
            if c.len() >= 10 && c[8] == '-' {
                let d = digits(&c, 9, 1)?;
                (NaiveDate::from_isoywd_opt(y as i32, w, weekday(d)?)?, 10)
            } else {
                (NaiveDate::from_isoywd_opt(y as i32, w, chrono::Weekday::Mon)?, 8)
            }
        } else {
            if c.len() < 10 || c[7] != '-' {
                return None;
            }
            (NaiveDate::from_ymd_opt(digits(&c, 0, 4)? as i32, digits(&c, 5, 2)?, digits(&c, 8, 2)?)?, 10)
        }
    } else if c.get(4) == Some(&'W') {
        let y = digits(&c, 0, 4)?;
        let w = digits(&c, 5, 2)?;
        if c.len() >= 8 && c[7].is_ascii_digit() && (c.len() == 8 || !c[8].is_ascii_digit()) {
            let d = digits(&c, 7, 1)?;
            (NaiveDate::from_isoywd_opt(y as i32, w, weekday(d)?)?, 8)
        } else {
            (NaiveDate::from_isoywd_opt(y as i32, w, chrono::Weekday::Mon)?, 7)
        }
    } else {
        if c.len() < 8 {
            return None;
        }
        (NaiveDate::from_ymd_opt(digits(&c, 0, 4)? as i32, digits(&c, 4, 2)?, digits(&c, 6, 2)?)?, 8)
    };
    if date.year() < 1 {
        return None;
    }
    if i == c.len() {
        return Some((date.and_hms_opt(0, 0, 0)?, None));
    }
    i += 1; // any single separator character
    let t = &c[i..];
    if t.is_empty() {
        return None;
    }
    let tz_at = t.iter().position(|ch| matches!(ch, 'Z' | '+' | '-'));
    let (tpart, tzpart) = match tz_at {
        Some(p) => (&t[..p], Some(&t[p..])),
        None => (t, None),
    };
    let (h, mi, se) = parse_time(tpart)?;
    let ndt = date.and_hms_opt(h, mi, se)?;
    let off = match tzpart {
        None => None,
        Some(z) if z == ['Z'] => Some(0),
        Some(z) => {
            let sign = if z[0] == '-' { -1 } else { 1 };
            let r = &z[1..];
            let (hh, mm, ss) = match r.len() {
                2 => (digits(r, 0, 2)?, 0, 0),
                4 => (digits(r, 0, 2)?, digits(r, 2, 2)?, 0),
                5 if r[2] == ':' => (digits(r, 0, 2)?, digits(r, 3, 2)?, 0),
                6 => (digits(r, 0, 2)?, digits(r, 2, 2)?, digits(r, 4, 2)?),
                8 if r[2] == ':' && r[5] == ':' => (digits(r, 0, 2)?, digits(r, 3, 2)?, digits(r, 6, 2)?),
                _ => return None,
            };
            if hh > 23 || mm > 59 || ss > 59 {
                return None;
            }
            Some(sign * (hh * 3600 + mm * 60 + ss) as i32)
        }
    };
    Some((ndt, off))
}

fn weekday(d: u32) -> Option<chrono::Weekday> {
    use chrono::Weekday::*;
    Some(match d {
        1 => Mon,
        2 => Tue,
        3 => Wed,
        4 => Thu,
        5 => Fri,
        6 => Sat,
        7 => Sun,
        _ => return None,
    })
}

fn parse_time(t: &[char]) -> Option<(u32, u32, u32)> {
    let (main, frac) = match t.iter().position(|c| matches!(c, '.' | ',')) {
        Some(p) => (&t[..p], Some(&t[p + 1..])),
        None => (t, None),
    };
    if let Some(f) = frac {
        if f.is_empty() || !f.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    let (h, m, s) = match main.len() {
        2 => (digits(main, 0, 2)?, 0, 0),
        4 => (digits(main, 0, 2)?, digits(main, 2, 2)?, 0),
        5 if main[2] == ':' => (digits(main, 0, 2)?, digits(main, 3, 2)?, 0),
        6 => (digits(main, 0, 2)?, digits(main, 2, 2)?, digits(main, 4, 2)?),
        8 if main[2] == ':' && main[5] == ':' => (digits(main, 0, 2)?, digits(main, 3, 2)?, digits(main, 6, 2)?),
        _ => return None,
    };
    if frac.is_some() && main.len() < 5 {
        return None;
    }
    (h < 24 && m < 60 && s < 60).then_some((h, m, s))
}

// ---------------------------------------------------------------- pydantic datetime

/// pydantic v2 (speedate) lax `datetime` from a JSON value; naive values are taken as UTC.
pub fn check_datetime(v: &Value, loc: Vec<Value>) -> Result<DateTime<Utc>, VErr> {
    // One implementation of pydantic's lax datetime (and its date fallback errors) for the crate.
    match crate::x_authz::parse_datetime(v, loc.clone())? {
        Some(d) => Ok(d),
        None => Err(VErr::new("datetime_type", loc, "Input should be a valid datetime", v.clone())),
    }
}
