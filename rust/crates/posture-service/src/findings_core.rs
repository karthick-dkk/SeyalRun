//! Correlation, dedupe and lifecycle of findings -- the database-free core (port of
//! `app/findings_core.py`).
//!
//! Python's `apply_records(store, ...)` is async and talks to a `Store`; here it is split
//! so the DB layer keeps every query and write:
//!
//! 1. [`prepare_incoming`] folds one host's [`ScanRecord`]s into the ordered, de-duplicated
//!    `incoming` map and [`incoming_cves`] gives the sorted CVE ids;
//! 2. the caller loads `existing` findings of (host, those CVEs) (`Store.load`) and the
//!    enrichment `{cve: (epss, epss_percentile, kev)}` (`Store.enrichment`);
//! 3. [`apply_incoming`] decides everything and returns the rows to insert, the rows to
//!    update (every column except `host_id`/`first_seen`, as `DbStore.update` writes) and
//!    the events to add, plus the `(created, updated, seen)` triple `apply_records`
//!    returns. Python's early return for an empty `incoming` is the caller's: when
//!    `incoming` is empty do not touch the store.
//!
//! The pure helpers (`HostIndex`, `fixed_after_native`, `group_unmatched`,
//! `reported_host_label`) are ported 1:1.

use crate::pluginbase::{HostRef, ScanRecord};
use crate::pyval::py_strip;
use crate::refs::{is_ip_address, safe_urls};
use crate::risk::{clean_cvss, normalise_severity, risk_score, worse};
use crate::vercmp::compare;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const NATIVE: &str = "native";
pub const OPEN: &str = "open";
pub const FIXED: &str = "fixed";
pub const ACCEPTED: &str = "accepted";

/// An inventory host as `HostIndex` reads it (`id`, `name`, `ip` of the inventory row).
#[derive(Debug, Clone, Default)]
pub struct InvHost {
    pub id: String,
    pub name: Option<String>,
    pub ip: Option<String>,
}

/// Host correlation for imported results.
#[derive(Debug, Default)]
pub struct HostIndex {
    ids: HashSet<String>,
    names: HashMap<String, HashSet<String>>,
    short: HashMap<String, HashSet<String>>,
    ips: HashMap<String, HashSet<String>>,
}

fn one(hits: Option<&HashSet<String>>) -> Option<String> {
    match hits {
        Some(h) if h.len() == 1 => h.iter().next().cloned(),
        _ => None,
    }
}

fn norm_name(name: &str) -> String {
    py_strip(name).to_lowercase().trim_end_matches('.').to_string()
}

impl HostIndex {
    /// `HostIndex(inventory, facts_hostnames)`; `facts_hostnames` is `{host_id: hostname}`.
    pub fn new(inventory: &[InvHost], facts_hostnames: &[(String, String)]) -> Self {
        let mut ix = HostIndex::default();
        for h in inventory {
            if h.id.is_empty() {
                continue;
            }
            ix.ids.insert(h.id.clone());
            ix.add_name(h.name.as_deref().unwrap_or(""), &h.id);
            let addr = py_strip(h.ip.as_deref().unwrap_or("")).to_string();
            if !addr.is_empty() {
                if is_ip_address(&addr) {
                    ix.ips.entry(addr).or_default().insert(h.id.clone());
                } else {
                    ix.add_name(&addr, &h.id);
                }
            }
        }
        for (hid, name) in facts_hostnames {
            if ix.ids.contains(hid) {
                ix.add_name(name, hid);
            }
        }
        ix
    }

    fn add_name(&mut self, name: &str, hid: &str) {
        let n = norm_name(name);
        if n.is_empty() {
            return;
        }
        self.names.entry(n.clone()).or_default().insert(hid.to_string());
        if !is_ip_address(&n) {
            let short = n.split('.').next().unwrap_or("").to_string();
            self.short.entry(short).or_default().insert(hid.to_string());
        }
    }

    /// The inventory host id a reported host refers to, or `None` (unmatched queue).
    pub fn resolve(&self, r: &HostRef) -> Option<String> {
        if !r.host_id.is_empty() && self.ids.contains(&r.host_id) {
            return Some(r.host_id.clone());
        }
        let cands: Vec<String> = [&r.fqdn, &r.hostname]
            .into_iter()
            .filter(|c| !py_strip(c).is_empty())
            .map(|c| norm_name(c))
            .collect();
        for c in &cands {
            if let Some(h) = self.names.get(c) {
                return one(Some(h)); // ambiguous exact name: do not guess further
            }
        }
        for c in &cands {
            if is_ip_address(c) {
                if let Some(hit) = one(self.ips.get(c)) {
                    return Some(hit);
                }
                continue;
            }
            let s = c.split('.').next().unwrap_or("");
            if let Some(h) = self.short.get(s) {
                return one(Some(h));
            }
        }
        let ip = py_strip(&r.ip);
        if !ip.is_empty() {
            return one(self.ips.get(ip));
        }
        None
    }
}

/// One folded record of `incoming` (`apply_records` working dict).
#[derive(Debug, Clone, PartialEq)]
pub struct Incoming {
    pub severity: String,
    pub cvss: Option<f64>,
    pub fixed_version: Option<String>,
    pub installed_version: String,
    pub summary: Option<String>,
    pub references: Vec<String>,
}

/// `a or b` for optional strings.
fn or_opt(a: Option<String>, b: Option<String>) -> Option<String> {
    if a.as_deref().is_some_and(|x| !x.is_empty()) {
        a
    } else {
        b
    }
}

fn merge_record(acc: &mut Incoming, rec: &ScanRecord) {
    let sev = normalise_severity(Some(&rec.severity), rec.cvss);
    acc.severity = worse(&acc.severity, sev).to_string();
    if let Some(c) = rec.cvss.and_then(clean_cvss) {
        if acc.cvss.is_none_or(|x| c > x) {
            acc.cvss = Some(c);
        }
    }
    acc.fixed_version = or_opt(acc.fixed_version.take(), rec.fixed_version.clone());
    if acc.installed_version.is_empty() {
        acc.installed_version = rec.installed_version.clone();
    }
    acc.summary = or_opt(acc.summary.take(), rec.summary.clone());
    acc.references = safe_urls(
        acc.references
            .iter()
            .chain(rec.references.iter())
            .map(|s| Some(s.as_str())),
    );
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// First half of `apply_records`: fold the records into the ordered
/// `{(cve_id, package): Incoming}` map. `canon` maps a package name to the name findings
/// are keyed by on this host.
pub fn prepare_incoming<'a>(
    records: impl IntoIterator<Item = &'a ScanRecord>,
    canon: &dyn Fn(&str) -> String,
) -> Vec<((String, String), Incoming)> {
    let mut out: Vec<((String, String), Incoming)> = Vec::new();
    let mut pos: HashMap<(String, String), usize> = HashMap::new();
    for rec in records {
        if rec.cve_id.is_empty() {
            continue;
        }
        let pkg = clip(&canon(&rec.package), 255);
        let key = (clip(&rec.cve_id, 64), pkg);
        if let Some(&i) = pos.get(&key) {
            merge_record(&mut out[i].1, rec);
            continue;
        }
        let cvss = rec.cvss.and_then(clean_cvss);
        pos.insert(key.clone(), out.len());
        out.push((
            key,
            Incoming {
                severity: normalise_severity(Some(&rec.severity), cvss).to_string(),
                cvss,
                fixed_version: rec.fixed_version.clone().filter(|f| !f.is_empty()),
                installed_version: rec.installed_version.clone(),
                summary: rec.summary.clone(),
                references: safe_urls(rec.references.iter().map(|s| Some(s.as_str()))),
            },
        ));
    }
    out
}

/// `sorted({k[0] for k in incoming})`.
pub fn incoming_cves(incoming: &[((String, String), Incoming)]) -> Vec<String> {
    let mut v: Vec<String> = incoming.iter().map(|(k, _)| k.0.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// A `posture_findings` row (`finding_dict`).
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub id: String,
    pub host_id: String,
    pub cve_id: String,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub cvss: Option<f64>,
    pub epss: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub kev: bool,
    pub risk_score: i64,
    pub sources: Vec<String>,
    pub summary: Option<String>,
    pub references: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: String,
    pub status_reason: Option<String>,
    pub fixed_at: Option<DateTime<Utc>>,
}

/// A `posture_finding_events` row.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingEvent {
    pub finding_id: String,
    pub at: DateTime<Utc>,
    pub event: String,
    pub by: String,
    pub details: Value,
}

fn event(fid: &str, now: DateTime<Utc>, ev: &str, by: &str, details: Value) -> FindingEvent {
    FindingEvent {
        finding_id: fid.to_string(),
        at: now,
        event: clip(ev, 64),
        by: clip(by, 200),
        details,
    }
}

/// EPSS/KEV enrichment of one CVE: `(epss, epss_percentile, kev)`.
pub type Enrichment = (Option<f64>, Option<f64>, bool);

/// What `apply_records` decided.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Applied {
    /// Rows to `Store.insert`, in creation order.
    pub new_rows: Vec<Finding>,
    /// Existing rows to `Store.update`, in first-touch order.
    pub updates: Vec<Finding>,
    /// Events to `Store.add_events`, in order.
    pub events: Vec<FindingEvent>,
    /// `len(new_rows)`.
    pub created: usize,
    /// `len(updates)`.
    pub updated: usize,
    /// The `(cve, package)` keys seen (`set(incoming)`).
    pub seen: HashSet<(String, String)>,
}

/// Second half of `apply_records`: upsert one host's folded records for one scanner.
/// `existing` are the host's findings for [`incoming_cves`]; `new_id` supplies fresh
/// finding ids (`uuid4`); `actor` defaults to the scanner name when empty.
#[allow(clippy::too_many_arguments)]
pub fn apply_incoming(
    host_id: &str,
    incoming: &[((String, String), Incoming)],
    existing: Vec<Finding>,
    enrich: &HashMap<String, Enrichment>,
    scanner: &str,
    now: DateTime<Utc>,
    actor: &str,
    new_id: &mut dyn FnMut() -> String,
) -> Applied {
    let by = if actor.is_empty() { scanner } else { actor };
    let n_existing = existing.len();
    let mut rows = existing;
    let mut by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut by_cve: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        by_key.insert((r.cve_id.clone(), r.package.clone()), i);
        by_cve.entry(r.cve_id.clone()).or_default().push(i);
    }
    let mut events: Vec<FindingEvent> = Vec::new();
    let mut touched: Vec<usize> = Vec::new();

    fn score(row: &mut Finding, enrich: &HashMap<String, Enrichment>) {
        let (epss, pct, kev) = enrich.get(&row.cve_id).copied().unwrap_or((None, None, false));
        row.epss = epss;
        row.epss_percentile = pct;
        row.kev = kev;
        row.risk_score = risk_score(row.cvss, &row.severity, pct, kev);
    }

    let mut merge_into = |rows: &mut Vec<Finding>, idx: usize, inc: &Incoming, pkg: &str, events: &mut Vec<FindingEvent>| {
        let row = &mut rows[idx];
        if !pkg.is_empty() && row.package.is_empty() {
            row.package = pkg.to_string();
            events.push(event(&row.id, now, "package_identified", by, json!({"package": pkg})));
        }
        if !row.sources.iter().any(|s| s == scanner) {
            row.sources.push(scanner.to_string());
            events.push(event(&row.id, now, "reported", by, json!({"scanner": scanner})));
        }
        row.last_seen = now;
        if row.status == FIXED {
            row.status = OPEN.to_string();
            row.fixed_at = None;
            events.push(event(&row.id, now, "reopened", by, json!({"scanner": scanner})));
        }
        row.severity = worse(&row.severity, &inc.severity).to_string();
        if let Some(c) = inc.cvss {
            if row.cvss.is_none_or(|x| c > x) {
                row.cvss = Some(c);
            }
        }
        // The native matcher reads the host's real package state: it is authoritative for
        // versions. Imports only fill what is missing.
        if scanner == NATIVE {
            if !inc.installed_version.is_empty() {
                row.installed_version = inc.installed_version.clone();
            }
            row.fixed_version = or_opt(inc.fixed_version.clone(), row.fixed_version.take());
        } else {
            if row.installed_version.is_empty() {
                row.installed_version = inc.installed_version.clone();
            }
            row.fixed_version = or_opt(row.fixed_version.take(), inc.fixed_version.clone());
        }
        row.summary = or_opt(row.summary.take(), inc.summary.clone());
        row.references = safe_urls(
            row.references
                .iter()
                .chain(inc.references.iter())
                .map(|s| Some(s.as_str())),
        );
        score(row, enrich);
        if !touched.contains(&idx) {
            touched.push(idx);
        }
    };

    for ((cve_id, pkg), inc) in incoming {
        let mut targets: Vec<usize> = Vec::new();
        if !pkg.is_empty() {
            let mut hit = by_key.get(&(cve_id.clone(), pkg.clone())).copied();
            if hit.is_none() {
                if let Some(bare) = by_key.remove(&(cve_id.clone(), String::new())) {
                    hit = Some(bare);
                    by_key.insert((cve_id.clone(), pkg.clone()), bare);
                }
            }
            if let Some(h) = hit {
                targets = vec![h];
            }
        } else if let Some(v) = by_cve.get(cve_id) {
            targets = v.clone();
        }
        if !targets.is_empty() {
            for idx in targets {
                merge_into(&mut rows, idx, inc, pkg, &mut events);
            }
            continue;
        }
        let mut row = Finding {
            id: new_id(),
            host_id: host_id.to_string(),
            cve_id: cve_id.clone(),
            package: pkg.clone(),
            installed_version: clip(&inc.installed_version, 255),
            fixed_version: inc.fixed_version.clone(),
            severity: inc.severity.clone(),
            cvss: inc.cvss,
            epss: None,
            epss_percentile: None,
            kev: false,
            risk_score: 0,
            sources: vec![scanner.to_string()],
            summary: inc.summary.clone(),
            references: inc.references.clone(),
            first_seen: now,
            last_seen: now,
            status: OPEN.to_string(),
            status_reason: None,
            fixed_at: None,
        };
        score(&mut row, enrich);
        let id = row.id.clone();
        let idx = rows.len();
        rows.push(row);
        by_key.insert((cve_id.clone(), pkg.clone()), idx);
        by_cve.entry(cve_id.clone()).or_default().push(idx);
        events.push(event(&id, now, "detected", by, json!({"scanner": scanner})));
    }

    let new_rows: Vec<Finding> = rows[n_existing..].to_vec();
    let updates: Vec<Finding> = touched
        .iter()
        .filter(|&&i| i < n_existing)
        .map(|&i| rows[i].clone())
        .collect();
    Applied {
        created: new_rows.len(),
        updated: updates.len(),
        new_rows,
        updates,
        events,
        seen: incoming.iter().map(|(k, _)| k.clone()).collect(),
    }
}

/// Which open/accepted findings of ONE host a completed native scan proves fixed, with
/// the reason (indexes into `rows`). `native_trusted` is false when the active feed holds
/// no advisories for the host's distro; `installed` empty (no facts) proves nothing.
pub fn fixed_after_native(
    rows: &[Finding],
    seen: &HashSet<(String, String)>,
    installed: &HashMap<String, String>,
    scheme: Option<&str>,
    native_trusted: bool,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if installed.is_empty() {
        return out;
    }
    for (i, r) in rows.iter().enumerate() {
        if r.status != OPEN && r.status != ACCEPTED {
            continue;
        }
        let key = (r.cve_id.clone(), r.package.clone());
        if r.sources.iter().any(|s| s == NATIVE) {
            if native_trusted && !seen.contains(&key) {
                out.push((i, "no longer detected by the native scan".to_string()));
            }
            continue;
        }
        let Some(scheme) = scheme.filter(|_| !r.package.is_empty()) else {
            continue;
        };
        match installed.get(&r.package) {
            None => out.push((i, format!("package {} is no longer installed", r.package))),
            Some(have) => {
                if let Some(fixed) = r.fixed_version.as_deref().filter(|f| !f.is_empty()) {
                    if compare(scheme, have, fixed) >= 0 {
                        out.push((i, format!("installed {have} >= fixed {fixed}")));
                    }
                }
            }
        }
    }
    out
}

/// Records whose host did not resolve, grouped per reported host (first-seen order).
#[derive(Debug, Clone, PartialEq)]
pub struct UnmatchedGroup {
    pub host_ref: HostRef,
    pub records: Vec<ScanRecord>,
}

pub fn group_unmatched(
    records: impl IntoIterator<Item = (HostRef, ScanRecord)>,
) -> Vec<UnmatchedGroup> {
    let mut groups: Vec<UnmatchedGroup> = Vec::new();
    let mut pos: HashMap<(String, String, String, String), usize> = HashMap::new();
    for (r, rec) in records {
        let key = r.key();
        match pos.get(&key) {
            Some(&i) => groups[i].records.push(rec),
            None => {
                pos.insert(key, groups.len());
                groups.push(UnmatchedGroup {
                    host_ref: r,
                    records: vec![rec],
                });
            }
        }
    }
    groups
}

/// `reported_host_label`.
pub fn reported_host_label(r: &HostRef) -> String {
    let v = [&r.fqdn, &r.hostname, &r.host_id, &r.ip]
        .into_iter()
        .find(|s| !s.is_empty())
        .map_or("(no host in file)", |s| s.as_str());
    clip(v, 255)
}
