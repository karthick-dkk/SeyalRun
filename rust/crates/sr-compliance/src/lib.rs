//! Port of `core/libs/compliance/__init__.py`. `catalog.json` is a copy of the Python one (this
//! directory is the whole build context of the images); core/tests/test_compliance.py keeps them equal.
//!
//! Nothing here turns missing evidence into a pass. See docs/COMPLIANCE.md.
#![forbid(unsafe_code)]

use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub const MAX_AGE_DAYS: i64 = 90;
pub const RESULTS: [&str; 7] = ["pass", "fail", "error", "unknown", "notapplicable", "notchecked", "informational"];
/// Worst first.
pub const STATUSES: [&str; 7] = ["failing", "incomplete", "not_assessed", "needs_review", "accepted", "passing", "not_applicable"];

pub struct Control {
    pub id: String,
    pub title: String,
    pub group: String,
    pub coverage: String,
}

pub struct Framework {
    pub key: String,
    pub label: String,
    pub controls: Vec<Control>,
}

impl Framework {
    pub fn control(&self, id: &str) -> Option<&Control> {
        self.controls.iter().find(|c| c.id == id)
    }
}

pub struct Catalog {
    pub frameworks: Vec<Framework>,
    iso: HashMap<String, String>,
    soc2: Vec<(Regex, String)>,
}

impl Catalog {
    pub fn framework(&self, key: &str) -> Option<&Framework> {
        self.frameworks.iter().find(|f| f.key == key)
    }
}

pub fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!("catalog.json")).expect("catalog.json");
        let s = |v: &Value, k: &str| v[k].as_str().expect("catalog text").to_string();
        let list = |v: &Value| v.as_array().expect("catalog list").clone();
        Catalog {
            frameworks: list(&v["frameworks"])
                .iter()
                .map(|f| Framework {
                    key: s(f, "key"),
                    label: s(f, "label"),
                    controls: list(&f["controls"])
                        .iter()
                        .map(|c| Control { id: s(c, "id"), title: s(c, "title"), group: s(c, "group"), coverage: s(c, "coverage") })
                        .collect(),
                })
                .collect(),
            iso: v["iso27001_2013_to_2022"]
                .as_object()
                .expect("iso map")
                .iter()
                .map(|(k, x)| (k.clone(), x.as_str().expect("iso id").to_string()))
                .collect(),
            soc2: list(&v["soc2_rules"]).iter().map(|r| (Regex::new(&s(r, "rule")).expect("soc2 rule"), s(r, "control"))).collect(),
        }
    })
}

fn rx(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("regex"))
}

/// From the title: the id of RHEL 9's Level 2 Server profile is just "cis".
pub fn level_of(profile_title: &str) -> Option<i64> {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"(?i)\blevel\s*([12])\b").captures(profile_title).and_then(|c| c[1].parse().ok())
}

pub fn short_rule(rule_id: &str) -> &str {
    rule_id.split_once("content_rule_").map_or(rule_id, |(_, r)| r)
}

/// Which numbering a reference URL belongs to. Plain string tests: the URL comes from an uploaded file.
pub fn ref_kind(href: &str) -> Option<&'static str> {
    let low = href.chars().take(2048).collect::<String>().to_lowercase();
    let rest = low.split_once("//").map_or(low.as_str(), |(_, r)| r);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let on = |d: &str| host == d || host.strip_suffix(d).is_some_and(|h| h.ends_with('.'));
    // not cisecurity.org/controls/: another standard
    if on("cisecurity.org") && (path.starts_with("benchmark/") || path.starts_with("tools2/")) {
        Some("cis")
    } else if on("pcisecuritystandards.org") && path.contains("pci-dss-v4") {
        Some("pci4")
    } else if on("iso.org") && path.contains("54534") {
        Some("iso13")
    } else {
        None
    }
}

/// (URL, trimmed text) pairs -> sorted (kind, number), what is stored with a rule. Nothing is mapped
/// yet, so a corrected catalog applies to scans that are already stored.
pub fn keep_refs<'a>(refs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<(String, String)> {
    static SECTION: OnceLock<Regex> = OnceLock::new();
    static ISO: OnceLock<Regex> = OnceLock::new();
    let mut out = BTreeSet::new();
    for (href, text) in refs {
        let Some(kind) = ref_kind(href) else { continue };
        let r = if kind == "iso13" {
            rx(&ISO, r"^A\.[0-9]{1,2}(?:\.[0-9]{1,2}){1,2}\z")
        } else {
            rx(&SECTION, r"^[0-9]{1,3}(?:\.[0-9]{1,3}){1,7}\z")
        };
        if r.is_match(text) {
            out.insert((kind.to_string(), text.to_string()));
        }
    }
    out.into_iter().collect()
}

/// `keep_refs` output -> (framework, control id, the reference as written), sorted, without duplicates.
/// A reference that is not in the catalog is dropped, never guessed.
pub fn map_rule(rule_id: &str, refs: &[(String, String)]) -> Vec<(&'static str, String, String)> {
    let cat = catalog();
    let mut out = BTreeSet::new();
    for (kind, text) in refs {
        match kind.as_str() {
            "cis" => {
                out.insert(("cis", text.clone(), text.clone()));
            }
            "pci4" => {
                let top = text.split('.').take(2).collect::<Vec<_>>().join(".");
                if cat.framework("pci_dss").is_some_and(|f| f.control(&top).is_some()) {
                    out.insert(("pci_dss", top, text.clone()));
                }
            }
            "iso13" => {
                if let Some(id) = cat.iso.get(text) {
                    out.insert(("iso27001", id.clone(), text.clone()));
                }
            }
            _ => {}
        }
    }
    let name = short_rule(rule_id);
    for (r, control) in &cat.soc2 {
        if r.is_match(name) {
            out.insert(("soc2", control.clone(), String::new()));
        }
    }
    out.into_iter().collect()
}

/// One control on one host, from the results of the rules mapped to it. fresh: are all of them?
/// The caller asks with the fresh ones alone first: a failure among them counts, whatever else is out of date.
pub fn host_status(results: &[&str], fresh: bool) -> &'static str {
    if results.is_empty() {
        return "not_assessed";
    }
    if !fresh {
        return "incomplete";
    }
    let scored: Vec<&&str> = results.iter().filter(|r| !matches!(**r, "notapplicable" | "informational")).collect();
    if scored.iter().any(|r| **r == "fail") {
        "failing"
    } else if scored.iter().any(|r| **r != "pass") {
        "incomplete"
    } else if scored.is_empty() {
        "not_applicable"
    } else {
        "passing"
    }
}

/// One control over the hosts in scope, from `host_status` of each host with a result.
///
/// passing needs every host in scope. A control a scan only supports ("partial", "manual") is
/// never passing from scans alone: it waits for a person's review.
pub fn control_status(coverage: &str, hosts: &[&str], in_scope: usize) -> &'static str {
    if hosts.contains(&"failing") {
        return "failing";
    }
    let seen: Vec<&&str> = hosts.iter().filter(|s| **s != "not_assessed").collect();
    if seen.is_empty() || in_scope == 0 {
        return "not_assessed";
    }
    if seen.len() < in_scope || seen.iter().any(|s| **s == "incomplete") {
        return "incomplete";
    }
    if coverage != "full" {
        // also when no mapped rule applies: whether the requirement itself applies is a person's call
        return "needs_review";
    }
    if seen.iter().all(|s| **s == "not_applicable") {
        "not_applicable"
    } else {
        "passing"
    }
}

/// What a person may record on a control. A scan proves a CIS rule, so nobody can attest one or
/// declare it not applicable.
pub const STANDARD_KINDS: [&str; 4] = ["owner", "not_applicable", "attestation", "exception"];
pub const BENCHMARK_KINDS: [&str; 2] = ["owner", "exception"];
/// Both can take a failing control off the list, so a second admin has to approve them.
pub const NEEDS_APPROVAL: [&str; 2] = ["not_applicable", "exception"];
pub const MAX_RECORD_DAYS: i64 = 366;

/// The scan status after what people recorded. kinds: is a record of this kind in force?
///
/// An attestation never hides a failing or an incomplete scan; an exception shows as accepted, not as a pass.
/// lost_scope: the framework is limited to host groups that hold no host (any more), and the control
/// needs scans. An attestation then proves nothing: the hosts it was about are out of sight.
pub fn with_records(status: &'static str, kinds: impl Fn(&str) -> bool, lost_scope: bool) -> &'static str {
    match status {
        _ if kinds("not_applicable") => "not_applicable",
        "failing" | "incomplete" if kinds("exception") => "accepted",
        "not_assessed" | "needs_review" if kinds("attestation") && !lost_scope => "passing",
        _ => status,
    }
}

/// Passing out of applicable, in whole percent, rounded down. None without a control to score.
pub fn score(statuses: &[&str]) -> Option<usize> {
    let n = statuses.iter().filter(|s| **s != "not_applicable").count();
    (n > 0).then(|| 100 * statuses.iter().filter(|s| **s == "passing").count() / n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_people_record() {
        for (status, kinds, want) in [
            ("failing", vec!["attestation", "owner"], "failing"),
            ("incomplete", vec!["attestation"], "incomplete"),
            ("needs_review", vec!["attestation"], "passing"),
            ("not_assessed", vec!["attestation"], "passing"),
            ("failing", vec!["exception", "attestation"], "accepted"),
            ("incomplete", vec!["exception"], "accepted"),
            ("needs_review", vec!["exception"], "needs_review"),
            ("passing", vec!["exception"], "passing"),
            ("failing", vec!["not_applicable"], "not_applicable"),
            ("failing", vec![], "failing"),
        ] {
            assert_eq!(with_records(status, |k| kinds.contains(&k), false), want, "{status} {kinds:?}");
        }
        assert_eq!(with_records("not_assessed", |k| k == "attestation", true), "not_assessed");
        assert_eq!(score(&["passing", "accepted"]), Some(50));
    }

    const CIS: &str = "https://www.cisecurity.org/benchmark/ubuntu_linux/";
    const PCI: &str = "https://docs-prv.pcisecuritystandards.org/PCI%20DSS/Standard/PCI-DSS-v4_0.pdf";
    const ISO: &str = "https://www.iso.org/contents/data/standard/05/45/54534.html";

    fn mapped(rule: &str, refs: &[(&str, &str)]) -> Vec<(&'static str, String, String)> {
        map_rule(rule, &keep_refs(refs.iter().copied()))
    }

    #[test]
    fn the_catalog_loads_and_its_maps_point_into_it() {
        let c = catalog();
        let n: Vec<(&str, usize)> = c.frameworks.iter().map(|f| (f.key.as_str(), f.controls.len())).collect();
        assert_eq!(n, [("pci_dss", 63), ("iso27001", 93), ("soc2", 38)]);
        assert!(c.iso.values().all(|v| c.framework("iso27001").unwrap().control(v).is_some()));
        assert!(c.soc2.iter().all(|(_, v)| c.framework("soc2").unwrap().control(v).is_some()));
    }

    #[test]
    fn rules_map_like_python() {
        let s = |a: &'static str, b: &str, c: &str| (a, b.to_string(), c.to_string());
        assert_eq!(mapped("x", &[(CIS, "5.4.3.3")]), [s("cis", "5.4.3.3", "5.4.3.3")]);
        assert!(mapped("x", &[("https://www.cisecurity.org/controls/", "11"), (PCI, "99.1")]).is_empty());
        assert_eq!(mapped("x", &[(PCI, "2.2.6"), (PCI, "2.2")]), [s("pci_dss", "2.2", "2.2"), s("pci_dss", "2.2", "2.2.6")]);
        assert_eq!(mapped("x", &[(ISO, "A.12.4.1"), (ISO, "A.6.1.1")]), [s("iso27001", "8.15", "A.12.4.1")]);
        assert_eq!(mapped("xccdf_org.ssgproject.content_rule_sshd_disable_root_login", &[]), [s("soc2", "CC6.1", ""), s("soc2", "CC6.3", "")]);
        assert_eq!(ref_kind("https://notiso.org/54534"), None);
        assert_eq!(ref_kind("https://evil.example/iso.org/54534"), None);
    }

    #[test]
    fn missing_partial_or_old_evidence_is_never_a_pass() {
        assert_eq!(host_status(&["pass", "notapplicable"], true), "passing");
        assert_eq!(host_status(&["pass", "error"], true), "incomplete");
        assert_eq!(host_status(&["fail"], false), "incomplete");
        assert_eq!(host_status(&[], true), "not_assessed");
        assert_eq!(control_status("full", &["passing"], 50), "incomplete");
        assert_eq!(control_status("full", &["passing", "not_applicable"], 2), "passing");
        assert_eq!(control_status("full", &["not_applicable"], 1), "not_applicable");
        assert_eq!(control_status("partial", &["not_applicable"], 1), "needs_review");
        assert_eq!(control_status("partial", &["passing"], 1), "needs_review");
        assert_eq!(control_status("full", &["passing", "failing"], 9), "failing");
        assert_eq!(score(&["passing", "not_assessed", "needs_review", "not_applicable"]), Some(33));
        assert_eq!(score(&["not_applicable"]), None);
    }

    #[test]
    fn the_level_comes_from_the_title() {
        assert_eq!(level_of("CIS Red Hat Enterprise Linux 9 Benchmark for Level 2 - Server"), Some(2));
        assert_eq!(level_of("PCI-DSS v4.0.1 Control Baseline"), None);
    }
}
