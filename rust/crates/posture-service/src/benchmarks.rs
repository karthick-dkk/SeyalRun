//! Port of app/benchmarks.py: every rule result of an OpenSCAP XCCDF scan of one host.

use crate::pluginbase::ScanFail;
use crate::pystr::{clip, split_ws};
use crate::pyval::py_strip;
use crate::scanners::xml::{self, Handler, XmlFail};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

const MAX_RULES: usize = 20_000;
const MAX_REFS: usize = 400;
const MAX_TEXT: usize = 4000;
const XCCDF: [&str; 2] = ["//checklists.nist.gov/xccdf/1.2", "//checklists.nist.gov/xccdf/1.1"];
const ORDER: [&str; 7] = ["fail", "error", "unknown", "notchecked", "pass", "informational", "notapplicable"];

#[derive(Debug)]
pub struct Rule {
    pub rule_id: String,
    pub title: String,
    pub severity: &'static str,
    pub result: &'static str,
    pub refs: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct Report {
    pub benchmark_id: String,
    pub benchmark_version: String,
    pub profile_id: String,
    pub profile_title: String,
    pub level: Option<i64>,
    pub tool: String,
    pub target: String,
    pub evaluated_at: DateTime<Utc>,
    pub rules: Vec<Rule>,
}

impl Report {
    pub fn counts(&self) -> Value {
        let mut m = Map::new();
        for r in sr_compliance::RESULTS {
            m.insert(r.into(), json!(self.rules.iter().filter(|x| x.result == r).count()));
        }
        Value::Object(m)
    }
}

#[derive(Debug)]
pub enum ReadErr {
    /// `BenchmarkError`: a 400 with this text.
    Bad(String),
    Unhandled,
}

fn bad<T>(m: impl Into<String>) -> Result<T, ReadErr> {
    Err(ReadErr::Bad(m.into()))
}

fn time(text: Option<&str>, now: DateTime<Utc>) -> Result<DateTime<Utc>, ReadErr> {
    let parsed: Option<(NaiveDateTime, _)> = crate::changes_core::model::fromisoformat(py_strip(text.unwrap_or("")));
    let Some((naive, off)) = parsed else { return bad("the scan has no usable end time") };
    let t = naive.and_utc() - Duration::seconds(off.map_or(0, |o| i64::from(o.local_minus_utc())));
    if t > now + Duration::hours(24) {
        return bad("the scan's end time is in the future: check the clock of the scanned host");
    }
    Ok(t)
}

#[derive(Default)]
struct Meta {
    title: String,
    refs: Vec<(String, String)>,
    severity: String,
}

#[derive(Default)]
struct Test {
    start: Option<String>,
    end: Option<String>,
    tool: String,
    version: String,
    benchmark: String,
    profile: String,
    target: String,
    /// rule id -> (severity, result)
    results: BTreeMap<String, (String, String)>,
}

#[derive(Default)]
struct Reader {
    stack: Vec<String>,
    text: Option<String>,
    text_len: usize,
    href: String,
    benchmark_id: String,
    benchmark_version: String,
    profiles: HashMap<String, String>,
    profile_id: String,
    rules: HashMap<String, Meta>,
    rule: Option<String>,
    test: Option<Test>,
    tests: Vec<Test>,
    /// (id, severity, result)
    rr: Option<(String, String, String)>,
}

fn norm(result: &str) -> &'static str {
    if result == "fixed" {
        return "pass"; // failed, then remediated by the scan: it holds now
    }
    sr_compliance::RESULTS.into_iter().find(|r| *r == result).unwrap_or("unknown")
}

/// A multi-check rule reports once per check: the worst one counts.
fn worst(a: &str, b: &str) -> String {
    let (a, b) = (norm(a), norm(b));
    ORDER.into_iter().find(|r| *r == a || *r == b).unwrap_or("unknown").to_string()
}

/// The local name of an XCCDF element; None for any other namespace.
fn xccdf(name: &str) -> Option<&str> {
    let (ns, tag) = name.rsplit_once(' ')?;
    XCCDF.iter().any(|x| ns.ends_with(x)).then_some(tag)
}

impl Handler for Reader {
    fn start(&mut self, name: &str, attrs: &[(String, String)]) -> Result<(), ScanFail> {
        let Some(tag) = xccdf(name) else { return Ok(()) };
        let get = |k: &str| attrs.iter().rev().find(|(n, _)| n == k).map(|(_, v)| clip(v, MAX_TEXT));
        let val = |k: &str| get(k).unwrap_or_default();
        let parent = self.stack.last().cloned().unwrap_or_default();
        self.stack.push(tag.to_string());
        let in_test = parent == "TestResult";
        match (tag, self.test.as_mut()) {
            ("Benchmark", _) => self.benchmark_id = val("id"),
            ("Profile", _) => self.profile_id = val("id"),
            ("Rule", _) => {
                let id = val("id");
                self.rules.entry(id.clone()).or_insert_with(|| Meta { severity: val("severity"), ..Default::default() });
                self.rule = Some(id);
                if self.rules.len() > MAX_RULES {
                    return Err(ScanFail::parse(format!("more than {MAX_RULES} rules in one file")));
                }
            }
            ("TestResult", _) => {
                self.test = Some(Test { start: get("start-time"), end: get("end-time"), tool: val("test-system"), version: val("version"), ..Default::default() })
            }
            ("rule-result", Some(_)) => self.rr = Some((val("idref"), val("severity"), String::new())),
            ("benchmark", Some(t)) if in_test => t.benchmark = val("id"),
            ("profile", Some(t)) if in_test => t.profile = val("idref"),
            _ => {}
        }
        if matches!(
            (parent.as_str(), tag),
            ("Benchmark", "version") | ("Profile", "title") | ("Rule", "title") | ("Rule", "reference") | ("TestResult", "target") | ("rule-result", "result")
        ) {
            self.text = Some(String::new());
            self.text_len = 0;
            self.href = val("href");
        }
        Ok(())
    }

    fn chars(&mut self, data: &str) {
        if let Some(t) = self.text.as_mut() {
            for c in data.chars().take(MAX_TEXT - self.text_len) {
                t.push(c);
                self.text_len += 1;
            }
        }
    }

    fn end(&mut self, name: &str) -> Result<(), ScanFail> {
        let Some(tag) = xccdf(name) else { return Ok(()) };
        self.stack.pop();
        let parent = self.stack.last().cloned().unwrap_or_default();
        if let Some(t) = self.text.as_ref() {
            let val = split_ws(t).join(" ");
            let meta = self.rule.as_ref().and_then(|r| self.rules.get_mut(r));
            match (parent.as_str(), tag) {
                ("Benchmark", "version") => self.benchmark_version = val,
                ("Profile", "title") => {
                    self.profiles.insert(self.profile_id.clone(), val);
                }
                ("Rule", "title") => {
                    if let Some(m) = meta.filter(|m| m.title.is_empty()) {
                        m.title = val;
                    }
                }
                ("Rule", "reference") => {
                    if let Some(m) = meta.filter(|m| m.refs.len() < MAX_REFS) {
                        m.refs.push((std::mem::take(&mut self.href), val));
                    }
                }
                ("TestResult", "target") => {
                    if let Some(t) = self.test.as_mut().filter(|t| t.target.is_empty()) {
                        t.target = val;
                    }
                }
                ("rule-result", "result") => {
                    if let Some(rr) = self.rr.as_mut() {
                        rr.2 = val.to_lowercase();
                    }
                }
                _ => {}
            }
            if matches!(tag, "version" | "title" | "reference" | "target" | "result") {
                self.text = None;
            }
        }
        match tag {
            "Rule" => self.rule = None,
            "rule-result" => {
                if let (Some(t), Some((id, sev, res))) = (self.test.as_mut(), self.rr.take()) {
                    if !id.is_empty() && res != "notselected" {
                        let res = match t.results.get(&id) {
                            Some((_, before)) => worst(before, &res),
                            None => res,
                        };
                        t.results.insert(id, (sev, res));
                    }
                    if t.results.len() > MAX_RULES {
                        return Err(ScanFail::parse(format!("more than {MAX_RULES} rules in one file")));
                    }
                }
            }
            "TestResult" => self.tests.extend(self.test.take()),
            _ => {}
        }
        Ok(())
    }

    fn deny_declaration(&mut self) -> Result<(), ScanFail> {
        Err(ScanFail::parse("DOCTYPE/entity declarations are not allowed in result files"))
    }
}

fn first(a: &str, b: &str) -> String {
    if a.is_empty() { b.to_string() } else { a.to_string() }
}

/// Content for a related distribution answers "not applicable" to every rule, with exit code 0. It is no clean scan.
pub fn check_applies(rep: &Report) -> Result<(), ReadErr> {
    if rep.rules.iter().all(|r| r.result == "notapplicable") {
        return Err(ReadErr::Bad("every rule was reported as not applicable: the scan content is not made for this host".into()));
    }
    Ok(())
}

pub fn parse<R: std::io::Read>(src: R, now: DateTime<Utc>) -> Result<Report, ReadErr> {
    let mut rd = Reader::default();
    match xml::parse(src, &mut rd) {
        Ok(()) => {}
        Err(XmlFail::Expat(m)) => return bad(format!("malformed XML ({m})")),
        Err(XmlFail::Handler(ScanFail::Parse(e))) => return bad(e.0),
        Err(_) => return Err(ReadErr::Unhandled),
    }
    let mut tests: Vec<Test> = rd.tests.into_iter().filter(|t| !t.results.is_empty()).collect();
    if tests.len() > 1 {
        return bad(format!("the file holds {} scans; upload one result file per scan", tests.len()));
    }
    let Some(t) = tests.pop() else {
        return bad("no rule results in this file: upload what `oscap xccdf eval --results` or `--results-arf` wrote, for a profile that selects rules");
    };
    if rd.rules.is_empty() {
        return bad("the file holds results but not the benchmark's rules, so nothing can be mapped to a control");
    }
    let title = rd.profiles.get(&t.profile).cloned().unwrap_or_default();
    let none = Meta::default();
    let rules = t
        .results
        .iter()
        .map(|(rid, (sev, res))| {
            let meta = rd.rules.get(rid).unwrap_or(&none);
            let sev = first(sev, &meta.severity).to_lowercase();
            Rule {
                rule_id: clip(rid, 255),
                title: clip(&first(&meta.title, sr_compliance::short_rule(rid)), 500),
                severity: ["low", "medium", "high"].into_iter().find(|s| *s == sev).unwrap_or("unknown"),
                result: norm(res),
                refs: sr_compliance::keep_refs(meta.refs.iter().map(|(h, x)| (h.as_str(), x.as_str()))),
            }
        })
        .collect();
    Ok(Report {
        benchmark_id: clip(&first(&rd.benchmark_id, &t.benchmark), 255),
        benchmark_version: clip(&first(&t.version, &rd.benchmark_version), 64),
        profile_id: clip(&t.profile, 255),
        profile_title: clip(&title, 300),
        level: sr_compliance::level_of(&title),
        tool: clip(&t.tool, 128),
        target: clip(&t.target, 255),
        evaluated_at: time(t.end.as_deref().filter(|s| !s.is_empty()).or(t.start.as_deref()), now)?,
        rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIX: &str = include_str!("../testdata/compliance/ubuntu2404-cis-l2.xml");

    fn read(x: &str) -> Result<Report, String> {
        let now = DateTime::parse_from_rfc3339("2027-01-02T00:00:00Z").unwrap().with_timezone(&Utc);
        parse(x.as_bytes(), now).map_err(|e| match e {
            ReadErr::Bad(m) => m,
            ReadErr::Unhandled => "unhandled".into(),
        })
    }

    #[test]
    fn a_real_cis_level_2_scan() {
        let r = read(FIX).unwrap();
        assert_eq!((r.level, r.target.as_str(), r.benchmark_version.as_str()), (Some(2), "fixture-host", "0.1.83"));
        assert_eq!(r.counts().to_string(), r#"{"pass":3,"fail":4,"error":0,"unknown":0,"notapplicable":4,"notchecked":0,"informational":0}"#);
        let su = r.rules.iter().find(|x| x.rule_id.ends_with("use_pam_wheel_group_for_su")).unwrap();
        assert!(su.result == "fail" && su.refs.contains(&("cis".into(), "5.2.7".into())));
    }

    #[test]
    fn refused_files() {
        for (x, want) in [
            ("<a/>".to_string(), "no rule results"),
            (FIX[..FIX.len() - 40].to_string(), "malformed XML"),
            (FIX.replacen("<Benchmark", "<!DOCTYPE x [<!ENTITY a 'b'>]><Benchmark", 1), "DOCTYPE"),
            (FIX.replace("end-time=\"2027", "end-time=\"2031"), "in the future"),
            (FIX.replace("end-time=\"2027", "end-time=\"x"), "no usable end time"),
        ] {
            assert!(read(&x).unwrap_err().contains(want), "{want}");
        }
    }

    #[test]
    fn a_rule_with_several_checks_keeps_the_worst_result() {
        assert_eq!((worst("pass", "fail"), worst("notapplicable", "pass"), worst("weird", "pass")), ("fail".into(), "pass".into(), "unknown".into()));
    }
}
