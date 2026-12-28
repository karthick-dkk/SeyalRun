//! Severity normalisation, the risk score and feed staleness (port of `app/risk.py`).
//!
//! Risk score (0-100): `round(100 * (0.6 * base / 10 + 0.4 * p))` where `base` is the CVSS
//! base score or the severity's representative score and `p` the EPSS percentile (0.5
//! when unknown); a KEV CVE scores at least 90; clamped to 0..=100.

use crate::pyval::py_strip;
use chrono::{DateTime, Utc};
use serde_json::Value;

pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];
pub const EPSS_NEUTRAL: f64 = 0.5;
pub const KEV_FLOOR: i64 = 90;

/// `SEVERITY_BASE[severity]`, falling back to the "unknown" entry like `dict.get`.
pub fn severity_base(severity: &str) -> f64 {
    match severity {
        "critical" => 9.5,
        "high" => 7.5,
        "medium" => 5.0,
        "low" => 2.5,
        _ => 5.0,
    }
}

/// Insertion order matters: `normalise_severity` takes the FIRST alias that is a prefix.
const ALIASES: [(&str, &str); 18] = [
    ("critical", "critical"),
    ("crit", "critical"),
    ("urgent", "critical"),
    ("high", "high"),
    ("important", "high"),
    ("error", "high"),
    ("severe", "high"),
    ("medium", "medium"),
    ("moderate", "medium"),
    ("warning", "medium"),
    ("med", "medium"),
    ("low", "low"),
    ("minor", "low"),
    ("negligible", "low"),
    ("unimportant", "low"),
    ("note", "low"),
    ("info", "low"),
    ("informational", "low"),
];

fn rank(s: &str) -> i32 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0, // "unknown" and anything unrecognised (`_RANK.get(a, 0)`)
    }
}

/// CVSS v3 qualitative bands.
pub fn severity_from_cvss(cvss: Option<f64>) -> &'static str {
    match cvss {
        None => "unknown",
        Some(c) if c >= 9.0 => "critical",
        Some(c) if c >= 7.0 => "high",
        Some(c) if c >= 4.0 => "medium",
        Some(c) if c > 0.0 => "low",
        Some(_) => "unknown",
    }
}

/// Vendor wording (Red Hat 'Important', Debian 'unimportant', SARIF 'error') ->
/// critical|high|medium|low|unknown; falls back to the CVSS band.
pub fn normalise_severity(raw: Option<&str>, cvss: Option<f64>) -> &'static str {
    let key = py_strip(raw.unwrap_or("")).to_lowercase();
    let mut sev = ALIASES
        .iter()
        .find(|(w, _)| *w == key)
        .map(|(_, m)| *m);
    if sev.is_none() && !key.is_empty() {
        sev = ALIASES
            .iter()
            .find(|(w, _)| key.starts_with(w))
            .map(|(_, m)| *m);
    }
    sev.unwrap_or_else(|| severity_from_cvss(cvss))
}

/// The more severe of two normalised severities (`a` wins ties and unrecognised input).
pub fn worse<'a>(a: &'a str, b: &'a str) -> &'a str {
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// `round(v, 1)` as CPython does it (correctly rounded decimal, ties to even).
fn round1(v: f64) -> f64 {
    format!("{v:.1}").parse().unwrap_or(v)
}

/// `clean_cvss(float)`: NaN and anything outside 0..=10 -> None, else rounded to 1 place.
pub fn clean_cvss(v: f64) -> Option<f64> {
    if v.is_nan() || !(0.0..=10.0).contains(&v) {
        return None;
    }
    Some(round1(v))
}

/// Python `float(s)` for a str: surrounding whitespace, sign, `inf`/`infinity`/`nan`,
/// underscores between digits, decimal digits of any script.
pub fn py_float_str(s: &str) -> Option<f64> {
    let t = py_strip(s);
    if t.is_empty() {
        return None;
    }
    let mut norm = String::with_capacity(t.len());
    let chars: Vec<char> = t.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            let prev = i.checked_sub(1).map(|p| chars[p]);
            let next = chars.get(i + 1).copied();
            let dg = |x: Option<char>| x.is_some_and(|x| crate::vercmp::decimal_value(x).is_some());
            if !(dg(prev) && dg(next)) {
                return None;
            }
            continue;
        }
        if let Some(d) = crate::vercmp::decimal_value(c) {
            norm.push(char::from_digit(d, 10)?);
        } else {
            norm.push(c);
        }
    }
    // Rust additionally accepts forms Python rejects ("infinit", "+nan(...)"): vet them.
    let body = norm.trim_start_matches(['+', '-']);
    if norm.len() - body.len() > 1 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "infinity" | "nan") {
        return norm.parse::<f64>().ok();
    }
    if !body
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        || !body.bytes().any(|b| b.is_ascii_digit())
    {
        return None;
    }
    norm.parse::<f64>().ok()
}

/// Python raised `OverflowError` (an unhandled exception, not caught by `clean_cvss`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct FloatOverflow;

/// `clean_cvss(value)` for an arbitrary decoded JSON value: `float(value)` with
/// `TypeError`/`ValueError` mapped to None. `Err` only for an integer too large for a
/// float (`OverflowError`, which Python does not catch).
pub fn clean_cvss_value(value: &Value) -> Result<Option<f64>, FloatOverflow> {
    let v = match value {
        Value::Null | Value::Array(_) | Value::Object(_) => return Ok(None),
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::String(s) => match py_float_str(s) {
            Some(v) => v,
            None => return Ok(None),
        },
        Value::Number(n) => {
            let lit = n.to_string();
            let f: f64 = lit.parse().unwrap_or(f64::NAN);
            if f.is_infinite() && lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                return Err(FloatOverflow);
            }
            f
        }
    };
    Ok(clean_cvss(v))
}

/// The 0-100 risk score the Findings page sorts by.
pub fn risk_score(cvss: Option<f64>, severity: &str, epss_percentile: Option<f64>, kev: bool) -> i64 {
    let base = cvss.unwrap_or_else(|| severity_base(severity));
    let p = epss_percentile.unwrap_or(EPSS_NEUTRAL).clamp(0.0, 1.0);
    // Python: min(1.0, max(0.0, p)); for NaN `max(0.0, nan)` is 0.0 and min(1.0, 0.0) 0.0.
    let p = if p.is_nan() { 0.0 } else { p };
    let mut score = (100.0 * (0.6 * base / 10.0 + 0.4 * p)).round_ties_even() as i64;
    if kev {
        score = score.max(KEV_FLOOR);
    }
    score.clamp(0, 100)
}

/// Whole days since the feed snapshot was generated (never negative); `None` without one.
/// Naive timestamps must be passed as `naive.and_utc()` (Python assumes UTC).
pub fn feed_age_days(generated_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<i64> {
    let g = generated_at?;
    Some((now - g).num_days().max(0))
}

/// No active feed at all counts as stale.
pub fn feed_stale(age_days: Option<i64>, stale_after_days: i64) -> bool {
    age_days.is_none_or(|a| a > stale_after_days)
}
