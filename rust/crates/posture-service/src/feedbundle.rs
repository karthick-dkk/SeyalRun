//! Offline vulnerability-feed bundles: unpack, verify, parse. No network, ever.
//!
//! Port of `app/feedbundle.py`. A bundle is ONE file (.tar, .tar.gz, .tar.bz2 or .zip)
//! holding `manifest.json`, a detached Ed25519 signature `manifest.json.sig` over the
//! exact manifest bytes (raw 64 bytes or base64 of them) and every file the manifest
//! lists, and nothing else. Trust is the signature; every data file is accepted only
//! if its sha256 and size match the signed manifest.
//!
//! Parsing is streaming and bounded: OSV is read one advisory at a time (JSON Lines, a
//! zip of per-advisory JSON files, or one whole `.json`), EPSS row by row, OVAL with a
//! push XML parser that refuses DOCTYPE/entity declarations, KEV whole.
//!
//! Everything here is synchronous and blocking; wrap calls in `spawn_blocking`.
//!
//! ERROR TEXT. [`BundleError`] `Display` is the exact text the Python service stores
//! in `FeedSnapshot.error`: for a Python `BundleError` the bare message; for any other
//! exception Python would have raised (the service formats those as
//! `f"{type(exc).__name__}: {exc}"`) the same `"Type: message"` text. So the integrator
//! stores `err.to_string()` (clipped as Python does) in both cases.
//!
//! KNOWN-DIFFs (see also the report): the XML tokenizer is a purpose-built expat
//! imitation (quick-xml cannot reproduce expat's messages and positions); tar `xz`
//! and GNU-sparse members, zip bzip2/lzma members and UTF-16 XML are unsupported; the
//! OS-level error texts of rare I/O failures are approximated.

use crate::pystr::{clip, splitlines};
use crate::pyval::{loads, py_repr, py_str, py_strip, truthy};
use chrono::{DateTime, NaiveDate, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use regex::Regex;
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const FORMAT: &str = "seyalrun-feed-bundle";
pub const FORMAT_VERSION: i64 = 1;
pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.json.sig";
pub const SOURCES: [&str; 4] = ["osv", "epss", "kev", "oval"];
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// KEV / a single OSV `.json` file.
pub const MAX_WHOLE_JSON_BYTES: u64 = 64 * 1024 * 1024;
/// One advisory (zip member / JSONL line).
pub const MAX_OSV_RECORD_BYTES: u64 = 32 * 1024 * 1024;
/// Real kernel advisories reach ~20,000 rows (CVEs x packages).
pub const MAX_ROWS_PER_ADVISORY: usize = 100_000;
const CHUNK: usize = 1024 * 1024;

/// One parsed row (`snapshot_id` is added by the integrator).
pub type Row = Map<String, Value>;
/// The per-source stats dict the parsers update (`entries`, `model_version`, ...).
pub type Stats = Map<String, Value>;

/// The bundle is malformed, unsigned, tampered with or over a limit. The text is shown
/// to the admin verbatim (see the module docs for non-`BundleError` Python exceptions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleError(pub String);

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BundleError {}

type Res<T> = Result<T, BundleError>;

fn be<T>(msg: impl Into<String>) -> Res<T> {
    Err(BundleError(msg.into()))
}

/// A Python exception that is not a `BundleError`: `"Type: message"`.
fn pyexc(ty: &str, msg: impl fmt::Display) -> BundleError {
    BundleError(format!("{ty}: {msg}"))
}

fn rs(s: &str) -> String {
    py_repr(&Value::String(s.to_string()))
}

// ── Python object-model helpers ───────────────────────────────────────────────

fn py_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            let t = n.to_string();
            if t.contains(['.', 'e', 'E']) {
                "float"
            } else {
                "int"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `x.get(...)` on something that is not a dict.
fn attr_err(v: &Value) -> BundleError {
    pyexc(
        "AttributeError",
        format!("'{}' object has no attribute 'get'", py_type_name(v)),
    )
}

fn as_dict(v: &Value) -> Res<&Map<String, Value>> {
    match v {
        Value::Object(m) => Ok(m),
        other => Err(attr_err(other)),
    }
}

/// `str(v or "")`.
fn str_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(v) if truthy(v) => py_str(v),
        _ => String::new(),
    }
}

/// How a falsy-or-iterable value is consumed.
#[derive(Clone, Copy)]
enum Iterate {
    /// `for x in v`
    For,
    /// `[*v]`
    Star,
}

/// `v or []` iterated: a list yields its items, a dict its keys, a str its characters;
/// a non-iterable truthy value raises the TypeError Python would.
fn py_iter(v: Option<&Value>, how: Iterate) -> Res<Vec<Value>> {
    let Some(v) = v else { return Ok(vec![]) };
    if !truthy(v) {
        return Ok(vec![]);
    }
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::Object(m) => Ok(m.keys().map(|k| Value::String(k.clone())).collect()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        other => {
            let t = py_type_name(other);
            Err(pyexc(
                "TypeError",
                match how {
                    Iterate::For => format!("'{t}' object is not iterable"),
                    Iterate::Star => format!("Value after * must be an iterable, not {t}"),
                },
            ))
        }
    }
}

/// `key in v` for a decoded JSON value.
fn py_contains(v: &Value, key: &str) -> Res<bool> {
    match v {
        Value::Object(m) => Ok(m.contains_key(key)),
        Value::Array(a) => Ok(a.iter().any(|x| x.as_str() == Some(key))),
        Value::String(s) => Ok(s.contains(key)),
        other => Err(pyexc(
            "TypeError",
            format!(
                "argument of type '{}' is not iterable",
                py_type_name(other)
            ),
        )),
    }
}

/// `v[key]` for a decoded JSON value.
fn py_getitem<'a>(v: &'a Value, key: &str) -> Res<&'a Value> {
    match v {
        Value::Object(m) => m
            .get(key)
            .ok_or_else(|| pyexc("KeyError", rs(key))),
        Value::Array(_) => Err(pyexc(
            "TypeError",
            "list indices must be integers or slices, not str",
        )),
        Value::String(_) => Err(pyexc("TypeError", "string indices must be integers, not 'str'")),
        other => Err(pyexc(
            "TypeError",
            format!("'{}' object is not subscriptable", py_type_name(other)),
        )),
    }
}

/// `int(v)` for a decoded JSON value, with Python's exception text on failure.
/// `int(str)` including non-ASCII decimal digits.
fn int_from_unicode(s: &str) -> Option<i128> {
    let norm: String = s
        .chars()
        .map(|c| match unicode_digit(c) {
            Some(d) if !c.is_ascii() => char::from_digit(d, 10).unwrap_or(c),
            _ => c,
        })
        .collect();
    crate::pyval::int_from_str(&norm)
}

fn py_int_checked(v: &Value) -> Res<i128> {
    match v {
        Value::Null | Value::Array(_) | Value::Object(_) => Err(pyexc(
            "TypeError",
            format!(
                "int() argument must be a string, a bytes-like object or a real number, not '{}'",
                py_type_name(v)
            ),
        )),
        Value::String(s) => int_from_unicode(s).ok_or_else(|| {
            pyexc(
                "ValueError",
                format!("invalid literal for int() with base 10: {}", rs(s)),
            )
        }),
        _ => crate::pyval::py_int(v).map_err(|()| {
            pyexc("OverflowError", "cannot convert float infinity to integer")
        }),
    }
}

fn json_f64(f: f64) -> Value {
    Number::from_f64(f).map_or(Value::Null, Value::Number)
}

fn jstr(s: impl Into<String>) -> Value {
    Value::String(s.into())
}

fn jopt(s: Option<String>) -> Value {
    s.map_or(Value::Null, Value::String)
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

/// `s[:n]`
fn cl(s: &str, n: usize) -> String {
    clip(s, n)
}

/// Python's `$` also matches just before one trailing newline.
fn dollar_strip(s: &str) -> &str {
    s.strip_suffix('\n').unwrap_or(s)
}

// ── Python numeric parsing ────────────────────────────────────────────────────

/// Value of a Unicode decimal digit (`Nd`) for the common blocks.
fn unicode_digit(c: char) -> Option<u32> {
    if c.is_ascii_digit() {
        return c.to_digit(10);
    }
    const ZEROS: [u32; 38] = [
        0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
        0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0,
        0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0,
        0xAA50, 0xABF0, 0xFF10, 0x1D7CE, 0x1D7D8,
    ];
    let cp = c as u32;
    for z in ZEROS {
        if (z..z + 10).contains(&cp) {
            return Some(cp - z);
        }
    }
    if (0x1D7E2..0x1D7FF).contains(&cp) {
        return Some((cp - 0x1D7E2) % 10);
    }
    None
}

/// Python `float(str)`.
pub fn py_float(s: &str) -> Option<f64> {
    let t = py_strip(s);
    let chars: Vec<char> = t.chars().collect();
    let mut norm = String::with_capacity(t.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            let prev = i.checked_sub(1).and_then(|j| chars.get(j)).copied();
            let next = chars.get(i + 1).copied();
            if prev.and_then(unicode_digit).is_none() || next.and_then(unicode_digit).is_none() {
                return None;
            }
            continue;
        }
        match unicode_digit(c) {
            Some(d) => norm.push(char::from_digit(d, 10)?),
            None => norm.push(c),
        }
    }
    let body = norm.trim_start_matches(['+', '-']);
    if norm.len() - body.len() > 1 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "infinity" | "nan") {
        return norm.parse::<f64>().ok();
    }
    // digits[.digits][e[+-]digits] | .digits[...]
    let mut it = body.bytes().peekable();
    let mut int_digits = 0;
    while it.next_if(u8::is_ascii_digit).is_some() {
        int_digits += 1;
    }
    let mut frac_digits = 0;
    if it.next_if(|&b| b == b'.').is_some() {
        while it.next_if(u8::is_ascii_digit).is_some() {
            frac_digits += 1;
        }
    }
    if int_digits + frac_digits == 0 {
        return None;
    }
    if it.next_if(|&b| b == b'e' || b == b'E').is_some() {
        it.next_if(|&b| b == b'+' || b == b'-');
        let mut exp = 0;
        while it.next_if(u8::is_ascii_digit).is_some() {
            exp += 1;
        }
        if exp == 0 {
            return None;
        }
    }
    if it.next().is_some() {
        return None;
    }
    norm.parse::<f64>().ok()
}

// ── trusted keys ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub name: String,
    /// The raw 32-byte public key.
    pub key: [u8; 32],
    pub fingerprint: String,
}

impl TrustedKey {
    pub fn label(&self) -> String {
        format!("{} (SHA256:{})", self.name, self.fingerprint)
    }
}

pub fn key_fingerprint(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))[..16].to_string()
}

/// `base64.b64decode(s, validate=True)`: canonical alphabet and padding only (trailing
/// bits are not checked).
fn b64decode_strict(s: &[u8]) -> Option<Vec<u8>> {
    let pads = s.iter().rev().take_while(|&&b| b == b'=').count();
    if pads > 2 {
        return None;
    }
    let data = &s[..s.len() - pads];
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let want_pads = match data.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    if pads != want_pads {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    for quad in data.chunks(4) {
        let mut acc = 0u32;
        for &b in quad {
            acc = (acc << 6) | val(b)?;
        }
        match quad.len() {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
            _ => out.push((acc >> 4) as u8),
        }
    }
    Some(out)
}

/// `'name:BASE64RAW32[,name2:...]'` (comma or newline separated, `#` comments).
pub fn parse_trusted_keys(spec: &str) -> Res<Vec<TrustedKey>> {
    let mut keys = Vec::new();
    for entry in spec.split([',', '\n']) {
        let entry = py_strip(entry.split('#').next().unwrap_or(""));
        if entry.is_empty() {
            continue;
        }
        let (name, sep, b64) = match entry.split_once(':') {
            Some((n, b)) => (n, true, b),
            None => (entry, false, ""),
        };
        if !sep || py_strip(name).is_empty() || py_strip(b64).is_empty() {
            return be(format!(
                "trusted key entry must be 'name:base64' \u{2014} got {}",
                rs(&cl(entry, 40))
            ));
        }
        let name = py_strip(name);
        let raw = b64decode_strict(py_strip(b64).as_bytes())
            .filter(|r| r.len() == 32)
            .ok_or_else(|| {
                BundleError(format!(
                    "trusted key {} is not a base64 32-byte Ed25519 public key",
                    rs(name)
                ))
            })?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        keys.push(TrustedKey {
            name: name.to_string(),
            key,
            fingerprint: key_fingerprint(&raw),
        });
    }
    Ok(keys)
}

/// Python `Path.read_text()` error text for the failures a key file can hit.
fn os_error(e: &io::Error, path: &Path) -> BundleError {
    let (ty, num, text) = match e.raw_os_error() {
        Some(2) => ("FileNotFoundError", 2, "No such file or directory"),
        Some(13) => ("PermissionError", 13, "Permission denied"),
        Some(17) => ("FileExistsError", 17, "File exists"),
        Some(20) => ("NotADirectoryError", 20, "Not a directory"),
        Some(21) => ("IsADirectoryError", 21, "Is a directory"),
        Some(28) => ("OSError", 28, "No space left on device"),
        Some(36) => ("OSError", 36, "File name too long"),
        Some(n) => {
            return pyexc(
                "OSError",
                format!("[Errno {n}] {}: {}", e, rs(&path.to_string_lossy())),
            )
        }
        None => return pyexc("OSError", e),
    };
    pyexc(ty, format!("[Errno {num}] {text}: {}", rs(&path.to_string_lossy())))
}

pub fn load_trusted_keys(spec: &str, file: &str) -> Res<Vec<TrustedKey>> {
    let mut keys = parse_trusted_keys(spec)?;
    if !file.is_empty() {
        let p = Path::new(file);
        let bytes = std::fs::read(p).map_err(|e| os_error(&e, p))?;
        let text = String::from_utf8(bytes).map_err(|e| {
            let u = e.utf8_error();
            pyexc(
                "UnicodeDecodeError",
                format!(
                    "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                    e.as_bytes()[u.valid_up_to()],
                    u.valid_up_to()
                ),
            )
        })?;
        // universal newlines
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        keys.extend(parse_trusted_keys(&text)?);
    }
    Ok(keys)
}

// ── ISO-8601 (datetime.fromisoformat, Python 3.12) ────────────────────────────

fn iso_digits(s: &[char], at: usize, n: usize) -> Option<u32> {
    let mut v = 0u32;
    for k in 0..n {
        let c = *s.get(at + k)?;
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + c.to_digit(10)?;
    }
    Some(v)
}

fn iso_week(year: i32, week: u32, day: u32) -> Option<NaiveDate> {
    if !(1..=7).contains(&day) || !(1..=53).contains(&week) {
        return None;
    }
    let wd = chrono::Weekday::try_from(u8::try_from(day - 1).ok()?).ok()?;
    NaiveDate::from_isoywd_opt(year, week, wd).filter(|d| (1..=9999).contains(&chrono::Datelike::year(d)))
}

/// `_find_isoformat_datetime_separator`: index of the date/time separator.
fn iso_separator(s: &[char]) -> Option<usize> {
    let at = |i: usize| s.get(i).copied().unwrap_or('\0');
    let len = s.len();
    if len == 7 {
        return Some(7);
    }
    if at(4) == '-' {
        if at(5) == 'W' {
            if len < 8 {
                return None;
            }
            if len > 8 && at(8) == '-' {
                if len == 9 {
                    return None;
                }
                if len > 10 && at(10).is_ascii_digit() {
                    return Some(8);
                }
                return Some(10);
            }
            return Some(8);
        }
        return Some(10);
    }
    if at(4) == 'W' {
        let mut idx = 7;
        while idx < len && at(idx).is_ascii_digit() {
            idx += 1;
        }
        if idx < 9 {
            return Some(idx);
        }
        return Some(if idx % 2 == 0 { 7 } else { 8 });
    }
    Some(8)
}

/// `parse_isoformat_date(dtstr, len)`.
fn iso_date(s: &[char], len: usize) -> Option<NaiveDate> {
    let at = |i: usize| s.get(i).copied().unwrap_or('\0');
    let year = i32::try_from(iso_digits(s, 0, 4)?).ok()?;
    let mut p = 4;
    let sep = at(p) == '-';
    if sep {
        p += 1;
    }
    if at(p) == 'W' {
        p += 1;
        let week = iso_digits(s, p, 2)?;
        p += 2;
        let day = if p < len {
            if sep {
                let c = at(p);
                p += 1;
                if c != '-' {
                    return None;
                }
            }
            iso_digits(s, p, 1)?
        } else {
            1
        };
        return iso_week(year, week, day);
    }
    let month = iso_digits(s, p, 2)?;
    p += 2;
    if sep {
        let c = at(p);
        p += 1;
        if c != '-' {
            return None;
        }
    }
    let day = iso_digits(s, p, 2)?;
    NaiveDate::from_ymd_opt(year, month, day).filter(|d| chrono::Datelike::year(d) >= 1)
}

/// `parse_hh_mm_ss_ff` over `t`; `nul` says the text ends at a NUL terminator (otherwise
/// a time-zone sign follows). Returns (h, m, s, microseconds, trailing-data flag).
fn iso_hms(t: &[char], nul: bool) -> Option<(u32, u32, u32, u32, bool)> {
    let end = t.len();
    let mut vals = [0u32; 3];
    let mut p = 0usize;
    let mut has_sep = true;
    for i in 0..3 {
        vals[i] = iso_digits(t, p, 2)?;
        p += 2;
        let c = t.get(p).copied().unwrap_or(if nul { '\0' } else { '+' });
        p += 1;
        if i == 0 {
            has_sep = c == ':';
        }
        if p >= end {
            return Some((vals[0], vals[1], vals[2], 0, c != '\0'));
        } else if has_sep && c == ':' {
            continue;
        } else if c == '.' || c == ',' {
            break;
        } else if !has_sep {
            p -= 1;
        } else {
            return None;
        }
    }
    let remains = end - p;
    let to_parse = remains.min(6);
    let frac = iso_digits(t, p, to_parse)?;
    const CORRECTION: [u32; 5] = [100_000, 10_000, 1_000, 100, 10];
    let mut us = frac;
    if to_parse < 6 {
        us *= CORRECTION[to_parse - 1];
    }
    p += to_parse;
    while t.get(p).is_some_and(char::is_ascii_digit) {
        p += 1;
    }
    let extra = if p < end { true } else { !nul };
    Some((vals[0], vals[1], vals[2], us, extra))
}

/// `datetime.fromisoformat(s)` normalised to UTC (a naive result is taken as UTC).
fn fromisoformat(s: &str) -> Option<DateTime<Utc>> {
    let chars: Vec<char> = s.chars().collect();
    let sepl = iso_separator(&chars)?;
    let date = iso_date(&chars, sepl)?;
    let (mut h, mut mi, mut sec, mut us) = (0, 0, 0, 0);
    let mut offset_us: i64 = 0;
    if chars.len() > sepl {
        let time = &chars[sepl + 1..];
        let tz_at = time.iter().position(|&c| matches!(c, 'Z' | '+' | '-'));
        let tpart = &time[..tz_at.unwrap_or(time.len())];
        let (th, tm, ts, tus, extra) = iso_hms(tpart, tz_at.is_none())?;
        (h, mi, sec, us) = (th, tm, ts, tus);
        match tz_at {
            None => {
                if extra {
                    return None;
                }
            }
            Some(i) => {
                let sign: i64 = if time[i] == '-' { -1 } else { 1 };
                let (zh, zm, zs, zus, zextra) = iso_hms(&time[i + 1..], true)?;
                if zextra {
                    return None;
                }
                let total = i64::from(zh) * 3600 + i64::from(zm) * 60 + i64::from(zs);
                offset_us = if total == 0 {
                    0
                } else {
                    sign * (total * 1_000_000 + i64::from(zus))
                };
                if offset_us.abs() >= 86_400_000_000 {
                    return None;
                }
            }
        }
    }
    if h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let naive = date.and_hms_micro_opt(h, mi, sec, us)?;
    let utc = naive.checked_sub_signed(chrono::Duration::microseconds(offset_us))?;
    Some(DateTime::from_naive_utc_and_offset(utc, Utc))
}

/// `datetime.fromisoformat(s.replace("Z", "+00:00"))` as a UTC instant.
pub fn parse_time_str(s: &str) -> Option<DateTime<Utc>> {
    fromisoformat(&s.replace('Z', "+00:00"))
}

/// `_parse_time`: falsy -> None; invalid -> BundleError.
fn parse_time(value: Option<&Value>) -> Res<Option<DateTime<Utc>>> {
    let Some(v) = value else { return Ok(None) };
    if !truthy(v) {
        return Ok(None);
    }
    let text = py_str(v).replace('Z', "+00:00");
    match fromisoformat(&text) {
        Some(dt) => Ok(Some(dt)),
        None => be(format!(
            "manifest generated_at is not ISO-8601: {}",
            py_repr(v)
        )),
    }
}

// ── unpack ────────────────────────────────────────────────────────────────────

/// `_safe_name`: refuse absolute paths, `..` and empty names; normalise like PurePosixPath.
pub fn safe_name(name: &str) -> Res<String> {
    let unified = name.replace('\\', "/");
    let bad = || BundleError(format!("unsafe path in bundle: {}", rs(name)));
    if unified.starts_with('/') {
        return Err(bad());
    }
    let parts: Vec<&str> = unified
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(bad());
    }
    Ok(parts.join("/"))
}

fn mkdir_parents(p: &Path) -> Res<()> {
    match std::fs::create_dir(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match p.parent() {
                Some(parent) if parent != p && !parent.as_os_str().is_empty() => {
                    mkdir_parents(parent)?;
                }
                _ => return Err(os_error(&e, p)),
            }
            match std::fs::create_dir(p) {
                Ok(()) => Ok(()),
                Err(e2) if p.is_dir() && e2.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                Err(e2) => Err(os_error(&e2, p)),
            }
        }
        Err(e) => {
            if p.is_dir() {
                Ok(())
            } else {
                Err(os_error(&e, p))
            }
        }
    }
}

/// How Python's `gzip` / `bz2` / `zlib` would have failed, from the Rust decoder's error.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Codec {
    Plain,
    Gzip,
    Bzip2,
}

fn decode_err(e: &io::Error, codec: Codec) -> BundleError {
    if let Some(inner) = e.get_ref().and_then(|g| g.downcast_ref::<BundleError>()) {
        return inner.clone();
    }
    if e.kind() == io::ErrorKind::UnexpectedEof {
        return pyexc(
            "EOFError",
            "Compressed file ended before the end-of-stream marker was reached",
        );
    }
    match (codec, e.kind()) {
        (Codec::Gzip, io::ErrorKind::InvalidData) => {
            let m = e.to_string();
            if m.contains("header") {
                pyexc("BadGzipFile", "Not a gzipped file")
            } else if m.contains("checksum") || m.contains("crc") {
                pyexc("BadGzipFile", "CRC check failed")
            } else {
                pyexc(
                    "error",
                    "Error -3 while decompressing data: invalid stored block lengths",
                )
            }
        }
        (Codec::Bzip2, io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput) => {
            pyexc("OSError", "Invalid data stream")
        }
        _ => match e.raw_os_error() {
            Some(_) => pyexc("OSError", e),
            None => pyexc("OSError", e),
        },
    }
}

/// `gzip.GzipFile` reading: concatenated members, zero padding between them, and
/// CPython's exceptions (`BadGzipFile`, `EOFError`, `zlib.error`).
struct GzReader<R: BufRead> {
    r: R,
    dec: flate2::Decompress,
    crc: flate2::Crc,
    size: u64,
    state: GzState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GzState {
    Header,
    Data,
    Trailer,
    Done,
}

fn gz_err(ty: &str, msg: impl fmt::Display) -> io::Error {
    io::Error::other(pyexc(ty, msg))
}

fn gz_eof() -> io::Error {
    gz_err(
        "EOFError",
        "Compressed file ended before the end-of-stream marker was reached",
    )
}

impl<R: BufRead> GzReader<R> {
    fn new(r: R) -> Self {
        Self {
            r,
            dec: flate2::Decompress::new(false),
            crc: flate2::Crc::new(),
            size: 0,
            state: GzState::Header,
        }
    }

    fn exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let b = read_up_to(&mut self.r, n)?;
        if b.len() < n {
            return Err(gz_eof());
        }
        Ok(b)
    }

    /// `_read_gzip_header`; false at a clean end of file.
    fn header(&mut self) -> io::Result<bool> {
        let magic = read_up_to(&mut self.r, 2)?;
        if magic.is_empty() {
            return Ok(false);
        }
        if magic != [0x1f, 0x8b] {
            return Err(gz_err(
                "BadGzipFile",
                format!("Not a gzipped file ({})", bytes_repr(&magic)),
            ));
        }
        let h = self.exact(8)?;
        if h[0] != 8 {
            return Err(gz_err("BadGzipFile", "Unknown compression method"));
        }
        let flag = h[1];
        if flag & 4 != 0 {
            let l = self.exact(2)?;
            let n = usize::from(u16::from_le_bytes([l[0], l[1]]));
            self.exact(n)?;
        }
        for bit in [8u8, 16] {
            if flag & bit != 0 {
                loop {
                    let s = read_up_to(&mut self.r, 1)?;
                    if s.is_empty() || s[0] == 0 {
                        break;
                    }
                }
            }
        }
        if flag & 2 != 0 {
            self.exact(2)?;
        }
        self.dec.reset(false);
        self.crc = flate2::Crc::new();
        self.size = 0;
        Ok(true)
    }

    fn trailer(&mut self) -> io::Result<()> {
        let t = self.exact(8)?;
        let (stored, isize) = (le32(&t, 0), le32(&t, 4));
        if stored != self.crc.sum() {
            return Err(gz_err(
                "BadGzipFile",
                format!("CRC check failed {:#x} != {:#x}", stored, self.crc.sum()),
            ));
        }
        if u64::from(isize) != self.size & 0xffff_ffff {
            return Err(gz_err("BadGzipFile", "Incorrect length of data produced"));
        }
        // padding with zeros between members
        loop {
            let buf = self.r.fill_buf()?;
            let zeros = buf.iter().take_while(|&&b| b == 0).count();
            let all = zeros == buf.len() && !buf.is_empty();
            self.r.consume(zeros);
            if !all {
                break;
            }
        }
        Ok(())
    }
}

impl<R: BufRead> Read for GzReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                GzState::Done => return Ok(0),
                GzState::Header => {
                    if self.header()? {
                        self.state = GzState::Data;
                    } else {
                        self.state = GzState::Done;
                    }
                }
                GzState::Trailer => {
                    self.trailer()?;
                    self.state = GzState::Header;
                }
                GzState::Data => {
                    let input = self.r.fill_buf()?;
                    if input.is_empty() {
                        return Err(gz_eof());
                    }
                    let (bi, bo) = (self.dec.total_in(), self.dec.total_out());
                    let status = self
                        .dec
                        .decompress(input, out, flate2::FlushDecompress::None)
                        .map_err(|_| {
                            gz_err(
                                "error",
                                "Error -3 while decompressing data: invalid stored block lengths",
                            )
                        })?;
                    let used = (self.dec.total_in() - bi) as usize;
                    let made = (self.dec.total_out() - bo) as usize;
                    self.r.consume(used);
                    self.crc.update(&out[..made]);
                    self.size += made as u64;
                    if status == flate2::Status::StreamEnd {
                        self.state = GzState::Trailer;
                    }
                    if made > 0 {
                        return Ok(made);
                    }
                }
            }
        }
    }
}

/// Read until `n` bytes or end of input.
fn read_up_to<R: Read + ?Sized>(r: &mut R, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

/// Python's `zipfile.is_zipfile`: an end-of-central-directory record in the tail.
fn is_zipfile(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(size) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if size < 22 {
        return false;
    }
    use io::Seek;
    let mut tail = [0u8; 22];
    if f.seek(io::SeekFrom::End(-22)).is_err() || f.read_exact(&mut tail).is_err() {
        return false;
    }
    if &tail[..4] == b"PK\x05\x06" && tail[20..] == [0, 0] {
        return true;
    }
    let start = size.saturating_sub(65535 + 22);
    if f.seek(io::SeekFrom::Start(start)).is_err() {
        return false;
    }
    let mut data = Vec::new();
    if f.read_to_end(&mut data).is_err() {
        return false;
    }
    match data.windows(4).rposition(|w| w == b"PK\x05\x06") {
        Some(at) => data.len() - at >= 22,
        None => false,
    }
}

struct Sink<'a> {
    dest: &'a Path,
    total: u64,
    max_unpacked: u64,
}

impl Sink<'_> {
    /// `_copy`: write `src` (up to 1 MiB at a time) to `dest/rel`, exclusively.
    fn copy<R>(
        &mut self,
        mut next_chunk: impl FnMut(&mut R, usize) -> Res<Vec<u8>>,
        src: &mut R,
        rel: &str,
    ) -> Res<()> {
        let target = self.dest.join(rel);
        if let Some(parent) = target.parent() {
            mkdir_parents(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|e| os_error(&e, &target))?;
        loop {
            let buf = next_chunk(src, CHUNK)?;
            if buf.is_empty() {
                break;
            }
            self.total += buf.len() as u64;
            if self.total > self.max_unpacked {
                return be(format!(
                    "bundle unpacks to more than {} bytes",
                    self.max_unpacked
                ));
            }
            out.write_all(&buf).map_err(|e| os_error(&e, &target))?;
        }
        Ok(())
    }
}

/// Extract every regular file to `dest`, refusing path traversal, links, devices and
/// anything over the size/member limits. Returns the relative member names.
pub fn unpack_bundle(
    bundle: &Path,
    dest: &Path,
    max_unpacked: u64,
    max_members: u64,
) -> Res<Vec<String>> {
    mkdir_parents(dest)?;
    let mut sink = Sink {
        dest,
        total: 0,
        max_unpacked,
    };
    if is_zipfile(bundle) {
        return unpack_zip(bundle, &mut sink, max_members);
    }
    unpack_tar(bundle, &mut sink, max_members)
}

// ── zip (an imitation of CPython's zipfile reader) ─────────────────────────────

/// `compressor_names` from `zipfile`.
fn zip_method_name(m: u16) -> Option<&'static str> {
    Some(match m {
        0 => "store",
        1 => "shrink",
        2..=5 => "reduce",
        6 | 10 => "implode",
        7 => "tokenize",
        8 => "deflate",
        9 => "deflate64",
        12 => "bzip2",
        14 => "lzma",
        18 => "terse",
        19 => "lz77",
        97 => "wavpack",
        98 => "ppmd",
        _ => return None,
    })
}

const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ',
    'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ',
    'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕',
    '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦',
    '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐',
    '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', '≡', '±',
    '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
];

fn zip_decode(raw: &[u8], utf8: bool) -> Res<String> {
    if utf8 {
        return std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|e| utf8_decode_error(raw, &e, true));
    }
    Ok(raw
        .iter()
        .map(|&b| {
            if b < 0x80 {
                char::from(b)
            } else {
                CP437_HIGH[usize::from(b) - 0x80]
            }
        })
        .collect())
}

/// `repr(bytes)`.
fn bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = format!("b{quote}");
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            c if char::from(c) == quote => {
                out.push('\\');
                out.push(quote);
            }
            0x20..=0x7e => out.push(char::from(c)),
            c => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push(quote);
    out
}

struct ZEntry {
    /// `ZipInfo.orig_filename`.
    orig: String,
    /// `ZipInfo.filename` (cut at the first NUL).
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    csize: u64,
    fsize: u64,
    attr: u32,
    off: u64,
    end: u64,
}

impl ZEntry {
    fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

struct ZipCd {
    file: File,
    entries: Vec<ZEntry>,
}

fn le16(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

fn le64(d: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[at..at + 8]);
    u64::from_le_bytes(b)
}

/// `_EndRecData`: (location, size_cd, offset_cd, is_zip64).
fn zip_end_record(f: &mut File) -> Res<Option<(u64, u64, u64, bool)>> {
    use io::Seek;
    let none = |_: io::Error| BundleError("BadZipFile: File is not a zip file".into());
    let size = f.seek(io::SeekFrom::End(0)).map_err(none)?;
    if size < 22 {
        return Ok(None);
    }
    f.seek(io::SeekFrom::Start(size - 22)).map_err(none)?;
    let tail = read_up_to(f, 22).map_err(none)?;
    let (loc, size_cd, off_cd);
    if tail.len() == 22 && &tail[..4] == b"PK\x05\x06" && tail[20..] == [0, 0] {
        loc = size - 22;
        size_cd = u64::from(le32(&tail, 12));
        off_cd = u64::from(le32(&tail, 16));
    } else {
        let start = size.saturating_sub(65535 + 22);
        f.seek(io::SeekFrom::Start(start)).map_err(none)?;
        let mut data = Vec::new();
        f.read_to_end(&mut data).map_err(none)?;
        let Some(at) = data.windows(4).rposition(|w| w == b"PK\x05\x06") else {
            return Ok(None);
        };
        if data.len() - at < 22 {
            return Ok(None);
        }
        loc = start + at as u64;
        size_cd = u64::from(le32(&data, at + 12));
        off_cd = u64::from(le32(&data, at + 16));
    }
    // _EndRecData64
    if loc >= 20 {
        f.seek(io::SeekFrom::Start(loc - 20)).map_err(none)?;
        let l = read_up_to(f, 20).map_err(none)?;
        if l.len() == 20 && &l[..4] == b"PK\x06\x07" {
            if le32(&l, 4) != 0 || le32(&l, 16) > 1 {
                return Err(pyexc(
                    "BadZipFile",
                    "zipfiles that span multiple disks are not supported",
                ));
            }
            if loc >= 76 {
                f.seek(io::SeekFrom::Start(loc - 76)).map_err(none)?;
                let r = read_up_to(f, 56).map_err(none)?;
                if r.len() == 56 && &r[..4] == b"PK\x06\x06" {
                    return Ok(Some((loc, le64(&r, 40), le64(&r, 48), true)));
                }
            }
        }
    }
    Ok(Some((loc, size_cd, off_cd, false)))
}

/// Zip64 extra field (`ZipInfo._decodeExtra`): replaces 0xFFFFFFFF sizes/offset.
fn zip_decode_extra(
    extra: &[u8],
    fsize: &mut u64,
    csize: &mut u64,
    off: &mut u64,
) -> Res<()> {
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let tp = le16(extra, p);
        let ln = usize::from(le16(extra, p + 2));
        if p + 4 + ln > extra.len() {
            return Err(pyexc(
                "BadZipFile",
                format!("Corrupt extra field {tp:04x} (size={ln})"),
            ));
        }
        if tp == 0x0001 {
            let data = &extra[p + 4..p + 4 + ln];
            let mut q = 0usize;
            let names = ["File size", "Compress size", "Header offset"];
            for (slot, label) in [&mut *fsize, &mut *csize, &mut *off].into_iter().zip(names) {
                if *slot == 0xFFFF_FFFF {
                    if q + 8 > data.len() {
                        return Err(pyexc(
                            "BadZipFile",
                            format!("Corrupt zip64 extra field. {label} not found."),
                        ));
                    }
                    *slot = le64(data, q);
                    q += 8;
                }
            }
        }
        p += 4 + ln;
    }
    Ok(())
}

fn zip_open(path: &Path) -> Res<ZipCd> {
    use io::Seek;
    let mut file = File::open(path).map_err(|e| os_error(&e, path))?;
    let notzip = || BundleError("BadZipFile: File is not a zip file".into());
    let (loc, size_cd, off_cd, is64) = zip_end_record(&mut file)?.ok_or_else(notzip)?;
    let mut concat = loc as i128 - size_cd as i128 - off_cd as i128;
    if is64 {
        concat -= 76;
    }
    let start_dir = off_cd as i128 + concat;
    if start_dir < 0 {
        return Err(pyexc("BadZipFile", "Bad offset for central directory"));
    }
    file.seek(io::SeekFrom::Start(start_dir as u64))
        .map_err(|e| os_error(&e, path))?;
    let mut data = Vec::new();
    (&mut file)
        .take(size_cd)
        .read_to_end(&mut data)
        .map_err(|e| os_error(&e, path))?;
    let mut entries = Vec::new();
    let (mut total, mut at) = (0u64, 0usize);
    while total < size_cd {
        if data.len() < at + 46 {
            return Err(pyexc("BadZipFile", "Truncated central directory"));
        }
        let h = &data[at..at + 46];
        if &h[..4] != b"PK\x01\x02" {
            return Err(pyexc("BadZipFile", "Bad magic number for central directory"));
        }
        let (n, m, k) = (
            usize::from(le16(h, 28)),
            usize::from(le16(h, 30)),
            usize::from(le16(h, 32)),
        );
        let take = |from: usize, len: usize| {
            let end = (from + len).min(data.len());
            &data[from.min(end)..end]
        };
        let raw_name = take(at + 46, n);
        let extra = take(at + 46 + n, m);
        let flags = le16(h, 8);
        let orig = zip_decode(raw_name, flags & 0x800 != 0)?;
        let version = le16(h, 6);
        if version > 63 {
            return Err(pyexc(
                "NotImplementedError",
                format!("zip file version {:.1}", f64::from(version) / 10.0),
            ));
        }
        let (mut fsize, mut csize, mut off) = (
            u64::from(le32(h, 24)),
            u64::from(le32(h, 20)),
            u64::from(le32(h, 42)),
        );
        let (mut f2, mut c2, mut o2) = (fsize, csize, off);
        zip_decode_extra(extra, &mut f2, &mut c2, &mut o2)?;
        if fsize == 0xFFFF_FFFF {
            fsize = f2;
        }
        if csize == 0xFFFF_FFFF {
            csize = c2;
        }
        if off == 0xFFFF_FFFF {
            off = o2;
        }
        let name = match orig.find('\0') {
            Some(i) => orig[..i].to_string(),
            None => orig.clone(),
        };
        entries.push(ZEntry {
            orig,
            name,
            flags,
            method: le16(h, 10),
            crc: le32(h, 16),
            csize,
            fsize,
            attr: le32(h, 38),
            off: (off as i128 + concat) as u64,
            end: 0,
        });
        total += (46 + n + m + k) as u64;
        at += 46 + n + m + k;
    }
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].off);
    let mut end = start_dir as u64;
    for &i in order.iter().rev() {
        entries[i].end = end;
        end = entries[i].off;
    }
    Ok(ZipCd { file, entries })
}

/// `ZipExtFile`: at most `file_size` bytes, CRC-32 checked at end of data.
struct ZReader {
    inner: Box<dyn Read>,
    left: u64,
    crc: flate2::Crc,
    expected: u32,
    name: String,
    done: bool,
}

impl Read for ZReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let n = if want == 0 {
            0
        } else {
            self.inner.read(&mut buf[..want])?
        };
        self.crc.update(&buf[..n]);
        self.left -= n as u64;
        if n == 0 || self.left == 0 {
            self.done = true;
            if self.crc.sum() != self.expected {
                return Err(io::Error::other(pyexc(
                    "BadZipFile",
                    format!("Bad CRC-32 for file {}", rs(&self.name)),
                )));
            }
            if n == 0 {
                return Ok(0);
            }
        }
        Ok(n)
    }
}

/// Maps a decompressor failure to Python's `zlib.error` / `OSError` text.
struct ZMap<R>(R, bool);

impl<R: Read> Read for ZMap<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => io::Error::other(pyexc("EOFError", "")),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput if self.1 => {
                io::Error::other(pyexc(
                    "error",
                    "Error -3 while decompressing data: invalid stored block lengths",
                ))
            }
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                io::Error::other(pyexc("OSError", "Invalid data stream"))
            }
            _ => e,
        })
    }
}

impl ZipCd {
    /// `ZipFile.open(info)`.
    fn open(&mut self, idx: usize) -> Res<ZReader> {
        use io::Seek;
        let e = &self.entries[idx];
        let osr = |er: io::Error| decode_err(&er, Codec::Plain);
        self.file.seek(io::SeekFrom::Start(e.off)).map_err(osr)?;
        let fh = read_up_to(&mut self.file, 30).map_err(osr)?;
        if fh.len() != 30 {
            return Err(pyexc("BadZipFile", "Truncated file header"));
        }
        if &fh[..4] != b"PK\x03\x04" {
            return Err(pyexc("BadZipFile", "Bad magic number for file header"));
        }
        let (n, m) = (usize::from(le16(&fh, 26)), u64::from(le16(&fh, 28)));
        let fname = read_up_to(&mut self.file, n).map_err(osr)?;
        let pos = self
            .file
            .seek(io::SeekFrom::Current(m as i64))
            .map_err(osr)?;
        if e.flags & 0x20 != 0 {
            return Err(pyexc(
                "NotImplementedError",
                "compressed patched data (flag bit 5)",
            ));
        }
        if e.flags & 0x40 != 0 {
            return Err(pyexc("NotImplementedError", "strong encryption (flag bit 6)"));
        }
        let fstr = zip_decode(&fname, le16(&fh, 6) & 0x800 != 0)?;
        if fstr != e.orig {
            return Err(pyexc(
                "BadZipFile",
                format!(
                    "File name in directory {} and header {} differ.",
                    rs(&e.orig),
                    bytes_repr(&fname)
                ),
            ));
        }
        if pos + e.csize > e.end && e.end != e.off {
            return Err(pyexc(
                "BadZipFile",
                format!("Overlapped entries: {} (possible zip bomb)", rs(&e.orig)),
            ));
        }
        if e.flags & 1 != 0 {
            return Err(pyexc(
                "RuntimeError",
                format!(
                    "File {} is encrypted, password required for extraction",
                    rs(&e.name)
                ),
            ));
        }
        let raw = self.file.try_clone().map_err(osr)?.take(e.csize);
        let inner: Box<dyn Read> = match e.method {
            0 => Box::new(raw),
            8 => Box::new(ZMap(
                flate2::read::DeflateDecoder::new(BufReader::new(raw)),
                true,
            )),
            12 => Box::new(ZMap(
                bzip2::read::MultiBzDecoder::new(BufReader::new(raw)),
                false,
            )),
            m => {
                return Err(pyexc(
                    "NotImplementedError",
                    match zip_method_name(m) {
                        Some(d) if m != 14 => format!("compression type {m} ({d})"),
                        Some(_) => "compression type 14 (lzma)".to_string(),
                        None => format!("compression type {m}"),
                    },
                ))
            }
        };
        Ok(ZReader {
            inner,
            left: e.fsize,
            crc: flate2::Crc::new(),
            expected: e.crc,
            name: e.name.clone(),
            done: false,
        })
    }
}

fn unpack_zip(bundle: &Path, sink: &mut Sink<'_>, max_members: u64) -> Res<Vec<String>> {
    let mut zf = zip_open(bundle)?;
    let infos: Vec<usize> = (0..zf.entries.len())
        .filter(|&i| !zf.entries[i].is_dir())
        .collect();
    if infos.len() as u64 > max_members {
        return be(format!("bundle has more than {max_members} files"));
    }
    let mut names = Vec::new();
    for i in infos {
        let (name, attr) = (zf.entries[i].name.clone(), zf.entries[i].attr);
        if (attr >> 16) & 0o170000 == 0o120000 {
            return be(format!("symlink in bundle: {}", rs(&name)));
        }
        let rel = safe_name(&name)?;
        let mut member = zf.open(i)?;
        sink.copy(
            |src: &mut ZReader, n| read_up_to(src, n).map_err(|e| decode_err(&e, Codec::Plain)),
            &mut member,
            &rel,
        )?;
        names.push(rel);
    }
    Ok(names)
}

// ── tar (an imitation of CPython's tarfile reader) ─────────────────────────────

const BLOCK: usize = 512;

/// tarfile.TarError / raw exceptions while reading headers.
enum TarFail {
    /// `tarfile.ReadError(msg)`
    Read(String),
    /// Any other Python exception, already formatted.
    Other(BundleError),
}

/// tarfile.HeaderError subclasses.
enum Hdr {
    Empty,
    Truncated,
    Eof,
    Invalid(String),
    Subsequent(String),
    Fail(TarFail),
}

impl Hdr {
    fn text(&self) -> String {
        match self {
            Hdr::Empty => "empty header".into(),
            Hdr::Truncated => "truncated header".into(),
            Hdr::Eof => "end of file header".into(),
            Hdr::Invalid(m) | Hdr::Subsequent(m) => m.clone(),
            Hdr::Fail(_) => String::new(),
        }
    }
}

struct TarInfo {
    name: String,
    typ: u8,
    size: i64,
    offset: u64,
    offset_data: u64,
}

impl TarInfo {
    fn is_reg(&self) -> bool {
        matches!(self.typ, b'0' | 0 | b'7' | b'S')
    }
    fn is_dir(&self) -> bool {
        self.typ == b'5'
    }
    fn supported(&self) -> bool {
        matches!(
            self.typ,
            b'0' | 0 | b'1' | b'2' | b'5' | b'6' | b'7' | b'3' | b'4' | b'L' | b'K' | b'S'
        )
    }
}

/// CPython `int(s, 8)` for the ASCII text of a tar numeric field.
fn int_base8(s: &str) -> Option<i64> {
    let t = py_strip(s);
    if t.is_empty() {
        return Some(0);
    }
    let (neg, rest) = match t.as_bytes()[0] {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let rest = rest
        .strip_prefix("0o")
        .or_else(|| rest.strip_prefix("0O"))
        .unwrap_or(rest);
    if rest.is_empty() || rest.starts_with('_') || rest.ends_with('_') || rest.contains("__") {
        return None;
    }
    let mut n: i64 = 0;
    for c in rest.chars() {
        if c == '_' {
            continue;
        }
        let d = i64::from(c.to_digit(8)?);
        n = n.checked_mul(8)?.checked_add(d)?;
    }
    Some(if neg { -n } else { n })
}

/// tarfile `nti`.
fn nti(s: &[u8]) -> Result<i64, Hdr> {
    if s[0] == 0o200 || s[0] == 0o377 {
        let mut n: i128 = 0;
        for &b in &s[1..] {
            n = (n << 8) + i128::from(b);
        }
        if s[0] == 0o377 {
            n -= 256i128.pow((s.len() - 1) as u32);
        }
        return Ok(i64::try_from(n).unwrap_or(i64::MAX));
    }
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    let txt = &s[..end];
    if !txt.is_ascii() {
        return Err(Hdr::Invalid("invalid header".into()));
    }
    int_base8(std::str::from_utf8(txt).unwrap_or(""))
        .ok_or_else(|| Hdr::Invalid("invalid header".into()))
}

/// tarfile `nts` (null-terminated; utf-8 with surrogateescape approximated by lossy).
fn nts(s: &[u8]) -> String {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn block_of(count: i64) -> Result<u64, Hdr> {
    if count < 0 {
        return Err(Hdr::Invalid("invalid offset".into()));
    }
    let c = count as u64;
    Ok(c.div_ceil(BLOCK as u64) * BLOCK as u64)
}

struct TarStream {
    r: Box<dyn Read>,
    codec: Codec,
    pos: u64,
    /// `TarFile.offset`
    offset: u64,
    /// `TarFile.pax_headers` (global)
    pax: Vec<(String, String)>,
}

impl TarStream {
    fn read(&mut self, n: usize) -> Result<Vec<u8>, TarFail> {
        match read_up_to(&mut *self.r, n) {
            Ok(b) => {
                self.pos += b.len() as u64;
                Ok(b)
            }
            Err(e) => Err(TarFail::Other(decode_err(&e, self.codec))),
        }
    }

    /// `fileobj.seek(target - 1); fileobj.read(1)` (forward only): false at end of input.
    fn reach(&mut self, target: u64) -> Result<bool, TarFail> {
        if target == 0 || self.pos >= target {
            return Ok(true);
        }
        let mut left = target - 1 - self.pos.min(target - 1);
        while left > 0 {
            let got = self.read(left.min(CHUNK as u64) as usize)?;
            if got.is_empty() {
                return Ok(false);
            }
            left -= got.len() as u64;
        }
        Ok(!self.read(1)?.is_empty())
    }

    fn frombuf(&mut self, dircheck: bool) -> Result<TarInfo, Hdr> {
        let buf = self.read(BLOCK).map_err(Hdr::Fail)?;
        if buf.is_empty() {
            return Err(Hdr::Empty);
        }
        if buf.len() != BLOCK {
            return Err(Hdr::Truncated);
        }
        if buf.iter().all(|&b| b == 0) {
            return Err(Hdr::Eof);
        }
        let chksum = nti(&buf[148..156])?;
        let unsigned: i64 = 256
            + buf[..148].iter().map(|&b| i64::from(b)).sum::<i64>()
            + buf[156..].iter().map(|&b| i64::from(b)).sum::<i64>();
        let signed: i64 = 256
            + buf[..148].iter().map(|&b| i64::from(b as i8)).sum::<i64>()
            + buf[156..].iter().map(|&b| i64::from(b as i8)).sum::<i64>();
        if chksum != unsigned && chksum != signed {
            return Err(Hdr::Invalid("bad checksum".into()));
        }
        let mut name = nts(&buf[0..100]);
        nti(&buf[100..108])?;
        nti(&buf[108..116])?;
        nti(&buf[116..124])?;
        let size = nti(&buf[124..136])?;
        nti(&buf[136..148])?;
        let mut typ = buf[156];
        nti(&buf[329..337])?;
        nti(&buf[337..345])?;
        let prefix = nts(&buf[345..500]);
        if dircheck && typ == 0 && name.ends_with('/') {
            typ = b'5';
        }
        if typ == b'S' {
            return Err(Hdr::Fail(TarFail::Other(pyexc(
                "NotImplementedError",
                "GNU sparse tar members are not supported",
            ))));
        }
        if typ == b'5' {
            name = name.trim_end_matches('/').to_string();
        }
        if !prefix.is_empty() && !matches!(typ, b'L' | b'K' | b'S') {
            name = format!("{prefix}/{name}");
        }
        Ok(TarInfo {
            name,
            typ,
            size,
            offset: self.pos - BLOCK as u64,
            offset_data: 0,
        })
    }

    fn from_tarfile(&mut self, dircheck: bool) -> Result<TarInfo, Hdr> {
        let info = self.frombuf(dircheck)?;
        self.proc_member(info)
    }

    fn proc_member(&mut self, info: TarInfo) -> Result<TarInfo, Hdr> {
        match info.typ {
            b'L' | b'K' => self.proc_gnulong(info),
            b'x' | b'g' | b'X' => self.proc_pax(info),
            _ => self.proc_builtin(info),
        }
    }

    fn apply_pax(info: &mut TarInfo, pax: &[(String, String)]) {
        for (k, v) in pax {
            match k.as_str() {
                "path" => info.name = v.trim_end_matches('/').to_string(),
                "size" => info.size = int_prefix(v).unwrap_or(0),
                _ => {}
            }
        }
    }

    fn proc_builtin(&mut self, mut info: TarInfo) -> Result<TarInfo, Hdr> {
        info.offset_data = self.pos;
        let mut offset = info.offset_data;
        if info.is_reg() || !info.supported() {
            offset += block_of(info.size)?;
        }
        self.offset = offset;
        let global = self.pax.clone();
        Self::apply_pax(&mut info, &global);
        if info.is_dir() {
            info.name = info.name.trim_end_matches('/').to_string();
        }
        Ok(info)
    }

    fn next_after_ext(&mut self) -> Result<TarInfo, Hdr> {
        self.from_tarfile(false).map_err(|e| match e {
            Hdr::Fail(f) => Hdr::Fail(f),
            other => Hdr::Subsequent(other.text()),
        })
    }

    fn proc_gnulong(&mut self, info: TarInfo) -> Result<TarInfo, Hdr> {
        let n = block_of(info.size)? as usize;
        let buf = self.read(n).map_err(Hdr::Fail)?;
        let mut next = self.next_after_ext()?;
        next.offset = info.offset;
        if info.typ == b'L' {
            next.name = nts(&buf);
        }
        if next.is_dir() {
            if let Some(s) = next.name.strip_suffix('/') {
                next.name = s.to_string();
            }
        }
        Ok(next)
    }

    fn proc_pax(&mut self, info: TarInfo) -> Result<TarInfo, Hdr> {
        let n = block_of(info.size)? as usize;
        let buf = self.read(n).map_err(Hdr::Fail)?;
        let invalid = || Hdr::Invalid("invalid header".into());
        let mut records: Vec<(String, String)> = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() && buf[pos] != 0 {
            let digits = buf[pos..].iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 || digits > 20 || buf.get(pos + digits) != Some(&b' ') {
                return Err(invalid());
            }
            let length: usize = std::str::from_utf8(&buf[pos..pos + digits])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(invalid)?;
            if length < 5 || pos + length > buf.len() {
                return Err(invalid());
            }
            let end = pos + length - 1;
            let kv = &buf[pos + digits + 1..end];
            let eq = kv.iter().position(|&b| b == b'=').ok_or_else(invalid)?;
            if eq == 0 || buf[end] != b'\n' {
                return Err(invalid());
            }
            records.push((
                String::from_utf8_lossy(&kv[..eq]).into_owned(),
                String::from_utf8_lossy(&kv[eq + 1..]).into_owned(),
            ));
            pos += length;
        }
        let global = info.typ == b'g';
        let mut merged = self.pax.clone();
        for (k, v) in records {
            match merged.iter_mut().find(|(mk, _)| *mk == k) {
                Some(slot) => slot.1 = v,
                None => merged.push((k, v)),
            }
        }
        if global {
            self.pax = merged.clone();
        }
        let mut next = self.next_after_ext()?;
        if !global {
            Self::apply_pax(&mut next, &merged);
            next.offset = info.offset;
            if merged.iter().any(|(k, _)| k == "size") {
                let mut offset = next.offset_data;
                if next.is_reg() || !next.supported() {
                    offset += block_of(next.size)?;
                }
                self.offset = offset;
            }
        }
        Ok(next)
    }

    /// `TarFile.next()`; `first` is the call made by `tarfile.open`.
    fn next_member(&mut self, first: bool) -> Result<Option<TarInfo>, TarFail> {
        if !first && self.offset != self.pos {
            if self.offset == 0 {
                return Ok(None);
            }
            if !self.reach(self.offset)? {
                return Err(TarFail::Read("unexpected end of data".into()));
            }
        }
        let at_start = self.offset == 0;
        match self.from_tarfile(true) {
            Ok(t) => Ok(Some(t)),
            Err(Hdr::Eof) => Ok(None),
            Err(Hdr::Invalid(m)) => {
                if at_start {
                    Err(TarFail::Read(m))
                } else {
                    Ok(None)
                }
            }
            Err(Hdr::Empty) => {
                if at_start {
                    Err(TarFail::Read("empty file".into()))
                } else {
                    Ok(None)
                }
            }
            Err(Hdr::Truncated) => {
                if at_start {
                    Err(TarFail::Read("truncated header".into()))
                } else {
                    Ok(None)
                }
            }
            Err(Hdr::Subsequent(m)) => Err(TarFail::Read(m)),
            Err(Hdr::Fail(f)) => Err(f),
        }
    }
}

/// `int(value)` for a pax numeric value, or None (Python falls back to 0).
fn int_prefix(v: &str) -> Option<i64> {
    crate::pyval::int_from_str(v).and_then(|n| i64::try_from(n).ok())
}

fn tar_fail(f: TarFail) -> BundleError {
    match f {
        TarFail::Read(m) => pyexc("ReadError", m),
        TarFail::Other(e) => e,
    }
}

/// `tarfile.open(bundle, "r:*")`: plain, then gzip, then bzip2; a failed header read is
/// a `ReadError` (-> "not a .tar, .tar.gz or .zip bundle").
fn open_tar(bundle: &Path) -> Res<(TarStream, Option<TarInfo>)> {
    let mut magic = [0u8; 3];
    let n = {
        let mut f = File::open(bundle).map_err(|e| os_error(&e, bundle))?;
        let b = read_up_to(&mut f, 3).map_err(|e| os_error(&e, bundle))?;
        magic[..b.len()].copy_from_slice(&b);
        b.len()
    };
    for codec in [Codec::Plain, Codec::Gzip, Codec::Bzip2] {
        let applicable = match codec {
            Codec::Plain => true,
            Codec::Gzip => n >= 2 && magic[..2] == [0x1f, 0x8b],
            Codec::Bzip2 => n >= 3 && &magic == b"BZh",
        };
        if !applicable {
            continue;
        }
        let file = File::open(bundle).map_err(|e| os_error(&e, bundle))?;
        let r: Box<dyn Read> = match codec {
            Codec::Plain => Box::new(BufReader::new(file)),
            Codec::Gzip => Box::new(GzReader::new(BufReader::new(file))),
            Codec::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(BufReader::new(file))),
        };
        let mut st = TarStream {
            r,
            codec,
            pos: 0,
            offset: 0,
            pax: Vec::new(),
        };
        match st.next_member(true) {
            Ok(first) => return Ok((st, first)),
            Err(TarFail::Read(_)) => {}
            Err(TarFail::Other(e)) => {
                // gzip: only EOFError escapes `tarfile.open`; everything else is a ReadError
                if (e.0.starts_with("EOFError") && codec == Codec::Gzip)
                    || e.0.starts_with("NotImplementedError")
                {
                    return Err(e);
                }
            }
        }
    }
    be("not a .tar, .tar.gz or .zip bundle")
}

fn unpack_tar(bundle: &Path, sink: &mut Sink<'_>, max_members: u64) -> Res<Vec<String>> {
    let (mut st, mut member) = open_tar(bundle)?;
    let mut names = Vec::new();
    let mut count = 0u64;
    let mut first = true;
    loop {
        let info = if first {
            first = false;
            member.take()
        } else {
            st.next_member(false).map_err(tar_fail)?
        };
        let Some(info) = info else { break };
        if info.is_dir() {
            continue;
        }
        count += 1;
        if count > max_members {
            return be(format!("bundle has more than {max_members} files"));
        }
        if !info.is_reg() {
            return be(format!(
                "bundle member is not a regular file: {}",
                rs(&info.name)
            ));
        }
        let rel = safe_name(&info.name)?;
        let mut remaining = u64::try_from(info.size).unwrap_or(0);
        sink.copy(
            |s: &mut TarStream, n| {
                let want = remaining.min(n as u64) as usize;
                if want == 0 {
                    return Ok(Vec::new());
                }
                let buf = s.read(want).map_err(tar_fail)?;
                if buf.len() < want {
                    return Err(pyexc("ReadError", "unexpected end of data"));
                }
                remaining -= want as u64;
                Ok(buf)
            },
            &mut st,
            &rel,
        )?;
        names.push(rel);
    }
    Ok(names)
}

// ── verify ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    /// The signed manifest (key order preserved).
    pub manifest: Value,
    pub manifest_sha256: String,
    /// The signing key's label (`name (SHA256:fingerprint)`).
    pub signed_by: String,
    pub version: String,
    pub generated_at: Option<DateTime<Utc>>,
    /// `source -> absolute paths`, in manifest order.
    pub files: Vec<(String, Vec<PathBuf>)>,
}

/// `sha256_file`: (hex digest, size).
pub fn sha256_file(path: &Path) -> io::Result<(String, u64)> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(h.finalize()), size))
}

fn py_bytes_strip(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !ws(c)).map_or(start, |i| i + 1);
    &b[start..end]
}

fn read_signature(path: &Path) -> Res<Vec<u8>> {
    let raw = std::fs::read(path).map_err(|e| os_error(&e, path))?;
    if raw.len() == 64 {
        return Ok(raw);
    }
    let Some(sig) = b64decode_strict(py_bytes_strip(&raw)) else {
        return be("manifest.json.sig is neither a raw nor a base64 Ed25519 signature");
    };
    if sig.len() != 64 {
        return be("manifest.json.sig is not a 64-byte Ed25519 signature");
    }
    Ok(sig)
}

pub fn verify_signature<'k>(
    manifest_bytes: &[u8],
    signature: &[u8],
    keys: &'k [TrustedKey],
) -> Res<&'k TrustedKey> {
    if keys.is_empty() {
        return be("no trusted feed signing keys are configured (POSTURE_FEED_TRUSTED_KEYS); \
                   refusing to import an unverifiable bundle");
    }
    if let Ok(sig) = Signature::from_slice(signature) {
        for k in keys {
            if let Ok(vk) = VerifyingKey::from_bytes(&k.key) {
                if vk.verify(manifest_bytes, &sig).is_ok() {
                    return Ok(k);
                }
            }
        }
    }
    be(format!(
        "bundle signature does not verify against any trusted key ({})",
        keys.iter().map(TrustedKey::label).collect::<Vec<_>>().join(", ")
    ))
}

fn version_ok(v: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^[A-Za-z0-9][A-Za-z0-9._:+\-]{0,63}$").is_match(dollar_strip(v))
}

fn sha256_ok(v: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^[0-9a-f]{64}$").is_match(dollar_strip(v))
}

/// Check the signature, then every listed file; refuse unlisted extras.
pub fn verify_bundle(root: &Path, names: &[String], keys: &[TrustedKey]) -> Res<VerifiedBundle> {
    let present: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if !present.contains(MANIFEST) || !present.contains(SIGNATURE) {
        return be("bundle must contain manifest.json and manifest.json.sig at its root");
    }
    let manifest_path = root.join(MANIFEST);
    let meta = std::fs::metadata(&manifest_path).map_err(|e| os_error(&e, &manifest_path))?;
    if meta.len() > MAX_MANIFEST_BYTES {
        return be("manifest.json is too large");
    }
    let manifest_bytes = std::fs::read(&manifest_path).map_err(|e| os_error(&e, &manifest_path))?;
    let signer = verify_signature(&manifest_bytes, &read_signature(&root.join(SIGNATURE))?, keys)?;

    // Only now, with the manifest proven authentic, is its content trusted.
    let Ok(manifest) = loads(&manifest_bytes) else {
        return be("manifest.json is not valid JSON");
    };
    let Value::Object(top) = &manifest else {
        return be(format!("manifest format must be {}", rs(FORMAT)));
    };
    if top.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return be(format!("manifest format must be {}", rs(FORMAT)));
    }
    let fv = top.get("format_version");
    let is_one = match fv {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() == Some(1.0) && n.to_string().parse::<f64>().is_ok(),
        _ => false,
    };
    if !is_one {
        return be(format!(
            "unsupported bundle format_version {} (this release reads {FORMAT_VERSION})",
            py_repr(fv.unwrap_or(&Value::Null))
        ));
    }
    let version = str_or_empty(top.get("version"));
    if !version_ok(&version) {
        return be("manifest version must be 1-64 chars of [A-Za-z0-9._:+-]");
    }
    let generated_at = parse_time(top.get("generated_at"))?;
    let sources = match top.get("sources") {
        Some(Value::Array(a)) if !a.is_empty() => a,
        _ => return be("manifest lists no sources"),
    };

    let mut listed: HashSet<String> = HashSet::new();
    let mut files: Vec<(String, Vec<PathBuf>)> = Vec::new();
    let empty = Map::new();
    for src in sources {
        let src_map: &Map<String, Value> = if truthy(src) { as_dict(src)? } else { &empty };
        let name_v = src_map.get("name");
        let name = match name_v.and_then(Value::as_str) {
            Some(n) if SOURCES.contains(&n) => n,
            _ => {
                return be(format!(
                    "unknown source {} (expected one of {})",
                    py_repr(name_v.unwrap_or(&Value::Null)),
                    SOURCES.join(", ")
                ))
            }
        };
        if files.iter().any(|(n, _)| n == name) {
            return be(format!("source {} listed twice", rs(name)));
        }
        let entries = match src_map.get("files") {
            Some(Value::Array(a)) if !a.is_empty() => a,
            _ => return be(format!("source {} lists no files", rs(name))),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let em: &Map<String, Value> = if truthy(entry) { as_dict(entry)? } else { &empty };
            let rel = safe_name(&str_or_empty(em.get("path")))?;
            let want = str_or_empty(em.get("sha256")).to_lowercase();
            if !sha256_ok(&want) {
                return be(format!("{rel}: manifest sha256 is missing or malformed"));
            }
            if rel == MANIFEST || rel == SIGNATURE || listed.contains(&rel) {
                return be(format!("{rel}: listed twice or shadows the manifest"));
            }
            if !present.contains(rel.as_str()) {
                return be(format!("{rel}: listed in the manifest but missing from the bundle"));
            }
            let path = root.join(&rel);
            let (got, size) = sha256_file(&path).map_err(|e| os_error(&e, &path))?;
            if got != want {
                return be(format!(
                    "{rel}: sha256 mismatch (manifest {}\u{2026}, file {}\u{2026}) \u{2014} \
                     the bundle was altered after signing",
                    cl(&want, 12),
                    cl(&got, 12)
                ));
            }
            if let Some(sz) = em.get("size") {
                if py_int_checked(sz)? != i128::from(size) {
                    return be(format!(
                        "{rel}: size mismatch (manifest {}, file {size})",
                        py_str(sz)
                    ));
                }
            }
            listed.insert(rel);
            paths.push(path);
        }
        files.push((name.to_string(), paths));
    }
    let extra: Vec<&str> = present
        .iter()
        .copied()
        .filter(|n| !listed.contains(*n) && *n != MANIFEST && *n != SIGNATURE)
        .collect();
    if !extra.is_empty() {
        return be(format!(
            "bundle contains files the manifest does not sign: {}",
            extra.iter().take(5).copied().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(VerifiedBundle {
        manifest_sha256: hex::encode(Sha256::digest(&manifest_bytes)),
        signed_by: signer.label(),
        version,
        generated_at,
        files,
        manifest,
    })
}

// ── an expat-style push XML parser (refuses DOCTYPE/entity declarations) ───────

mod xmlp {
    pub trait Handler {
        fn start(&mut self, name: &str, attrs: &[(String, String)]);
        fn end(&mut self, name: &str);
        fn chars(&mut self, data: &str);
    }

    /// Why parsing stopped.
    pub enum Fail {
        /// `xml.parsers.expat.ExpatError` text: `"<message>: line L, column C"`.
        Expat(String),
        /// A DOCTYPE (or entity declaration) was seen.
        Deny,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase {
        Prolog,
        Content,
        Epilog,
    }

    struct Open {
        raw: Vec<u8>,
        out: String,
        ns_mark: usize,
    }

    enum Scan<T> {
        Done(T),
        More,
    }

    pub struct Parser {
        buf: Vec<u8>,
        off: usize,
        line: u64,
        col: u64,
        prev_cr: bool,
        phase: Phase,
        stack: Vec<Open>,
        ns: Vec<(String, String)>,
        at_start: bool,
        latin1: bool,
        ascii: bool,
        latin1_done: bool,
        pending_bom_check: bool,
    }

    const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

    fn is_ws(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\r' | b'\n')
    }

    fn name_start(c: char) -> bool {
        c.is_ascii_alphabetic()
            || c == '_'
            || c == ':'
            || (!c.is_ascii() && c.is_alphabetic())
            || (('\u{c0}'..='\u{2ff}').contains(&c) && c != '\u{d7}' && c != '\u{f7}')
    }

    fn name_char(c: char) -> bool {
        name_start(c)
            || c.is_ascii_digit()
            || c == '-'
            || c == '.'
            || c == '\u{b7}'
            || ('\u{300}'..='\u{36f}').contains(&c)
            || ('\u{203f}'..='\u{2040}').contains(&c)
            || (!c.is_ascii() && c.is_alphanumeric())
    }

    fn xml_char(c: char) -> bool {
        matches!(c, '\t' | '\n' | '\r')
            || ('\u{20}'..='\u{d7ff}').contains(&c)
            || ('\u{e000}'..='\u{fffd}').contains(&c)
            || c >= '\u{10000}'
    }

    enum Ch {
        Ok(char, usize),
        More,
        Bad,
    }

    impl Parser {
        pub fn new() -> Self {
            Parser {
                buf: Vec::new(),
                off: 0,
                line: 1,
                col: 0,
                prev_cr: false,
                phase: Phase::Prolog,
                stack: Vec::new(),
                ns: Vec::new(),
                at_start: true,
                latin1: false,
                ascii: false,
                latin1_done: false,
                pending_bom_check: true,
            }
        }

        // ── positions ──
        fn pos_of(&self, idx: usize) -> (u64, u64) {
            let (mut line, mut col, mut cr) = (self.line, self.col, self.prev_cr);
            let end = idx.min(self.buf.len());
            let mut i = self.off;
            while i < end {
                let b = self.buf[i];
                match b {
                    b'\n' => {
                        if !cr {
                            line += 1;
                        }
                        col = 0;
                        cr = false;
                    }
                    b'\r' => {
                        line += 1;
                        col = 0;
                        cr = true;
                    }
                    0x80..=0xBF => {
                        cr = false;
                    }
                    _ => {
                        col += 1;
                        cr = false;
                    }
                }
                i += 1;
            }
            (line, col)
        }

        fn fail(&self, msg: &str, idx: usize) -> Fail {
            let (l, c) = self.pos_of(idx);
            Fail::Expat(format!("{msg}: line {l}, column {c}"))
        }

        fn invalid(&self, idx: usize) -> Fail {
            self.fail("not well-formed (invalid token)", idx)
        }

        /// Consume `n` bytes, moving the position.
        fn advance(&mut self, n: usize) {
            let (l, c) = self.pos_of(self.off + n);
            let cr = n > 0 && self.buf[self.off + n - 1] == b'\r'
                || (n == 0 && self.prev_cr);
            self.line = l;
            self.col = c;
            self.prev_cr = cr;
            self.off += n;
        }

        fn ch_at(&self, i: usize) -> Ch {
            let b = self.buf[i];
            if b < 0x80 {
                return Ch::Ok(b as char, 1);
            }
            if self.ascii {
                return Ch::Bad;
            }
            let need = match b {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return Ch::Bad,
            };
            let avail = (self.buf.len() - i).min(need);
            match std::str::from_utf8(&self.buf[i..i + avail]) {
                Ok(s) => Ch::Ok(s.chars().next().unwrap_or('\u{fffd}'), need),
                Err(e) if e.error_len().is_none() && avail < need => Ch::More,
                Err(_) => Ch::Bad,
            }
        }

        fn starts(&self, i: usize, lit: &[u8]) -> Option<bool> {
            let rest = &self.buf[i.min(self.buf.len())..];
            if rest.len() >= lit.len() {
                Some(&rest[..lit.len()] == lit)
            } else if lit.starts_with(rest) {
                None
            } else {
                Some(false)
            }
        }

        // ── driver ──
        pub fn parse(&mut self, data: &[u8], fin: bool, h: &mut dyn Handler) -> Result<(), Fail> {
            if self.off > 0 {
                self.buf.drain(..self.off);
                // positions were already advanced; the buffer start is the new `off`
                self.off = 0;
            }
            if self.latin1_done {
                self.buf
                    .extend(data.iter().flat_map(|&b| (b as char).to_string().into_bytes()));
            } else {
                self.buf.extend_from_slice(data);
            }
            if self.pending_bom_check && self.buf.len() >= 3 {
                if self.buf.starts_with(b"\xef\xbb\xbf") {
                    self.buf.drain(..3);
                }
                self.pending_bom_check = false;
            } else if self.pending_bom_check && fin {
                self.pending_bom_check = false;
            }
            if self.pending_bom_check && !fin {
                return Ok(());
            }
            loop {
                match self.step(fin, h)? {
                    true => continue,
                    false => return Ok(()),
                }
            }
        }

        /// One token. Ok(true) = progress, Ok(false) = need more data / finished.
        fn step(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            if self.off >= self.buf.len() {
                if fin && self.phase != Phase::Epilog {
                    return Err(self.fail("no element found", self.off));
                }
                return Ok(false);
            }
            let b = self.buf[self.off];
            match self.phase {
                Phase::Prolog | Phase::Epilog => {
                    if is_ws(b) {
                        let n = self.buf[self.off..].iter().take_while(|&&c| is_ws(c)).count();
                        self.advance(n);
                        self.at_start = false;
                        return Ok(true);
                    }
                    if b == b'<' {
                        return self.markup(fin, h);
                    }
                    let junk = if self.phase == Phase::Epilog {
                        "junk after document element"
                    } else {
                        "syntax error"
                    };
                    match self.ch_at(self.off) {
                        Ch::Bad => Err(self.invalid(self.off)),
                        Ch::More if !fin => Ok(false),
                        Ch::More => Err(self.fail("partial character", self.off)),
                        Ch::Ok(c, _) if !xml_char(c) => Err(self.invalid(self.off)),
                        Ch::Ok(..) => Err(self.fail(junk, self.off)),
                    }
                }
                Phase::Content => match b {
                    b'<' => self.markup(fin, h),
                    b'&' => self.reference(fin, h),
                    _ => self.text(fin, h),
                },
            }
        }

        fn unclosed(&self, fin: bool) -> Result<bool, Fail> {
            if fin {
                Err(self.fail("unclosed token", self.off))
            } else {
                Ok(false)
            }
        }

        /// A token starting with `<`.
        fn markup(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            let i = self.off;
            let Some(&n1) = self.buf.get(i + 1) else {
                return self.unclosed(fin);
            };
            match n1 {
                b'?' => self.pi(fin),
                b'!' => {
                    match self.starts(i, b"<!--") {
                        Some(true) => return self.comment(fin),
                        None => return self.unclosed(fin),
                        Some(false) => {}
                    }
                    if self.phase == Phase::Content {
                        match self.starts(i, b"<![CDATA[") {
                            Some(true) => return self.cdata(fin, h),
                            None => return self.unclosed(fin),
                            Some(false) => {}
                        }
                        return Err(self.invalid(i + 2));
                    }
                    match self.starts(i, b"<!DOCTYPE") {
                        Some(true) if self.phase == Phase::Prolog => Err(Fail::Deny),
                        None => self.unclosed(fin),
                        _ => {
                            if self.phase == Phase::Epilog {
                                Err(self.fail("junk after document element", i))
                            } else {
                                Err(self.invalid(i + 2))
                            }
                        }
                    }
                }
                b'/' => match self.phase {
                    Phase::Content => self.end_tag(fin, h),
                    Phase::Prolog => Err(self.fail("syntax error", i)),
                    Phase::Epilog => Err(self.fail("junk after document element", i)),
                },
                _ => {
                    if self.phase == Phase::Epilog {
                        return Err(self.fail("junk after document element", i));
                    }
                    self.start_tag(fin, h)
                }
            }
        }

        /// Scan an XML name at `i`: Done(end) / More; errors at the offending char.
        fn name_at(&self, i: usize, fin: bool) -> Result<Scan<usize>, Fail> {
            let mut j = i;
            let mut first = true;
            loop {
                if j >= self.buf.len() {
                    return Ok(if fin && !first {
                        Scan::Done(j)
                    } else {
                        Scan::More
                    });
                }
                match self.ch_at(j) {
                    Ch::Bad => return Err(self.invalid(j)),
                    Ch::More => {
                        return if fin {
                            Err(self.fail("partial character", j))
                        } else {
                            Ok(Scan::More)
                        }
                    }
                    Ch::Ok(c, n) => {
                        let ok = if first { name_start(c) } else { name_char(c) };
                        if !ok {
                            if first {
                                return Err(self.invalid(j));
                            }
                            return Ok(Scan::Done(j));
                        }
                        first = false;
                        j += n;
                    }
                }
            }
        }

        fn pi(&mut self, fin: bool) -> Result<bool, Fail> {
            let i = self.off;
            let target_end = match self.name_at(i + 2, fin)? {
                Scan::More => return self.unclosed(fin),
                Scan::Done(e) => e,
            };
            let Some(close) = self.buf[target_end..]
                .windows(2)
                .position(|w| w == b"?>")
                .map(|p| target_end + p)
            else {
                return self.unclosed(fin);
            };
            if target_end < close && !is_ws(self.buf[target_end]) {
                return Err(self.invalid(target_end));
            }
            let target = String::from_utf8_lossy(&self.buf[i + 2..target_end]).into_owned();
            let body = &self.buf[target_end..close];
            if let Err(e) = std::str::from_utf8(body) {
                return Err(self.invalid(target_end + e.valid_up_to()));
            }
            let total = close + 2 - i;
            if target.eq_ignore_ascii_case("xml") {
                if target != "xml" {
                    return Err(self.invalid(i + 2));
                }
                if !self.at_start {
                    return Err(self.fail("XML or text declaration not at start of entity", i));
                }
                let body = String::from_utf8_lossy(body).into_owned();
                self.xml_decl(&body, i)?;
                self.advance(total);
                self.at_start = false;
                if self.latin1 && !self.latin1_done {
                    let tail: Vec<u8> = self.buf[self.off..]
                        .iter()
                        .flat_map(|&b| (b as char).to_string().into_bytes())
                        .collect();
                    self.buf.truncate(self.off);
                    self.buf.extend(tail);
                    self.latin1_done = true;
                }
                return Ok(true);
            }
            self.advance(total);
            self.at_start = false;
            Ok(true)
        }

        fn xml_decl(&mut self, body: &str, at: usize) -> Result<(), Fail> {
            let bad = |p: &Parser| p.fail("XML declaration not well-formed", at);
            let mut rest = body;
            let mut seen_version = false;
            let mut order = 0;
            while !rest.trim_start_matches([' ', '\t', '\r', '\n']).is_empty() {
                let t = rest.trim_start_matches([' ', '\t', '\r', '\n']);
                if t.len() == rest.len() {
                    return Err(bad(self));
                }
                let Some((key, after)) = t.split_once('=') else {
                    return Err(bad(self));
                };
                let key = key.trim_end_matches([' ', '\t', '\r', '\n']);
                let after = after.trim_start_matches([' ', '\t', '\r', '\n']);
                let q = after.chars().next().filter(|c| *c == '"' || *c == '\'');
                let Some(q) = q else { return Err(bad(self)) };
                let Some(end) = after[1..].find(q) else {
                    return Err(bad(self));
                };
                let val = &after[1..1 + end];
                rest = &after[end + 2..];
                match (key, order) {
                    ("version", 0) => {
                        if !val.starts_with("1.") || val.len() < 3 || !val[2..].bytes().all(|b| b.is_ascii_digit()) {
                            return Err(bad(self));
                        }
                        seen_version = true;
                        order = 1;
                    }
                    ("encoding", 1) => {
                        order = 2;
                        match val.to_ascii_lowercase().as_str() {
                            "utf-8" | "utf8" => {}
                            "us-ascii" | "ascii" => self.ascii = true,
                            "iso-8859-1" | "latin1" | "latin-1" | "iso_8859-1" => {
                                self.latin1 = true;
                            }
                            "utf-16" | "utf-16le" | "utf-16be" | "ucs-2" | "iso-10646-ucs-2" => {
                                return Err(self.fail(
                                    "encoding specified in XML declaration is incorrect",
                                    at,
                                ))
                            }
                            _ => return Err(self.fail("unknown encoding", at)),
                        }
                    }
                    ("standalone", 1 | 2) => {
                        order = 3;
                        if val != "yes" && val != "no" {
                            return Err(bad(self));
                        }
                    }
                    _ => return Err(bad(self)),
                }
            }
            if !seen_version {
                return Err(bad(self));
            }
            Ok(())
        }

        fn comment(&mut self, fin: bool) -> Result<bool, Fail> {
            let i = self.off;
            let j = i + 4;
            let Some(p) = self.buf[j.min(self.buf.len())..]
                .windows(2)
                .position(|w| w == b"--")
                .map(|p| j + p)
            else {
                return self.unclosed(fin);
            };
            match self.buf.get(p + 2) {
                None => self.unclosed(fin),
                Some(b'>') => {
                    if let Err(e) = std::str::from_utf8(&self.buf[i + 4..p]) {
                        return Err(self.invalid(i + 4 + e.valid_up_to()));
                    }
                    self.advance(p + 3 - i);
                    self.at_start = false;
                    Ok(true)
                }
                Some(_) => Err(self.invalid(p + 1)),
            }
        }

        fn cdata(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            let i = self.off;
            let body = i + 9;
            let Some(p) = self.buf[body.min(self.buf.len())..]
                .windows(3)
                .position(|w| w == b"]]>")
                .map(|p| body + p)
            else {
                if fin {
                    return Err(self.fail("unclosed CDATA section", i));
                }
                return Ok(false);
            };
            let text = match std::str::from_utf8(&self.buf[body..p]) {
                Ok(t) => t.to_string(),
                Err(e) => return Err(self.invalid(body + e.valid_up_to())),
            };
            if let Some(bad) = text.chars().position(|c| !xml_char(c)) {
                let _ = bad;
                return Err(self.invalid(body));
            }
            self.advance(p + 3 - i);
            let norm = text.replace("\r\n", "\n").replace('\r', "\n");
            if !norm.is_empty() {
                h.chars(&norm);
            }
            Ok(true)
        }

        fn text(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            let i = self.off;
            let mut j = i;
            while j < self.buf.len() {
                let b = self.buf[j];
                if b == b'<' || b == b'&' {
                    break;
                }
                if b == b']' && self.buf[j..].starts_with(b"]]>") {
                    if j > i {
                        break;
                    }
                    return Err(self.invalid(j + 2));
                }
                if b < 0x80 {
                    if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
                        if j > i {
                            break;
                        }
                        return Err(self.invalid(j));
                    }
                    j += 1;
                    continue;
                }
                match self.ch_at(j) {
                    Ch::Bad => {
                        if j > i {
                            break;
                        }
                        return Err(self.invalid(j));
                    }
                    Ch::More => {
                        if fin {
                            if j > i {
                                break;
                            }
                            return Err(self.fail("partial character", j));
                        }
                        break;
                    }
                    Ch::Ok(c, n) => {
                        if !xml_char(c) {
                            if j > i {
                                break;
                            }
                            return Err(self.invalid(j));
                        }
                        j += n;
                    }
                }
            }
            if j == i {
                return Ok(false);
            }
            // a "]" at the very end may start "]]>": hold it back until more data
            let mut end = j;
            if !fin && j == self.buf.len() {
                let tail = &self.buf[i..j];
                if tail.ends_with(b"]]") {
                    end = j - 2;
                } else if tail.ends_with(b"]") {
                    end = j - 1;
                }
            }
            if end == i {
                return Ok(false);
            }
            let text = String::from_utf8_lossy(&self.buf[i..end]).into_owned();
            let mut norm = String::with_capacity(text.len());
            let mut chars = text.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\r' {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    norm.push('\n');
                } else {
                    norm.push(c);
                }
            }
            self.advance(end - i);
            h.chars(&norm);
            Ok(true)
        }

        /// Parse `&...;` at `i`: Done((replacement, length)) / More.
        fn ref_at(&self, i: usize, fin: bool) -> Result<Scan<(String, usize)>, Fail> {
            let rest = &self.buf[i + 1..];
            if rest.is_empty() {
                return Ok(Scan::More);
            }
            if rest[0] == b'#' {
                let (digits, radix) = if rest.get(1) == Some(&b'x') {
                    (&rest[2.min(rest.len())..], 16)
                } else {
                    (&rest[1..], 10)
                };
                let skip = if radix == 16 { 3 } else { 2 };
                let n = digits
                    .iter()
                    .take_while(|b| (radix == 16 && b.is_ascii_hexdigit()) || b.is_ascii_digit())
                    .count();
                if n == digits.len() {
                    return Ok(Scan::More);
                }
                if digits[n] != b';' || n == 0 {
                    return Err(self.invalid(i + skip + n));
                }
                let text = std::str::from_utf8(&digits[..n]).unwrap_or("0");
                let cp = u32::from_str_radix(text, radix).unwrap_or(u32::MAX);
                return match char::from_u32(cp).filter(|c| xml_char(*c)) {
                    Some(c) => Ok(Scan::Done((c.to_string(), 1 + skip - 1 + n + 1))),
                    None => Err(self.fail("reference to invalid character number", i)),
                };
            }
            match self.name_at(i + 1, fin)? {
                Scan::More => Ok(Scan::More),
                Scan::Done(e) => {
                    if e >= self.buf.len() {
                        return Ok(Scan::More);
                    }
                    if self.buf[e] != b';' {
                        return Err(self.invalid(e));
                    }
                    let name = &self.buf[i + 1..e];
                    let rep = match name {
                        b"lt" => "<",
                        b"gt" => ">",
                        b"amp" => "&",
                        b"apos" => "'",
                        b"quot" => "\"",
                        _ => return Err(self.fail("undefined entity", i)),
                    };
                    Ok(Scan::Done((rep.to_string(), e + 1 - i)))
                }
            }
        }

        fn reference(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            match self.ref_at(self.off, fin)? {
                Scan::More => self.unclosed(fin),
                Scan::Done((rep, len)) => {
                    self.advance(len);
                    h.chars(&rep);
                    Ok(true)
                }
            }
        }

        fn end_tag(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            let i = self.off;
            let name_end = match self.name_at(i + 2, fin)? {
                Scan::More => return self.unclosed(fin),
                Scan::Done(e) => e,
            };
            let mut j = name_end;
            while self.buf.get(j).is_some_and(|&b| is_ws(b)) {
                j += 1;
            }
            match self.buf.get(j) {
                None => return self.unclosed(fin),
                Some(b'>') => {}
                Some(_) => return Err(self.invalid(j)),
            }
            let raw = &self.buf[i + 2..name_end];
            let open = self.stack.last().map(|o| o.raw.clone());
            if open.as_deref() != Some(raw) {
                return Err(self.fail("mismatched tag", i + 2));
            }
            let total = j + 1 - i;
            self.advance(total);
            let o = self.stack.pop().expect("open element");
            h.end(&o.out);
            self.ns.truncate(o.ns_mark);
            if self.stack.is_empty() {
                self.phase = Phase::Epilog;
            }
            Ok(true)
        }

        fn lookup(&self, prefix: &str) -> Option<&str> {
            if prefix == "xml" {
                return Some(XML_NS);
            }
            self.ns
                .iter()
                .rev()
                .find(|(p, _)| p == prefix)
                .map(|(_, u)| u.as_str())
        }

        fn start_tag(&mut self, fin: bool, h: &mut dyn Handler) -> Result<bool, Fail> {
            let i = self.off;
            let name_end = match self.name_at(i + 1, fin)? {
                Scan::More => return self.unclosed(fin),
                Scan::Done(e) => e,
            };
            let mut j = name_end;
            let mut raw_attrs: Vec<(String, String, usize)> = Vec::new();
            let empty;
            loop {
                let ws_start = j;
                while self.buf.get(j).is_some_and(|&b| is_ws(b)) {
                    j += 1;
                }
                let Some(&c) = self.buf.get(j) else {
                    return self.unclosed(fin);
                };
                if c == b'>' {
                    empty = false;
                    j += 1;
                    break;
                }
                if c == b'/' {
                    match self.buf.get(j + 1) {
                        None => return self.unclosed(fin),
                        Some(b'>') => {
                            empty = true;
                            j += 2;
                            break;
                        }
                        Some(_) => return Err(self.invalid(j + 1)),
                    }
                }
                if j == ws_start {
                    return Err(self.invalid(j));
                }
                let an_end = match self.name_at(j, fin)? {
                    Scan::More => return self.unclosed(fin),
                    Scan::Done(e) => e,
                };
                let aname = String::from_utf8_lossy(&self.buf[j..an_end]).into_owned();
                let name_pos = j;
                j = an_end;
                while self.buf.get(j).is_some_and(|&b| is_ws(b)) {
                    j += 1;
                }
                match self.buf.get(j) {
                    None => return self.unclosed(fin),
                    Some(b'=') => j += 1,
                    Some(_) => return Err(self.invalid(j)),
                }
                while self.buf.get(j).is_some_and(|&b| is_ws(b)) {
                    j += 1;
                }
                let q = match self.buf.get(j) {
                    None => return self.unclosed(fin),
                    Some(&q @ (b'"' | b'\'')) => q,
                    Some(_) => return Err(self.invalid(j)),
                };
                j += 1;
                let mut val = String::new();
                loop {
                    let Some(&b) = self.buf.get(j) else {
                        return self.unclosed(fin);
                    };
                    if b == q {
                        j += 1;
                        break;
                    }
                    match b {
                        b'<' => return Err(self.invalid(j)),
                        b'&' => match self.ref_at(j, fin)? {
                            Scan::More => return self.unclosed(fin),
                            Scan::Done((rep, len)) => {
                                val.push_str(&rep);
                                j += len;
                            }
                        },
                        b'\t' | b'\n' => {
                            val.push(' ');
                            j += 1;
                        }
                        b'\r' => {
                            val.push(' ');
                            j += 1;
                            if self.buf.get(j) == Some(&b'\n') {
                                j += 1;
                            }
                        }
                        0..=0x1f => return Err(self.invalid(j)),
                        _ => match self.ch_at(j) {
                            Ch::Bad => return Err(self.invalid(j)),
                            Ch::More => return self.unclosed(fin),
                            Ch::Ok(c, n) => {
                                if !xml_char(c) {
                                    return Err(self.invalid(j));
                                }
                                val.push(c);
                                j += n;
                            }
                        },
                    }
                }
                if raw_attrs.iter().any(|(n, _, _)| *n == aname) {
                    return Err(self.fail("duplicate attribute", name_pos));
                }
                raw_attrs.push((aname, val, name_pos));
                // an attribute must be followed by whitespace, '>' or '/'
                match self.buf.get(j) {
                    None => return self.unclosed(fin),
                    Some(&b) if is_ws(b) || b == b'>' || b == b'/' => {}
                    Some(_) => return Err(self.invalid(j)),
                }
            }
            // ── namespaces ──
            let raw_name = self.buf[i + 1..name_end].to_vec();
            let ns_mark = self.ns.len();
            for (n, v, _) in &raw_attrs {
                if n == "xmlns" {
                    self.ns.push((String::new(), v.clone()));
                } else if let Some(p) = n.strip_prefix("xmlns:") {
                    if v.is_empty() {
                        self.ns.truncate(ns_mark);
                        return Err(self.fail("must not undeclare prefix", i));
                    }
                    self.ns.push((p.to_string(), v.clone()));
                }
            }
            let qname = String::from_utf8_lossy(&raw_name).into_owned();
            let out = match qname.split_once(':') {
                Some((p, l)) => match self.lookup(p) {
                    Some(u) => format!("{u} {l}"),
                    None => {
                        self.ns.truncate(ns_mark);
                        return Err(self.fail("unbound prefix", i));
                    }
                },
                None => match self.lookup("") {
                    Some(u) if !u.is_empty() => format!("{u} {qname}"),
                    _ => qname.clone(),
                },
            };
            let mut attrs: Vec<(String, String)> = Vec::new();
            for (n, v, _) in &raw_attrs {
                if n == "xmlns" || n.starts_with("xmlns:") {
                    continue;
                }
                let key = match n.split_once(':') {
                    Some((p, l)) => match self.lookup(p) {
                        Some(u) => format!("{u} {l}"),
                        None => {
                            self.ns.truncate(ns_mark);
                            return Err(self.fail("unbound prefix", i));
                        }
                    },
                    None => n.clone(),
                };
                if attrs.iter().any(|(k, _)| *k == key) {
                    self.ns.truncate(ns_mark);
                    return Err(self.fail("duplicate attribute", i));
                }
                attrs.push((key, v.clone()));
            }
            self.advance(j - i);
            self.at_start = false;
            self.phase = Phase::Content;
            h.start(&out, &attrs);
            if empty {
                h.end(&out);
                self.ns.truncate(ns_mark);
                if self.stack.is_empty() {
                    self.phase = Phase::Epilog;
                }
            } else {
                self.stack.push(Open {
                    raw: raw_name,
                    out,
                    ns_mark,
                });
            }
            Ok(true)
        }
    }
}

// ── parse (streaming) ─────────────────────────────────────────────────────────

fn path_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Binary stream, transparently decompressing `.gz` / `.bz2`.
fn open_stream(path: &Path) -> Res<(Box<dyn Read>, Codec)> {
    let s = path_name(path).to_lowercase();
    let f = File::open(path).map_err(|e| os_error(&e, path))?;
    if s.ends_with(".gz") {
        Ok((
            Box::new(GzReader::new(BufReader::new(f))),
            Codec::Gzip,
        ))
    } else if s.ends_with(".bz2") {
        Ok((
            Box::new(bzip2::read::MultiBzDecoder::new(BufReader::new(f))),
            Codec::Bzip2,
        ))
    } else {
        Ok((Box::new(BufReader::new(f)), Codec::Plain))
    }
}

fn base_name(path: &Path) -> String {
    let s = path_name(path).to_lowercase();
    for ext in [".gz", ".bz2"] {
        if let Some(b) = s.strip_suffix(ext) {
            return b.to_string();
        }
    }
    s
}

fn cve_of(value: &Value) -> Option<String> {
    cve_str(&str_or_empty(Some(value)))
}

fn cve_str(raw: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let v = py_strip(raw).to_uppercase();
    re(&RE, r"^CVE-\p{Nd}{4}-\p{Nd}{4,}$").is_match(&v).then_some(v)
}

fn bounded_read(r: &mut dyn Read, limit: u64, what: &str, codec: Codec) -> Res<Vec<u8>> {
    let mut data = Vec::new();
    r.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| decode_err(&e, codec))?;
    if data.len() as u64 > limit {
        return be(format!("{what} exceeds {limit} bytes"));
    }
    Ok(data)
}

fn json_of(raw: &[u8], whence: &str) -> Res<Value> {
    loads(raw).map_err(|_| BundleError(format!("{whence}: invalid JSON")))
}

// CVSS ────────────────────────────────────────────────────────────────────────

fn roundup(x: f64) -> f64 {
    let i = (x * 100000.0).round_ties_even() as i64;
    if i % 10000 == 0 {
        i as f64 / 100000.0
    } else {
        (i.div_euclid(10000) + 1) as f64 / 10.0
    }
}

/// `'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'` -> 9.8 (FIRST CVSS 3.1 section 7.1).
pub fn cvss3_base(vector: &str) -> Option<f64> {
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let mut m: Vec<(&str, &str)> = Vec::new();
    for part in vector.split('/').skip(1) {
        m.push(part.split_once(':')?);
    }
    let get = |k: &str| m.iter().rev().find(|(mk, _)| *mk == k).map(|(_, v)| *v);
    let changed = get("S")? == "C";
    let pr = match get("PR")? {
        "N" => 0.85,
        "L" => {
            if changed {
                0.68
            } else {
                0.62
            }
        }
        "H" => {
            if changed {
                0.5
            } else {
                0.27
            }
        }
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        match get(k)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };
    let av = match get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let ui = match get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = (if changed { 1.08 } else { 1.0 }) * (impact + expl);
    Some(roundup(if raw > 10.0 { 10.0 } else { raw }))
}

/// `'5.3/CVSS:3.1/AV:N/...'` or `'7.5'` -> the leading score, if it is one (0-10).
pub fn lead_float(value: &str) -> Option<f64> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let rx = re(&RE, r"^[\s\x1c-\x1f]*(\p{Nd}+(?:\.\p{Nd}+)?)");
    let m = rx.captures(value)?.get(1)?.as_str();
    let v = py_float(m)?;
    (0.0..=10.0).contains(&v).then_some(v)
}

pub fn osv_cvss(adv: &Map<String, Value>) -> Res<Option<f64>> {
    let mut best: Option<f64> = None;
    for s in py_iter(adv.get("severity"), Iterate::For)? {
        let Value::Object(s) = s else { continue };
        let score = str_or_empty(s.get("score"));
        let v = if score.starts_with("CVSS:3") {
            cvss3_base(&score)
        } else {
            let ty = s.get("type").map_or_else(String::new, py_str);
            if ty.to_uppercase().starts_with("CVSS") && !score.contains('/') {
                lead_float(&score)
            } else {
                None
            }
        };
        if let Some(v) = v {
            if best.is_none_or(|b| v > b) {
                best = Some(v);
            }
        }
    }
    Ok(best)
}

// OSV ─────────────────────────────────────────────────────────────────────────

struct Emitter<'a> {
    vid: &'a str,
    cves: &'a [Option<String>],
    sev: Option<String>,
    modified: Option<String>,
    cvss: Option<f64>,
    summary: Option<String>,
    rows: Vec<Row>,
}

impl Emitter<'_> {
    fn emit(
        &mut self,
        eco: &str,
        pkg: &str,
        rtype: &str,
        intro: Option<&str>,
        fixed: Option<String>,
        last: Option<String>,
    ) {
        for c in self.cves {
            let mut r = Row::new();
            r.insert("vuln_id".into(), jstr(self.vid));
            r.insert("cve_id".into(), jopt(c.clone()));
            r.insert("ecosystem".into(), jstr(cl(eco, 64)));
            r.insert("package".into(), jstr(cl(pkg, 255)));
            r.insert("range_type".into(), jstr(cl(rtype, 16)));
            r.insert("introduced".into(), jopt(intro.map(str::to_string)));
            r.insert("fixed".into(), jopt(fixed.clone()));
            r.insert("last_affected".into(), jopt(last.clone()));
            r.insert("severity".into(), jopt(self.sev.clone()));
            r.insert("modified".into(), jopt(self.modified.clone()));
            r.insert("cvss".into(), self.cvss.map_or(Value::Null, json_f64));
            r.insert("summary".into(), jopt(self.summary.clone()));
            self.rows.push(r);
        }
    }
}

/// One advisory -> rows of (cve, ecosystem, package, range).
pub fn osv_rows(adv: &Value) -> Res<Vec<Row>> {
    let obj = match adv {
        Value::Object(m) if m.get("id").is_some_and(truthy) => m,
        _ => return be("OSV record without an id"),
    };
    let vid = cl(&py_str(&obj["id"]), 128);
    let mut cands = vec![Value::String(vid.clone())];
    cands.extend(py_iter(obj.get("aliases"), Iterate::Star)?);
    cands.extend(py_iter(obj.get("upstream"), Iterate::Star)?);
    let mut cve_list: Vec<String> = Vec::new();
    for cand in &cands {
        if let Some(c) = cve_of(cand) {
            if !cve_list.contains(&c) {
                cve_list.push(c);
            }
        }
    }
    let cves: Vec<Option<String>> = if cve_list.is_empty() {
        vec![None]
    } else {
        cve_list.into_iter().map(Some).collect()
    };
    let sev = match obj.get("database_specific") {
        Some(ds) if truthy(ds) => as_dict(ds)?.get("severity").cloned(),
        _ => None,
    };
    let sev = sev.filter(truthy).map(|s| cl(&py_str(&s), 32));
    let modified = Some(cl(&str_or_empty(obj.get("modified")), 40)).filter(|s| !s.is_empty());
    let cvss = osv_cvss(obj)?;
    let summary = {
        let s = py_strip(&str_or_empty(obj.get("summary"))).to_string();
        let first = if s.is_empty() {
            let d = py_strip(&str_or_empty(obj.get("details"))).to_string();
            splitlines(&d).first().map_or_else(String::new, |l| (*l).to_string())
        } else {
            s
        };
        Some(cl(&first, 255)).filter(|s| !s.is_empty())
    };
    let mut em = Emitter {
        vid: &vid,
        cves: &cves,
        sev,
        modified,
        cvss,
        summary,
        rows: Vec::new(),
    };
    for aff in py_iter(obj.get("affected"), Iterate::For)? {
        let aff = as_dict(&aff)?;
        let pkg_v = aff.get("package").cloned().unwrap_or(Value::Null);
        let empty = Map::new();
        let pkg = if truthy(&pkg_v) { as_dict(&pkg_v)? } else { &empty };
        let eco = str_or_empty(pkg.get("ecosystem"));
        let name = str_or_empty(pkg.get("name"));
        if name.is_empty() {
            continue;
        }
        let before = em.rows.len();
        for rg in py_iter(aff.get("ranges"), Iterate::For)? {
            let rg = as_dict(&rg)?;
            let rtype = str_or_empty(rg.get("type"));
            if rtype == "GIT" {
                continue;
            }
            let mut intro: Option<String> = None;
            for ev in py_iter(rg.get("events"), Iterate::For)? {
                if py_contains(&ev, "introduced")? {
                    if let Some(i) = &intro {
                        em.emit(&eco, &name, &rtype, Some(i), None, None);
                    }
                    intro = Some(cl(&py_str(py_getitem(&ev, "introduced")?), 255));
                } else if py_contains(&ev, "fixed")? || py_contains(&ev, "last_affected")? {
                    let evd = as_dict(&ev)?;
                    let fixed = if py_contains(&ev, "fixed")? {
                        Some(cl(&py_str(evd.get("fixed").unwrap_or(&Value::Null)), 255))
                    } else {
                        None
                    };
                    let last = if py_contains(&ev, "last_affected")? {
                        Some(cl(
                            &py_str(evd.get("last_affected").unwrap_or(&Value::Null)),
                            255,
                        ))
                    } else {
                        None
                    };
                    em.emit(&eco, &name, &rtype, intro.as_deref(), fixed, last);
                    intro = None;
                }
            }
            if let Some(i) = &intro {
                em.emit(&eco, &name, &rtype, Some(i), None, None);
            }
        }
        if em.rows.len() == before && aff.get("versions").is_some_and(truthy) {
            em.emit(&eco, &name, "VERSIONS", None, None, None);
        }
        if em.rows.len() > MAX_ROWS_PER_ADVISORY {
            return be(format!(
                "OSV advisory {vid} expands to more than {MAX_ROWS_PER_ADVISORY} rows"
            ));
        }
    }
    Ok(em.rows)
}

fn bump_entries(stats: &mut Stats) {
    let n = stats.get("entries").and_then(Value::as_i64).unwrap_or(0) + 1;
    stats.insert("entries".into(), Value::from(n));
}

enum OsvSrc {
    Init,
    Zip {
        zf: ZipCd,
        next: usize,
    },
    Lines {
        r: BufReader<Box<dyn Read>>,
        codec: Codec,
        n: u64,
    },
    Docs(std::vec::IntoIter<Value>),
    Done,
}

struct OsvIter {
    path: PathBuf,
    src: OsvSrc,
    pending: VecDeque<Row>,
}

impl OsvIter {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            src: OsvSrc::Init,
            pending: VecDeque::new(),
        }
    }

    fn init(&mut self) -> Res<()> {
        let name = path_name(&self.path);
        let base = base_name(&self.path);
        if base.ends_with(".zip") {
            if name.to_lowercase() != base {
                return be(format!(
                    "{name}: a compressed .zip is not supported; ship the .zip itself"
                ));
            }
            let zf = zip_open(&self.path)?;
            self.src = OsvSrc::Zip { zf, next: 0 };
        } else if base.ends_with(".jsonl") || base.ends_with(".ndjson") {
            let (r, codec) = open_stream(&self.path)?;
            self.src = OsvSrc::Lines {
                r: BufReader::new(r),
                codec,
                n: 0,
            };
        } else if base.ends_with(".json") {
            let (mut r, codec) = open_stream(&self.path)?;
            let raw = bounded_read(&mut *r, MAX_WHOLE_JSON_BYTES, &name, codec)?;
            let doc = json_of(&raw, &name)?;
            let docs = match doc {
                Value::Array(a) => a,
                other => vec![other],
            };
            self.src = OsvSrc::Docs(docs.into_iter());
        } else {
            return be(format!(
                "{name}: OSV files must be .jsonl, .json or .zip (optionally .gz/.bz2)"
            ));
        }
        Ok(())
    }

    fn next_record(&mut self) -> Option<Res<Value>> {
        let name = path_name(&self.path);
        match &mut self.src {
            OsvSrc::Init | OsvSrc::Done => None,
            OsvSrc::Docs(it) => it.next().map(Ok),
            OsvSrc::Zip { zf, next } => {
                while *next < zf.entries.len() {
                    let i = *next;
                    *next += 1;
                    let e = &zf.entries[i];
                    if e.is_dir() || !e.name.to_lowercase().ends_with(".json") {
                        continue;
                    }
                    let fname = e.name.clone();
                    let mut member = match zf.open(i) {
                        Ok(m) => m,
                        Err(e) => return Some(Err(e)),
                    };
                    let mut data = Vec::new();
                    let res = (&mut member)
                        .take(MAX_OSV_RECORD_BYTES + 1)
                        .read_to_end(&mut data);
                    if let Err(e) = res {
                        return Some(Err(decode_err(&e, Codec::Plain)));
                    }
                    if data.len() as u64 > MAX_OSV_RECORD_BYTES {
                        return Some(be(format!("{fname} exceeds {MAX_OSV_RECORD_BYTES} bytes")));
                    }
                    return Some(json_of(&data, &fname));
                }
                None
            }
            OsvSrc::Lines { r, codec, n } => loop {
                let mut line = Vec::new();
                let mut too_long = false;
                loop {
                    let mut chunk = Vec::new();
                    match r.by_ref().take(CHUNK as u64).read_until(b'\n', &mut chunk) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) => return Some(Err(decode_err(&e, *codec))),
                    }
                    let done = chunk.ends_with(b"\n");
                    if !too_long {
                        line.extend_from_slice(&chunk);
                        if line.len() as u64 > MAX_OSV_RECORD_BYTES {
                            too_long = true;
                            line = Vec::new();
                            *n += 0;
                        }
                    }
                    if done {
                        break;
                    }
                }
                if line.is_empty() && !too_long {
                    return None;
                }
                *n += 1;
                if too_long {
                    return Some(be(format!(
                        "{name}:{n}: OSV record exceeds {MAX_OSV_RECORD_BYTES} bytes"
                    )));
                }
                if !py_bytes_strip(&line).is_empty() {
                    return Some(json_of(&line, &format!("{name}:{n}")));
                }
            },
        }
    }

    fn next(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        loop {
            if let Some(r) = self.pending.pop_front() {
                return Some(Ok(r));
            }
            if matches!(self.src, OsvSrc::Init) {
                if let Err(e) = self.init() {
                    self.src = OsvSrc::Done;
                    return Some(Err(e));
                }
            }
            let adv = match self.next_record()? {
                Ok(a) => a,
                Err(e) => {
                    self.src = OsvSrc::Done;
                    return Some(Err(e));
                }
            };
            bump_entries(stats);
            match osv_rows(&adv) {
                Ok(rows) => self.pending.extend(rows),
                Err(e) => {
                    self.src = OsvSrc::Done;
                    return Some(Err(e));
                }
            }
        }
    }
}

// EPSS ────────────────────────────────────────────────────────────────────────

/// `'utf-8'` codec error text for `data` (the bytes handed to one decode call).
fn utf8_decode_error(data: &[u8], e: &std::str::Utf8Error, final_: bool) -> BundleError {
    let at = e.valid_up_to();
    let (end, reason) = match e.error_len() {
        Some(len) => {
            let b = data[at];
            (
                at + len,
                if (0x80..=0xC1).contains(&b) || b >= 0xF5 {
                    "invalid start byte"
                } else {
                    "invalid continuation byte"
                },
            )
        }
        None => {
            debug_assert!(final_);
            (data.len(), "unexpected end of data")
        }
    };
    let range = if end - at == 1 {
        format!("byte 0x{:02x} in position {at}", data[at])
    } else {
        format!("bytes in position {at}-{}", end - 1)
    };
    pyexc(
        "UnicodeDecodeError",
        format!("'utf-8' codec can't decode {range}: {reason}"),
    )
}

/// `io.TextIOWrapper(raw, encoding="utf-8", newline="")` line iteration: 8 KiB decode
/// chunks, lines end at `\n`, `\r` or `\r\n` and keep their terminator.
struct TextLines {
    r: Box<dyn Read>,
    codec: Codec,
    pending: Vec<u8>,
    text: String,
    at: usize,
    eof: bool,
}

impl TextLines {
    fn new(r: Box<dyn Read>, codec: Codec) -> Self {
        Self {
            r,
            codec,
            pending: Vec::new(),
            text: String::new(),
            at: 0,
            eof: false,
        }
    }

    fn pump(&mut self) -> Res<()> {
        let chunk = read_up_to(&mut *self.r, 8192).map_err(|e| decode_err(&e, self.codec))?;
        let fin = chunk.is_empty();
        if fin {
            self.eof = true;
        }
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(&chunk);
        match std::str::from_utf8(&data) {
            Ok(s) => self.text.push_str(s),
            Err(e) => {
                if e.error_len().is_none() && !fin {
                    self.text
                        .push_str(std::str::from_utf8(&data[..e.valid_up_to()]).unwrap_or(""));
                    self.pending = data[e.valid_up_to()..].to_vec();
                } else {
                    return Err(utf8_decode_error(&data, &e, fin));
                }
            }
        }
        Ok(())
    }

    fn next_line(&mut self) -> Res<Option<String>> {
        loop {
            let rest = &self.text[self.at..];
            if let Some(p) = rest.find(['\n', '\r']) {
                let b = rest.as_bytes();
                let mut end = p + 1;
                if b[p] == b'\r' {
                    if end == rest.len() && !self.eof {
                        self.pump()?;
                        continue;
                    }
                    if b.get(end) == Some(&b'\n') {
                        end += 1;
                    }
                }
                let line = rest[..end].to_string();
                self.at += end;
                if self.at > (1 << 20) {
                    self.text.drain(..self.at);
                    self.at = 0;
                }
                return Ok(Some(line));
            }
            if self.eof {
                if rest.is_empty() {
                    return Ok(None);
                }
                let line = rest.to_string();
                self.at = self.text.len();
                return Ok(Some(line));
            }
            self.pump()?;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CsvSt {
    StartRecord,
    StartField,
    InField,
    InQuoted,
    QuoteInQuoted,
    EatCrnl,
}

/// CPython's `_csv.reader` state machine (excel dialect, non-strict).
struct CsvReader {
    state: CsvSt,
    fields: Vec<String>,
    field: String,
    field_len: usize,
}

const CSV_FIELD_LIMIT: usize = 131072;
/// The end-of-line marker `_csv.c` feeds after each line.
const EOL: Option<char> = None;

impl CsvReader {
    fn new() -> Self {
        Self {
            state: CsvSt::StartRecord,
            fields: Vec::new(),
            field: String::new(),
            field_len: 0,
        }
    }

    fn add(&mut self, c: char) -> Res<()> {
        if self.field_len >= CSV_FIELD_LIMIT {
            return Err(pyexc(
                "Error",
                format!("field larger than field limit ({CSV_FIELD_LIMIT})"),
            ));
        }
        self.field.push(c);
        self.field_len += 1;
        Ok(())
    }

    fn save(&mut self) {
        self.fields.push(std::mem::take(&mut self.field));
        self.field_len = 0;
    }

    fn process(&mut self, c: Option<char>) -> Res<()> {
        let nl = matches!(c, Some('\n' | '\r'));
        let after_line = |c: Option<char>| {
            if c == EOL {
                CsvSt::StartRecord
            } else {
                CsvSt::EatCrnl
            }
        };
        match self.state {
            CsvSt::StartRecord => {
                if c == EOL {
                    return Ok(());
                }
                if nl {
                    self.state = CsvSt::EatCrnl;
                    return Ok(());
                }
                self.state = CsvSt::StartField;
                return self.process(c);
            }
            CsvSt::StartField => {
                if nl || c == EOL {
                    self.save();
                    self.state = after_line(c);
                } else if c == Some('"') {
                    self.state = CsvSt::InQuoted;
                } else if c == Some(',') {
                    self.save();
                } else if let Some(ch) = c {
                    self.add(ch)?;
                    self.state = CsvSt::InField;
                }
            }
            CsvSt::InField => {
                if nl || c == EOL {
                    self.save();
                    self.state = after_line(c);
                } else if c == Some(',') {
                    self.save();
                    self.state = CsvSt::StartField;
                } else if let Some(ch) = c {
                    self.add(ch)?;
                }
            }
            CsvSt::InQuoted => {
                if c == Some('"') {
                    self.state = CsvSt::QuoteInQuoted;
                } else if let Some(ch) = c {
                    self.add(ch)?;
                }
            }
            CsvSt::QuoteInQuoted => {
                if c == Some('"') {
                    self.add('"')?;
                    self.state = CsvSt::InQuoted;
                } else if c == Some(',') {
                    self.save();
                    self.state = CsvSt::StartField;
                } else if nl || c == EOL {
                    self.save();
                    self.state = after_line(c);
                } else if let Some(ch) = c {
                    self.add(ch)?;
                    self.state = CsvSt::InField;
                }
            }
            CsvSt::EatCrnl => {
                if nl {
                } else if c == EOL {
                    self.state = CsvSt::StartRecord;
                } else {
                    return Err(pyexc(
                        "Error",
                        "new-line character seen in unquoted field - do you need to open the file with newline=''?",
                    ));
                }
            }
        }
        Ok(())
    }

    /// `next(csv.reader(lines))`
    fn next_row(&mut self, lines: &mut TextLines) -> Res<Option<Vec<String>>> {
        self.fields.clear();
        self.field.clear();
        self.field_len = 0;
        self.state = CsvSt::StartRecord;
        loop {
            let Some(line) = lines.next_line()? else {
                if self.field_len != 0 || self.state == CsvSt::InQuoted {
                    self.save();
                    return Ok(Some(std::mem::take(&mut self.fields)));
                }
                return Ok(None);
            };
            for c in line.chars() {
                self.process(Some(c))?;
            }
            self.process(EOL)?;
            if self.state == CsvSt::StartRecord {
                return Ok(Some(std::mem::take(&mut self.fields)));
            }
        }
    }
}

struct EpssIter {
    path: PathBuf,
    lines: Option<TextLines>,
    csv: CsvReader,
    n: u64,
    header: Option<Vec<String>>,
    ix: (usize, usize, usize),
    done: bool,
}

impl EpssIter {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            lines: None,
            csv: CsvReader::new(),
            n: 0,
            header: None,
            ix: (0, 0, 0),
            done: false,
        }
    }

    fn next(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        if self.done {
            return None;
        }
        let r = self.step(stats);
        if !matches!(r, Some(Ok(_))) {
            self.done = true;
        }
        r
    }

    fn step(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        let name = path_name(&self.path);
        if self.lines.is_none() {
            match open_stream(&self.path) {
                Ok((r, codec)) => self.lines = Some(TextLines::new(r, codec)),
                Err(e) => return Some(Err(e)),
            }
        }
        loop {
            let lines = self.lines.as_mut()?;
            let row = match self.csv.next_row(lines) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    if self.header.is_none() {
                        return Some(be(format!("{name}: empty EPSS file")));
                    }
                    return None;
                }
                Err(e) => return Some(Err(e)),
            };
            self.n += 1;
            let n = self.n;
            if row.is_empty() || py_strip(&row.concat()).is_empty() {
                continue;
            }
            if row[0].starts_with('#') {
                let joined = row.join(",");
                let meta = joined.trim_start_matches('#');
                for part in meta.split(',') {
                    let (k, v) = part.split_once(':').unwrap_or((part, ""));
                    let k = py_strip(k);
                    if k == "model_version" || k == "score_date" {
                        stats.insert(k.to_string(), jstr(py_strip(v)));
                    }
                }
                continue;
            }
            if self.header.is_none() {
                let header: Vec<String> =
                    row.iter().map(|h| py_strip(h).to_lowercase()).collect();
                let find = |k: &str| header.iter().rposition(|h| h == k);
                let (Some(a), Some(b), Some(c)) = (find("cve"), find("epss"), find("percentile"))
                else {
                    return Some(be(format!(
                        "{name}: EPSS header must include cve,epss,percentile"
                    )));
                };
                self.ix = (a, b, c);
                self.header = Some(header);
                continue;
            }
            let malformed = || be(format!("{name}:{n}: malformed EPSS row"));
            let (ia, ib, ic) = self.ix;
            let Some(cve_raw) = row.get(ia) else {
                return Some(malformed());
            };
            let cve = cve_str(cve_raw);
            let (Some(sv), Some(pv)) = (row.get(ib), row.get(ic)) else {
                return Some(malformed());
            };
            let (Some(score), Some(pct)) = (py_float(sv), py_float(pv)) else {
                return Some(malformed());
            };
            let in_range = (0.0..=1.0).contains(&score) && (0.0..=1.0).contains(&pct);
            let Some(cve) = cve.filter(|_| in_range) else {
                let head: Vec<Value> = row.iter().take(3).map(|s| jstr(s.clone())).collect();
                return Some(be(format!(
                    "{name}:{n}: invalid EPSS row {}",
                    py_repr(&Value::Array(head))
                )));
            };
            bump_entries(stats);
            let mut out = Row::new();
            out.insert("cve_id".into(), jstr(cve));
            out.insert("score".into(), json_f64(score));
            out.insert("percentile".into(), json_f64(pct));
            return Some(Ok(out));
        }
    }
}

// KEV ─────────────────────────────────────────────────────────────────────────

struct KevIter {
    path: PathBuf,
    state: Option<std::vec::IntoIter<Value>>,
    done: bool,
}

impl KevIter {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            state: None,
            done: false,
        }
    }

    fn init(&mut self, stats: &mut Stats) -> Res<()> {
        let name = path_name(&self.path);
        let (mut r, codec) = open_stream(&self.path)?;
        let raw = bounded_read(&mut *r, MAX_WHOLE_JSON_BYTES, &name, codec)?;
        let doc = json_of(&raw, &name)?;
        let vulns = match &doc {
            Value::Object(m) => match m.get("vulnerabilities") {
                Some(Value::Array(a)) => a.clone(),
                _ => return be(format!("{name}: KEV catalog has no 'vulnerabilities' list")),
            },
            _ => return be(format!("{name}: KEV catalog has no 'vulnerabilities' list")),
        };
        if let Some(cv) = doc.get("catalogVersion").filter(|v| truthy(v)) {
            stats.insert("catalog_version".into(), jstr(cl(&py_str(cv), 40)));
        }
        self.state = Some(vulns.into_iter());
        Ok(())
    }

    fn next(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        if self.done {
            return None;
        }
        let r = self.step(stats);
        if !matches!(r, Some(Ok(_))) {
            self.done = true;
        }
        r
    }

    fn step(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        if self.state.is_none() {
            if let Err(e) = self.init(stats) {
                return Some(Err(e));
            }
        }
        let name = path_name(&self.path);
        let v = self.state.as_mut()?.next()?;
        let empty = Map::new();
        let vm: &Map<String, Value> = if truthy(&v) {
            match as_dict(&v) {
                Ok(m) => m,
                Err(e) => return Some(Err(e)),
            }
        } else {
            &empty
        };
        let Some(cve) = cve_of(vm.get("cveID").unwrap_or(&Value::Null)) else {
            return Some(be(format!(
                "{name}: KEV entry without a valid cveID: {}",
                cl(&py_str(&v), 80)
            )));
        };
        bump_entries(stats);
        let opt10 = |k: &str| {
            let s = cl(&str_or_empty(vm.get(k)), 10);
            if s.is_empty() {
                Value::Null
            } else {
                jstr(s)
            }
        };
        let mut out = Row::new();
        out.insert("cve_id".into(), jstr(cve));
        out.insert("date_added".into(), opt10("dateAdded"));
        out.insert("due_date".into(), opt10("dueDate"));
        out.insert(
            "ransomware".into(),
            Value::Bool(str_or_empty(vm.get("knownRansomwareCampaignUse")).to_lowercase() == "known"),
        );
        out.insert("vendor".into(), jstr(cl(&str_or_empty(vm.get("vendorProject")), 255)));
        out.insert("product".into(), jstr(cl(&str_or_empty(vm.get("product")), 255)));
        Some(Ok(out))
    }
}

// OVAL ────────────────────────────────────────────────────────────────────────

/// `Red Hat: "openssl is earlier than 1:3.0.7-25.el9_3"`, `Debian: "openssl DPKG is earlier
/// than ..."`, `Ubuntu: "openssl package in jammy was vulnerable but has been fixed (note: '...')."`
pub fn oval_criterion(comment: &str) -> Option<(String, String)> {
    static A: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    let s = py_strip(comment);
    let a = re(
        &A,
        r"^(?P<pkg>[A-Za-z0-9][\w.+\-]*)(?: DPKG)? is earlier than (?P<ver>[^\s\x1c-\x1f]+)$",
    );
    if let Some(m) = a.captures(s) {
        return Some((m["pkg"].to_string(), m["ver"].to_string()));
    }
    let b = re(
        &B,
        r"^(?P<pkg>[A-Za-z0-9][\w.+\-]*) package in [^\s\x1c-\x1f]+ (?:was vulnerable but )?has been fixed \(note: '(?P<ver>[^']+)'\)",
    );
    b.captures(s).map(|m| (m["pkg"].to_string(), m["ver"].to_string()))
}

struct OvalDef {
    id: String,
    cves: Vec<String>,
    platforms: Vec<String>,
    severity: Option<String>,
    pkgs: Vec<(String, String)>,
    cvss: Vec<(String, f64)>,
    title: Option<String>,
}

struct OvalHandler<'a> {
    stats: &'a mut Stats,
    def: &'a mut Option<OvalDef>,
    tag: &'a mut Option<String>,
    text: &'a mut Option<String>,
    cve_score: &'a mut Option<f64>,
    out: &'a mut VecDeque<Row>,
}

impl xmlp::Handler for OvalHandler<'_> {
    fn start(&mut self, name: &str, attrs: &[(String, String)]) {
        let local = name.rsplit(' ').next().unwrap_or(name);
        let attr = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        if local == "definition" {
            *self.def = Some(OvalDef {
                id: cl(attr("id").unwrap_or(""), 128),
                cves: Vec::new(),
                platforms: Vec::new(),
                severity: None,
                pkgs: Vec::new(),
                cvss: Vec::new(),
                title: None,
            });
            return;
        }
        let Some(d) = self.def.as_mut() else { return };
        if local == "reference" && attr("source").unwrap_or("").to_uppercase() == "CVE" {
            if let Some(c) = attr("ref_id").and_then(cve_str) {
                if !d.cves.contains(&c) {
                    d.cves.push(c);
                }
            }
        } else if matches!(local, "cve" | "platform" | "severity" | "title") {
            *self.tag = Some(local.to_string());
            *self.text = Some(String::new());
            if local == "cve" {
                let raw = attr("cvss3")
                    .filter(|s| !s.is_empty())
                    .or_else(|| attr("cvss_score"))
                    .unwrap_or("");
                *self.cve_score = lead_float(raw);
            }
        } else if local == "criterion" {
            if let Some(hit) = oval_criterion(attr("comment").unwrap_or("")) {
                if !d.pkgs.contains(&hit) {
                    d.pkgs.push(hit);
                }
            }
        }
    }

    fn chars(&mut self, data: &str) {
        if let Some(t) = self.text.as_mut() {
            t.push_str(data);
        }
    }

    fn end(&mut self, name: &str) {
        let local = name.rsplit(' ').next().unwrap_or(name);
        if self.def.is_none() {
            return;
        }
        if self.tag.as_deref() == Some(local) && self.text.is_some() {
            let val = py_strip(self.text.as_deref().unwrap_or("")).to_string();
            if let Some(d) = self.def.as_mut() {
                match local {
                    "cve" => {
                        if let Some(c) = cve_str(&val) {
                            if !d.cves.contains(&c) {
                                d.cves.push(c.clone());
                            }
                            if let Some(s) = *self.cve_score {
                                match d.cvss.iter_mut().find(|(k, _)| *k == c) {
                                    Some(slot) => slot.1 = s,
                                    None => d.cvss.push((c, s)),
                                }
                            }
                        }
                    }
                    "title" if !val.is_empty() && d.title.is_none() => d.title = Some(cl(&val, 255)),
                    "platform" if !val.is_empty() => d.platforms.push(val),
                    "severity" if !val.is_empty() => d.severity = Some(cl(&val, 32)),
                    _ => {}
                }
            }
            *self.tag = None;
            *self.text = None;
        }
        if local == "definition" {
            let Some(d) = self.def.take() else { return };
            bump_entries(self.stats);
            let platform = cl(&d.platforms.join("; "), 255);
            for (pkg, ver) in &d.pkgs {
                let cves: Vec<Option<&String>> = if d.cves.is_empty() {
                    vec![None]
                } else {
                    d.cves.iter().map(Some).collect()
                };
                for c in cves {
                    let mut r = Row::new();
                    r.insert("definition_id".into(), jstr(d.id.clone()));
                    r.insert("cve_id".into(), jopt(c.cloned()));
                    r.insert("platform".into(), jstr(platform.clone()));
                    r.insert("package".into(), jstr(cl(pkg, 255)));
                    r.insert("fixed_version".into(), jstr(cl(ver, 255)));
                    r.insert("severity".into(), jopt(d.severity.clone()));
                    let cv = c.and_then(|c| d.cvss.iter().find(|(k, _)| k == c).map(|(_, s)| *s));
                    r.insert("cvss".into(), cv.map_or(Value::Null, json_f64));
                    r.insert("summary".into(), jopt(d.title.clone()));
                    self.out.push_back(r);
                }
            }
        }
    }
}

struct OvalIter {
    path: PathBuf,
    r: Option<(Box<dyn Read>, Codec)>,
    parser: xmlp::Parser,
    def: Option<OvalDef>,
    tag: Option<String>,
    text: Option<String>,
    cve_score: Option<f64>,
    out: VecDeque<Row>,
    ready: VecDeque<Row>,
    finished: bool,
}

impl OvalIter {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            r: None,
            parser: xmlp::Parser::new(),
            def: None,
            tag: None,
            text: None,
            cve_score: None,
            out: VecDeque::new(),
            ready: VecDeque::new(),
            finished: false,
        }
    }

    fn next(&mut self, stats: &mut Stats) -> Option<Res<Row>> {
        loop {
            if let Some(r) = self.ready.pop_front() {
                return Some(Ok(r));
            }
            if self.finished {
                return None;
            }
            if let Err(e) = self.pull(stats) {
                self.finished = true;
                self.ready.clear();
                return Some(Err(e));
            }
        }
    }

    /// One `f.read(_CHUNK)` + `parser.Parse(chunk, not chunk)`.
    fn pull(&mut self, stats: &mut Stats) -> Res<()> {
        let name = path_name(&self.path);
        if self.r.is_none() {
            self.r = Some(open_stream(&self.path)?);
        }
        let (r, codec) = self.r.as_mut().expect("opened");
        let chunk = read_up_to(&mut **r, CHUNK).map_err(|e| decode_err(&e, *codec))?;
        let fin = chunk.is_empty();
        let mut h = OvalHandler {
            stats,
            def: &mut self.def,
            tag: &mut self.tag,
            text: &mut self.text,
            cve_score: &mut self.cve_score,
            out: &mut self.out,
        };
        match self.parser.parse(&chunk, fin, &mut h) {
            Ok(()) => {}
            Err(xmlp::Fail::Deny) => {
                self.out.clear();
                return be(format!(
                    "{name}: DOCTYPE/entity declarations are not allowed in OVAL"
                ));
            }
            Err(xmlp::Fail::Expat(m)) => {
                self.out.clear();
                return be(format!("{name}: malformed XML ({m})"));
            }
        }
        self.ready.extend(self.out.drain(..));
        if fin {
            self.finished = true;
        }
        Ok(())
    }
}

// dispatch ────────────────────────────────────────────────────────────────────

enum Cur {
    Osv(OsvIter),
    Epss(EpssIter),
    Kev(KevIter),
    Oval(Box<OvalIter>),
}

/// `iter_source`: the rows of every file of one source, updating `stats`
/// (`entries`, and `model_version` / `score_date` / `catalog_version` where the
/// feed carries them). Errors end the iteration like a Python generator raising.
pub struct RowIter {
    source: String,
    paths: Vec<PathBuf>,
    next_path: usize,
    cur: Option<Cur>,
    stats: Stats,
    failed: bool,
}

pub fn iter_source(source: &str, paths: &[PathBuf], stats: Stats) -> RowIter {
    RowIter {
        source: source.to_string(),
        paths: paths.to_vec(),
        next_path: 0,
        cur: None,
        stats,
        failed: false,
    }
}

impl RowIter {
    /// The per-source stats dict (read it after, or between, batches).
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Mutable access, e.g. for the caller's `rows` counter.
    pub fn stats_mut(&mut self) -> &mut Stats {
        &mut self.stats
    }

    pub fn into_stats(self) -> Stats {
        self.stats
    }

    /// `take(it, n)`
    pub fn next_batch(&mut self, n: usize) -> Res<Vec<Row>> {
        take(self, n)
    }
}

impl Iterator for RowIter {
    type Item = Res<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            if self.cur.is_none() {
                let p = self.paths.get(self.next_path)?.clone();
                self.next_path += 1;
                self.cur = Some(match self.source.as_str() {
                    "osv" => Cur::Osv(OsvIter::new(&p)),
                    "epss" => Cur::Epss(EpssIter::new(&p)),
                    "kev" => Cur::Kev(KevIter::new(&p)),
                    "oval" => Cur::Oval(Box::new(OvalIter::new(&p))),
                    other => {
                        self.failed = true;
                        return Some(Err(pyexc("KeyError", rs(other))));
                    }
                });
            }
            let item = match self.cur.as_mut()? {
                Cur::Osv(it) => it.next(&mut self.stats),
                Cur::Epss(it) => it.next(&mut self.stats),
                Cur::Kev(it) => it.next(&mut self.stats),
                Cur::Oval(it) => it.next(&mut self.stats),
            };
            match item {
                Some(Ok(r)) => return Some(Ok(r)),
                Some(Err(e)) => {
                    self.failed = true;
                    return Some(Err(e));
                }
                None => self.cur = None,
            }
        }
    }
}

/// Next `n` rows (fewer at the end); like Python's `take`, `n == 0` still takes one.
/// An error discards the rows collected so far, as the exception does in Python.
pub fn take<I: Iterator<Item = Res<Row>>>(it: &mut I, n: usize) -> Res<Vec<Row>> {
    let mut out = Vec::new();
    for row in it {
        out.push(row?);
        if out.len() >= n {
            break;
        }
    }
    Ok(out)
}

pub fn remove_tree(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

/// Free bytes on the filesystem holding `path`, -1 if it cannot be determined.
#[cfg(target_os = "linux")]
pub fn free_bytes(path: &Path) -> i64 {
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct StatVfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        rest: [u64; 16],
    }
    extern "C" {
        fn statvfs(path: *const std::ffi::c_char, buf: *mut StatVfs) -> i32;
    }
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return -1;
    };
    let mut st = StatVfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        rest: [0; 16],
    };
    // SAFETY: `c` is a valid NUL-terminated path and `st` is at least as large as the
    // C `struct statvfs` on LP64 Linux, whose first five fields it mirrors.
    let rc = unsafe { statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return -1;
    }
    i64::try_from(st.f_bavail.saturating_mul(st.f_frsize)).unwrap_or(i64::MAX)
}

#[cfg(not(target_os = "linux"))]
pub fn free_bytes(_path: &Path) -> i64 {
    -1
}

#[cfg(test)]
mod osv_row_cap_tests {
    use super::{osv_rows, MAX_ROWS_PER_ADVISORY};
    use serde_json::{json, Value};

    fn advisory(cves: usize, packages: usize) -> Value {
        let aliases: Vec<String> = (0..cves).map(|i| format!("CVE-2026-{:05}", i + 10000)).collect();
        let affected: Vec<Value> = (0..packages)
            .map(|i| json!({"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": format!("linux-{i}")},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.8.0-100"}]}]}))
            .collect();
        json!({"id": "USN-1-1", "aliases": aliases, "affected": affected})
    }

    #[test]
    fn a_real_size_kernel_advisory_is_accepted() {
        assert_eq!(osv_rows(&advisory(300, 70)).ok().unwrap().len(), 21_000);
    }

    #[test]
    fn the_cap_still_holds() {
        assert!(osv_rows(&advisory(1000, MAX_ROWS_PER_ADVISORY / 1000 + 1)).is_err());
    }
}
