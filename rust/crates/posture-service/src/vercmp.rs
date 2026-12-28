//! Package version comparison exactly as dpkg and rpm do it (port of `app/vercmp.py`).
//!
//! The native matcher decides "installed < fixed" with these, so a wrong answer is a
//! missed vulnerability or a false one. Every function returns <0, 0 or >0 like strcmp,
//! with the same magnitudes as the Python original (dpkg returns character-code
//! differences).
//!
//! KNOWN-DIFF: an epoch made of "digit" characters that are not decimal digits
//! (superscripts such as `²`) satisfies Python's `str.isdigit()` but makes `int()` raise
//! `ValueError`; here such a prefix is simply not treated as an epoch. Decimal digits of
//! any script (`٣`) are treated as Python does.

use crate::pyval::py_strip;
use std::cmp::Ordering;

/// First code point of every block of ten consecutive `Nd` characters (Unicode 15.0, as
/// in CPython 3.12): `int()` accepts all of them.
const DECIMAL_BLOCKS: [u32; 68] = [
    0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66,
    0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
    0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0,
    0xff10, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
    0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60,
    0x16ac0, 0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0,
    0x1e950, 0x1fbf0,
];

/// Value of a Unicode decimal digit (`unicodedata.decimal`), as `int()` reads it.
pub fn decimal_value(c: char) -> Option<u32> {
    let cp = c as u32;
    DECIMAL_BLOCKS
        .iter()
        .find(|&&s| cp >= s && cp < s + 10)
        .map(|&s| cp - s)
}

/// Python `epoch.isdigit()` followed by `int(epoch)`, as a normalised decimal string
/// (no leading zeros; "0" for zero) so that arbitrarily long epochs compare like
/// Python's big ints.
fn epoch_digits(e: &str) -> Option<String> {
    if e.is_empty() {
        return None;
    }
    let mut out = String::new();
    for c in e.chars() {
        let d = decimal_value(c)?;
        if !(out.is_empty() && d == 0) {
            out.push(char::from_digit(d, 10)?);
        }
    }
    if out.is_empty() {
        out.push('0');
    }
    Some(out)
}

fn cmp_epoch(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn is_digit(c: Option<char>) -> bool {
    matches!(c, Some(c) if c.is_ascii_digit())
}

fn dpkg_order(c: Option<char>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some('~') => -1,
        Some(c) => c as i32 + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> i32 {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (la, lb) = (a.len(), b.len());
    let (mut i, mut j) = (0, 0);
    while i < la || j < lb {
        let mut first_diff = 0;
        while (i < la && !is_digit(Some(a[i]))) || (j < lb && !is_digit(Some(b[j]))) {
            let ac = dpkg_order(a.get(i).copied());
            let bc = dpkg_order(b.get(j).copied());
            if ac != bc {
                return ac - bc;
            }
            i += 1;
            j += 1;
        }
        while i < la && a[i] == '0' {
            i += 1;
        }
        while j < lb && b[j] == '0' {
            j += 1;
        }
        while i < la && a[i].is_ascii_digit() && j < lb && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < la && a[i].is_ascii_digit() {
            return 1;
        }
        if j < lb && b[j].is_ascii_digit() {
            return -1;
        }
        if first_diff != 0 {
            return first_diff;
        }
    }
    0
}

/// `[epoch:]upstream[-revision]` split. The epoch is the normalised decimal string
/// ("0" when absent).
fn split_evr(v: &str) -> (String, &str, &str) {
    let mut v = py_strip(v);
    let mut epoch = "0".to_string();
    if let Some((e, rest)) = v.split_once(':') {
        if let Some(d) = epoch_digits(e) {
            epoch = d;
            v = rest;
        }
    }
    match v.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, v, ""),
    }
}

/// `parse_dpkg`: `[epoch:]upstream[-revision]` -> (epoch, upstream, revision). The epoch
/// is returned as a normalised decimal string (it can exceed any machine integer).
pub fn parse_dpkg(v: &str) -> (String, String, String) {
    let (e, u, r) = split_evr(v);
    (e, u.to_string(), r.to_string())
}

/// `parse_evr`: identical split for rpm EVR strings.
pub fn parse_evr(v: &str) -> (String, String, String) {
    parse_dpkg(v)
}

fn sign(o: Ordering) -> i32 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// dpkg `verrevcmp` based comparison of two Debian version strings.
pub fn dpkg_compare(a: &str, b: &str) -> i32 {
    let (ea, ua, ra) = split_evr(a);
    let (eb, ub, rb) = split_evr(b);
    if ea != eb {
        return sign(cmp_epoch(&ea, &eb));
    }
    let r = verrevcmp(ua, ub);
    if r != 0 {
        return r;
    }
    verrevcmp(ra, rb)
}

fn is_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// rpm `rpmvercmp` of two version (or release) strings.
pub fn rpmvercmp(a: &str, b: &str) -> i32 {
    if a == b {
        return 0;
    }
    let one: Vec<char> = a.chars().collect();
    let two: Vec<char> = b.chars().collect();
    let (l1, l2) = (one.len(), two.len());
    let (mut i, mut j) = (0, 0);
    while i < l1 || j < l2 {
        while i < l1 && !is_alnum(one[i]) && one[i] != '~' && one[i] != '^' {
            i += 1;
        }
        while j < l2 && !is_alnum(two[j]) && two[j] != '~' && two[j] != '^' {
            j += 1;
        }
        let c1 = one.get(i).copied();
        let c2 = two.get(j).copied();
        if c1 == Some('~') || c2 == Some('~') {
            if c1 != Some('~') {
                return 1;
            }
            if c2 != Some('~') {
                return -1;
            }
            i += 1;
            j += 1;
            continue;
        }
        if c1 == Some('^') || c2 == Some('^') {
            if c1.is_none() {
                return -1;
            }
            if c2.is_none() {
                return 1;
            }
            if c1 != Some('^') {
                return 1;
            }
            if c2 != Some('^') {
                return -1;
            }
            i += 1;
            j += 1;
            continue;
        }
        let (Some(c1), Some(_)) = (c1, c2) else {
            break;
        };
        let (s1, s2) = (i, j);
        let isnum = c1.is_ascii_digit();
        if isnum {
            while i < l1 && one[i].is_ascii_digit() {
                i += 1;
            }
            while j < l2 && two[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < l1 && one[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < l2 && two[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        let mut seg1: String = one[s1..i].iter().collect();
        let mut seg2: String = two[s2..j].iter().collect();
        if seg1.is_empty() {
            return -1;
        }
        if seg2.is_empty() {
            return if isnum { 1 } else { -1 };
        }
        if isnum {
            seg1 = seg1.trim_start_matches('0').to_string();
            seg2 = seg2.trim_start_matches('0').to_string();
            if seg1.len() != seg2.len() {
                return if seg1.len() > seg2.len() { 1 } else { -1 };
            }
        }
        if seg1 != seg2 {
            return if seg1 > seg2 { 1 } else { -1 };
        }
    }
    if i >= l1 && j >= l2 {
        return 0;
    }
    if i >= l1 {
        -1
    } else {
        1
    }
}

/// rpm EVR comparison: releases are only compared when both sides carry one.
pub fn rpm_compare(a: &str, b: &str) -> i32 {
    let (ea, va, ra) = split_evr(a);
    let (eb, vb, rb) = split_evr(b);
    if ea != eb {
        return sign(cmp_epoch(&ea, &eb));
    }
    let r = rpmvercmp(va, vb);
    if r != 0 {
        return r;
    }
    if !ra.is_empty() && !rb.is_empty() {
        return rpmvercmp(ra, rb);
    }
    0
}

/// `compare(scheme, a, b)`: "deb" -> dpkg, anything else -> rpm.
pub fn compare(scheme: &str, a: &str, b: &str) -> i32 {
    if scheme == "deb" {
        dpkg_compare(a, b)
    } else {
        rpm_compare(a, b)
    }
}

fn is_zero(v: Option<&str>) -> bool {
    match v {
        None => true,
        Some(v) => {
            let t = py_strip(v);
            t.is_empty() || t == "0"
        }
    }
}

/// OSV range semantics: affected when introduced <= installed and (installed < fixed, or
/// installed <= last_affected, or neither bound given). `None` and `""` are both "absent"
/// for `fixed`/`last_affected` (Python truthiness).
pub fn in_range(
    scheme: &str,
    installed: &str,
    introduced: Option<&str>,
    fixed: Option<&str>,
    last_affected: Option<&str>,
) -> bool {
    if installed.is_empty() {
        return false;
    }
    if !is_zero(introduced) && compare(scheme, installed, introduced.unwrap_or("")) < 0 {
        return false;
    }
    if let Some(f) = fixed.filter(|f| !f.is_empty()) {
        return compare(scheme, installed, f) < 0;
    }
    if let Some(l) = last_affected.filter(|l| !l.is_empty()) {
        return compare(scheme, installed, l) <= 0;
    }
    true
}
