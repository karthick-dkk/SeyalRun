//! Port of `core/libs/elevation/__init__.py`: is the gateway's X-Elevated-Until still in the future?
//! Python: `if not s or not s.isdigit(): return False; return int(s) > int(time.time())`, with
//! `isdigit()` and `int()` Unicode-aware (Arabic-Indic digits count; superscripts pass isdigit
//! and then make `int()` raise).
#![forbid(unsafe_code)]

mod unidigits;

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

enum Digit {
    Value(u8),
    NumericOnly, // isdigit() but int() rejects
    No,
}

fn classify(c: char) -> Digit {
    if c.is_ascii_digit() {
        return Digit::Value(c as u8 - b'0');
    }
    let cp = c as u32;
    // last zero at or before cp; a decimal digit is within 0..=9 of it
    let i = unidigits::DECIMAL_ZEROS.partition_point(|&z| z <= cp);
    if i > 0 && cp - unidigits::DECIMAL_ZEROS[i - 1] <= 9 {
        return Digit::Value((cp - unidigits::DECIMAL_ZEROS[i - 1]) as u8);
    }
    if unidigits::DIGIT_ONLY.binary_search(&cp).is_ok() {
        return Digit::NumericOnly;
    }
    Digit::No
}

/// `Err` where Python raises ValueError (a digit `int()` does not accept).
pub fn elevation_active_at(elevated_until: &str, now: u64) -> Result<bool, String> {
    if elevated_until.is_empty() {
        return Ok(false);
    }
    let mut vals = Vec::with_capacity(elevated_until.len());
    let mut digit_only = false;
    for c in elevated_until.chars() {
        match classify(c) {
            Digit::Value(v) => vals.push(v),
            Digit::NumericOnly => digit_only = true,
            Digit::No => return Ok(false), // not isdigit()
        }
    }
    if digit_only {
        return Err(format!(
            "ValueError: invalid literal for int() with base 10: '{elevated_until}'"
        ));
    }
    let sig: Vec<u8> = vals.into_iter().skip_while(|&v| v == 0).collect();
    if sig.len() > 18 {
        return Ok(true); // beyond any clock, like Python's big int
    }
    let n = sig.iter().fold(0u64, |a, &d| a * 10 + d as u64);
    Ok(n > now)
}

pub fn elevation_active(elevated_until: &str) -> Result<bool, String> {
    elevation_active_at(elevated_until, now())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(s: &str, now: u64) -> Result<bool, String> {
        elevation_active_at(s, now)
    }
    #[test]
    fn rules() {
        assert_eq!(at("", 5), Ok(false));
        assert_eq!(at("x1", 5), Ok(false));
        assert_eq!(at("-1", 5), Ok(false));
        assert_eq!(at("6", 5), Ok(true));
        assert_eq!(at("5", 5), Ok(false));
        assert_eq!(at("0005", 5), Ok(false));
        assert_eq!(at("99999999999999999999999", 5), Ok(true));
        assert_eq!(at("0000", 0), Ok(false));
    }
    #[test]
    fn unicode_digits_like_python() {
        assert_eq!(at("١٢٣٤٥٦٧٨٩٠٠", 5), Ok(true)); // Arabic-Indic
        assert_eq!(at("٣", 5), Ok(false));
        assert!(at("²", 5).is_err());
        assert!(at("1²", 5).is_err());
        assert_eq!(at("x²", 5), Ok(false)); // a non-digit first: isdigit() is false, no int() call
    }
}
