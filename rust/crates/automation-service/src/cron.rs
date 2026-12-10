//! croniter 3.0.3, as the service uses it: `croniter.is_valid(expr)` and
//! `croniter(expr, base).get_next(datetime)` for a tz-aware base.
//!
//! A transliteration of croniter's `_expand`, `_calc` and `_get_next` (with the
//! defaults the service uses: `day_or=True`, no `hash_id`, 50-year search bound).
//! croniter works on the base's WALL clock: every step is `relativedelta`
//! arithmetic on a naive local time (which resets PEP 495 `fold` to 0 and may land
//! in a DST gap), converted back with zoneinfo's fold rules. That is modelled here
//! with [`Wall`] (naive + fold) and two zone operations: instant → wall and
//! wall+fold → UTC offset. Python's datetime range (years 1..=9999), float
//! timestamps (`/ 10**6` true division, `fromtimestamp` half-even rounding) and
//! the DST "lag" adjustment of `_get_next` are replicated.
//!
//! `next_after` returns `None` wherever croniter (or datetime) raises: an invalid
//! expression (`CroniterBadCronError`), no match within 50 years of the base
//! (`CroniterBadDateError`), or a datetime leaving years 1..=9999
//! (`ValueError`/`OverflowError`).
//!
//! `R`/`r` fields (croniter's random expansion) are random, as in Python.
//!
//! chrono-tz stops computing DST rules after 2099 while zoneinfo continues with the
//! zone's POSIX footer rule; instants from 2100 on are therefore mapped onto a
//! 2072..=2099 year with the same calendar (same Jan 1 weekday and leap flag),
//! which is exactly what a yearly weekday rule does.

// Ported wholesale: not every item has a caller in the service yet.
#![allow(dead_code)]

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Offset, TimeZone, Timelike};
use chrono_tz::Tz;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

/// croniter raised (or datetime did): the value is unused, Python's message is not needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fail;

type Res<T> = Result<T, Fail>;

const MINUTE: usize = 0;
const HOUR: usize = 1;
const DAY: usize = 2;
const MONTH: usize = 3;
const DOW: usize = 4;
const SECOND: usize = 5;
const YEAR: usize = 6;
const UNIX_LEN: usize = 5;
const YEAR_LEN: usize = 7;

const RANGES: [(i64, i64); 7] = [
    (0, 59),
    (0, 23),
    (1, 31),
    (1, 12),
    (0, 7),
    (0, 59),
    (1970, 2099),
];
const LEN_MEANS_ALL: [usize; 7] = [60, 24, 31, 12, 7, 60, 130];
const DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const MAX_YEARS_BETWEEN_MATCHES: i64 = 50;

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// Python 3.12 (Unicode 15.0) `Nd` digits: the code point of each run's zero.
const PY_DIGIT_ZEROS: [u32; 68] = [
    0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66,
    0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
    0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650,
    0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60, 0x16ac0,
    0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950,
    0x1fbf0,
];

/// Python `str.isspace` code points.
const PY_SPACES: [u32; 29] = [
    0x9, 0xa, 0xb, 0xc, 0xd, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001,
    0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f,
    0x205f, 0x3000,
];

pub(crate) fn digit_value(c: char) -> Option<u32> {
    let u = c as u32;
    let i = PY_DIGIT_ZEROS.partition_point(|&z| z <= u);
    if i == 0 {
        return None;
    }
    let z = PY_DIGIT_ZEROS[i - 1];
    (u - z < 10).then_some(u - z)
}

fn digit_class() -> String {
    PY_DIGIT_ZEROS
        .iter()
        .map(|z| format!("\\x{{{:x}}}-\\x{{{:x}}}", z, z + 9))
        .collect()
}

fn is_py_space(c: char) -> bool {
    PY_SPACES.binary_search(&(c as u32)).is_ok()
}

/// `only_int_re = ^\d+$`.
fn only_int(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| digit_value(c).is_some())
}

/// `int(s)` of a string `only_int` accepted. `None` where Python raises (more than
/// 4300 digits); saturates far beyond every field's range.
fn py_int(s: &str) -> Option<i64> {
    if s.chars().count() > 4300 {
        return None;
    }
    Some(s.chars().fold(0i64, |a, c| {
        a.saturating_mul(10)
            .saturating_add(digit_value(c).unwrap_or(0) as i64)
    }))
}

static STEP_SEARCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^([^-]+)-([^-/]+)(/([{}]+))?$", digit_class())).expect("step regex")
});
static STAR_STEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\*(/.+)$").expect("star regex"));
static SLASH_STEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.+)/(.+)$").expect("slash regex"));
static SPECIAL_DOW: LazyLock<Regex> = LazyLock::new(|| {
    let wd = WEEKDAYS.join("|");
    let mo = MONTHS.join("|");
    Regex::new(&format!(
        r"^(?P<pre>((?P<he>(({wd})(-({wd}))?)|(({mo})(-({mo}))?)|\w+)#)|l)(?P<last>[{}]+)$",
        digit_class()
    ))
    .expect("dow regex")
});
static HASH_EXPR: LazyLock<Regex> = LazyLock::new(|| {
    let d = digit_class();
    Regex::new(&format!(
        r"^(?P<hash_type>h|r)(\((?P<range_begin>[{d}]+)-(?P<range_end>[{d}]+)\))?(/(?P<divisor>[{d}]+))?$"
    ))
    .expect("hash regex")
});

/// One expanded field value. The derived order is croniter's sort order
/// (`"*"` < zero-padded numbers < `"l"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Item {
    Star,
    N(i64),
    L,
}

#[derive(Debug, Clone)]
struct Expanded {
    fields: Vec<Vec<Item>>,
    /// day-of-week value → {n (1..=5) | L}, in insertion order.
    nth: Vec<(i64, BTreeSet<Item>)>,
}

/// croniter's ALPHACONV lookup.
fn alphaconv(i: usize, key: &str) -> Res<Item> {
    match i {
        DAY if key == "l" => Ok(Item::L),
        MONTH => MONTHS
            .iter()
            .position(|m| *m == key)
            .map(|p| Item::N(p as i64 + 1))
            .ok_or(Fail),
        DOW => WEEKDAYS
            .iter()
            .position(|d| *d == key)
            .map(|p| Item::N(p as i64))
            .ok_or(Fail),
        _ => Err(Fail),
    }
}

fn item_text(it: Item) -> String {
    match it {
        Item::N(n) => n.to_string(),
        Item::L => "l".into(),
        Item::Star => "*".into(),
    }
}

static RNG_STATE: AtomicU64 = AtomicU64::new(0);

/// `random.randint(0, 0xFFFFFFFF)` stand-in (splitmix64 seeded from the clock).
fn random_u32() -> u64 {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = RNG_STATE
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(seed);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) & 0xFFFF_FFFF
}

/// `HashExpander.do` for `r` (`h` needs a hash_id the service never passes).
fn hash_do(idx: usize, begin: i64, end: i64) -> i64 {
    let size = (end as i128) - (begin as i128) + 1;
    let crc = (random_u32() >> idx) as i128;
    (crc.rem_euclid(size.max(1)) + begin as i128) as i64
}

/// `HashExpander.expand`.
fn hash_expand(idx: usize, expr: &str) -> Res<String> {
    let Some(m) = HASH_EXPR.captures(expr) else {
        return Ok(expr.to_string());
    };
    if &m["hash_type"] == "h" {
        return Err(Fail);
    }
    let num = |k: &str| -> Res<Option<i64>> {
        match m.name(k) {
            None => Ok(None),
            Some(v) => py_int(v.as_str()).map(Some).ok_or(Fail),
        }
    };
    let (rb, re, dv) = (num("range_begin")?, num("range_end")?, num("divisor")?);
    let (lo, hi) = RANGES[idx];
    if let (Some(b), Some(e)) = (rb, re) {
        if b >= e {
            return Err(Fail);
        }
        if let Some(d) = dv {
            if d == 0 {
                return Err(Fail);
            }
            return Ok(format!(
                "{}-{}/{}",
                hash_do(idx, b, d.saturating_sub(1).saturating_add(b)),
                e,
                d
            ));
        }
        return Ok(hash_do(idx, b, e).to_string());
    }
    if let Some(d) = dv {
        if d == 0 {
            return Err(Fail);
        }
        return Ok(format!(
            "{}-{}/{}",
            hash_do(idx, lo, d.saturating_sub(1).saturating_add(lo)),
            hi,
            d
        ));
    }
    Ok(hash_do(idx, lo, hi).to_string())
}

fn alias(efl: &str) -> Option<&'static str> {
    Some(match efl {
        "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        "@daily" => "0 0 * * *",
        "@weekly" => "0 0 * * 0",
        "@monthly" => "0 0 1 * *",
        "@yearly" | "@annually" => "0 0 1 1 *",
        _ => return None,
    })
}

/// `croniter._expand(expr_format)` with no hash_id and seconds last.
fn expand(expr_format: &str) -> Res<Expanded> {
    let lowered = expr_format.to_lowercase();
    let efl = alias(&lowered).map(str::to_string).unwrap_or(lowered);
    let expressions: Vec<&str> = efl.split(is_py_space).filter(|p| !p.is_empty()).collect();
    let n = expressions.len();
    if !(5..=7).contains(&n) {
        return Err(Fail);
    }
    let mut fields: Vec<Vec<Item>> = Vec::with_capacity(n);
    let mut nth_map: Vec<(i64, BTreeSet<Item>)> = Vec::new();
    for (i, tok) in expressions.iter().enumerate() {
        let mut expr = hash_expand(i, tok)?;
        if expr.contains('?') {
            if expr != "?" || (i != DAY && i != DOW) {
                return Err(Fail);
            }
            expr = "*".into();
        }
        let mut e_list: Vec<String> = expr.split(',').map(String::from).collect();
        let mut res: Vec<Item> = Vec::new();
        let (rlo, rhi) = RANGES[i];
        while let Some(mut e) = e_list.pop() {
            let mut nth: Option<Item> = None;
            if i == DOW {
                if let Some(g) = SPECIAL_DOW.captures(&e) {
                    let he = g
                        .name("he")
                        .map(|x| x.as_str().to_string())
                        .unwrap_or_default();
                    let last = g
                        .name("last")
                        .map(|x| x.as_str().to_string())
                        .unwrap_or_default();
                    if !he.is_empty() {
                        e = he;
                        match py_int(&last) {
                            Some(k) if (1..=5).contains(&k) => nth = Some(Item::N(k)),
                            _ => return Err(Fail),
                        }
                    } else if !last.is_empty() {
                        e = last;
                        nth = Some(Item::L);
                    }
                }
            }
            let mut t = match STAR_STEP.captures(&e) {
                Some(c) => format!("{rlo}-{rhi}{}", &c[1]),
                None => e.clone(),
            };
            let mut m = STEP_SEARCH.captures(&t).map(|c| {
                (
                    c[1].to_string(),
                    c[2].to_string(),
                    c.get(4).map(|x| x.as_str().to_string()),
                )
            });
            if m.is_none() {
                t = match SLASH_STEP.captures(&e) {
                    Some(c) => format!("{}-{rhi}/{}", &c[1], &c[2]),
                    None => e.clone(),
                };
                m = STEP_SEARCH.captures(&t).map(|c| {
                    (
                        c[1].to_string(),
                        c[2].to_string(),
                        c.get(4).map(|x| x.as_str().to_string()),
                    )
                });
            }
            if let Some((low, high, step)) = m {
                let mut high = if i == DAY && high == "l" {
                    "31".to_string()
                } else {
                    high
                };
                let low = if only_int(&low) {
                    low
                } else {
                    item_text(alphaconv(i, &low)?)
                };
                if !only_int(&high) {
                    high = item_text(alphaconv(i, &high)?);
                }
                let step = step.unwrap_or_else(|| "1".into());
                // `int(low) > int(high)` raises for a non-number (DOM "l").
                let lo_v = if only_int(&low) {
                    py_int(&low).ok_or(Fail)?
                } else {
                    return Err(Fail);
                };
                let hi_v0 = if only_int(&high) {
                    py_int(&high).ok_or(Fail)?
                } else {
                    return Err(Fail);
                };
                let mut hi_v = hi_v0;
                if lo_v > hi_v0 || !only_int(&step) {
                    if i == DOW && high == "0" {
                        hi_v = 7;
                    } else {
                        return Err(Fail);
                    }
                }
                let step_v = py_int(&step).ok_or(Fail)?;
                if lo_v.max(hi_v) > rlo.max(rhi) {
                    return Err(Fail);
                }
                if step_v == 0 {
                    return Err(Fail);
                }
                let mut v = lo_v;
                while v <= hi_v {
                    match nth {
                        Some(Item::N(k)) if i == DOW => e_list.push(format!("{v}#{k}")),
                        _ => e_list.push(v.to_string()),
                    }
                    v = match v.checked_add(step_v) {
                        Some(x) => x,
                        None => break,
                    };
                }
            } else {
                if t.starts_with('-') {
                    return Err(Fail);
                }
                let mut item = if t == "*" {
                    Item::Star
                } else if only_int(&t) {
                    Item::N(py_int(&t).ok_or(Fail)?)
                } else {
                    alphaconv(i, &t)?
                };
                let lowmap = match (i, item) {
                    (DAY, Item::N(0)) | (MONTH, Item::N(0)) => Some(Item::N(1)),
                    (DOW, Item::N(7)) => Some(Item::N(0)),
                    _ => None,
                };
                if let Some(to) = lowmap {
                    let keep = ((i == DAY || i == MONTH) && n == UNIX_LEN)
                        || ((i == MONTH || i == DOW) && n == 6)
                        || ((i == DAY || i == MONTH || i == DOW) && n == YEAR_LEN);
                    if !keep {
                        item = to;
                    }
                }
                if let Item::N(v) = item {
                    if v < rlo || v > rhi {
                        return Err(Fail);
                    }
                }
                res.push(item);
                if i == DOW {
                    if let (Some(k), Item::N(t)) = (nth, item) {
                        match nth_map.iter_mut().find(|(w, _)| *w == t) {
                            Some((_, set)) => {
                                set.insert(k);
                            }
                            None => nth_map.push((t, BTreeSet::from([k]))),
                        }
                    }
                }
            }
        }
        let mut res: Vec<Item> = res
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if res.len() == LEN_MEANS_ALL[i] {
            let keep = (i == DAY && !expressions[DOW].contains('*'))
                || (i == DOW && !expressions[DAY].contains('*'));
            if !keep {
                res = vec![Item::Star];
            }
        }
        fields.push(res);
    }
    if !nth_map.is_empty() {
        let dow: BTreeSet<Item> = fields[DOW].iter().copied().collect();
        let rest: Vec<&Item> = dow
            .iter()
            .filter(|x| **x != Item::Star && !nth_map.iter().any(|(w, _)| Item::N(*w) == **x))
            .collect();
        if !rest.is_empty() && dow.len() != LEN_MEANS_ALL[DOW] {
            return Err(Fail);
        }
    }
    Ok(Expanded {
        fields,
        nth: nth_map,
    })
}

/// `croniter.is_valid(expression)`.
pub fn is_valid(expr: &str) -> bool {
    expand(expr).is_ok()
}

// ── time: Python datetime + zoneinfo semantics ───────────────────────────────

/// A naive local (wall-clock) datetime with its PEP 495 fold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wall {
    t: NaiveDateTime,
    fold: bool,
}

fn epoch() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(1970, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .unwrap_or_default()
}

fn in_py_range(t: &NaiveDateTime) -> bool {
    (1..=9999).contains(&t.year())
}

fn checked(t: NaiveDateTime) -> Res<NaiveDateTime> {
    if in_py_range(&t) {
        Ok(t)
    } else {
        Err(Fail)
    }
}

fn naive_secs(t: &NaiveDateTime) -> i64 {
    (*t - epoch()).num_seconds()
}

fn from_secs(s: i64) -> Res<NaiveDateTime> {
    DateTime::from_timestamp(s, 0)
        .map(|d| d.naive_utc())
        .ok_or(Fail)
}

const TS_2100: i64 = 4_102_444_800;

fn is_leap(y: i64) -> bool {
    y % 400 == 0 || (y % 4 == 0 && y % 100 != 0)
}

/// An instant from 2100 on, moved to the 2072..=2099 year with the same calendar.
fn far_future(ts: i64) -> i64 {
    if ts < TS_2100 {
        return ts;
    }
    let Ok(t) = from_secs(ts) else { return ts };
    let y = t.year();
    let Some(jan1) = NaiveDate::from_ymd_opt(y, 1, 1) else {
        return ts;
    };
    for y2 in 2072..=2099 {
        let Some(j2) = NaiveDate::from_ymd_opt(y2, 1, 1) else {
            continue;
        };
        if j2.weekday() == jan1.weekday() && is_leap(y2 as i64) == is_leap(y as i64) {
            return ts - (jan1 - j2).num_days() * 86_400;
        }
    }
    ts
}

/// The zone's UTC offset (seconds) at an instant.
fn offset_at(tz: Tz, ts: i64) -> Res<i64> {
    let t = from_secs(far_future(ts))?;
    Ok(tz.offset_from_utc_datetime(&t).fix().local_minus_utc() as i64)
}

/// `wall.utcoffset()` with zoneinfo's fold rules: in a repeated hour fold=0 is the
/// first (earlier) instant; in a skipped hour fold=0 uses the offset before the
/// transition and fold=1 the one after.
fn utcoffset(tz: Tz, w: Wall) -> Res<i64> {
    let ws = naive_secs(&w.t);
    let mut offsets: Vec<i64> = Vec::new();
    for k in -8..=8 {
        let o = offset_at(tz, ws + k * 6 * 3600)?;
        if !offsets.contains(&o) {
            offsets.push(o);
        }
    }
    let mut valid: Vec<i64> = Vec::new();
    for &o in &offsets {
        if offset_at(tz, ws - o)? == o && !valid.contains(&o) {
            valid.push(o);
        }
    }
    if valid.len() == 1 {
        return Ok(valid[0]);
    }
    if !valid.is_empty() {
        let (mn, mx) = (valid.iter().min().copied(), valid.iter().max().copied());
        return Ok(if w.fold { mn } else { mx }.unwrap_or(0));
    }
    let mut seen: Vec<i64> = Vec::new();
    for &o in &offsets {
        seen.push(offset_at(tz, ws - o)?);
    }
    let (mn, mx) = (seen.iter().min().copied(), seen.iter().max().copied());
    Ok(if w.fold { mx } else { mn }.unwrap_or(0))
}

/// `datetime.fromtimestamp(secs + us/1e6, tzutc()).astimezone(tz)`.
fn instant_to_wall(tz: Tz, secs: i64, us: u32) -> Res<Wall> {
    let utc = checked(from_secs(secs)?)?;
    let off = offset_at(tz, secs)?;
    let local = checked(utc + Duration::seconds(off) + Duration::microseconds(us as i64))?;
    let w = Wall {
        t: local,
        fold: false,
    };
    let fold = utcoffset(tz, w)? != off;
    Ok(Wall { t: local, fold })
}

/// `datetime.fromtimestamp(f, tzutc())` split into whole seconds and microseconds
/// (CPython's `_PyTime_DoubleToDenominator`, ROUND_HALF_EVEN).
fn split_float_ts(f: f64) -> Res<(i64, u32)> {
    if !f.is_finite() {
        return Err(Fail);
    }
    let mut intpart = f.trunc();
    let mut frac = ((f - intpart) * 1e6).round_ties_even();
    if frac >= 1e6 {
        frac -= 1e6;
        intpart += 1.0;
    } else if frac < 0.0 {
        frac += 1e6;
        intpart -= 1.0;
    }
    if intpart.abs() > 1e15 {
        return Err(Fail);
    }
    Ok((intpart as i64, frac as u32))
}

fn float_to_wall(tz: Tz, f: f64) -> Res<Wall> {
    let (s, us) = split_float_ts(f)?;
    instant_to_wall(tz, s, us)
}

/// `d.replace(tzinfo=None) - d.utcoffset()`, as whole seconds since the epoch.
fn wall_to_secs(tz: Tz, w: Wall) -> Res<i64> {
    let off = utcoffset(tz, w)?;
    let utc = checked(w.t - Duration::seconds(off))?;
    Ok(naive_secs(&utc))
}

/// `n / 10**6` for an integer `n`, correctly rounded (Python's int true division).
fn div_1e6(n: i128) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let neg = n < 0;
    let a = n.unsigned_abs();
    let bits = 128 - a.leading_zeros() as i32;
    let k = (120 - bits).max(0);
    let m = a << k;
    let q = m / 1_000_000;
    let r = m % 1_000_000;
    let qbits = 128 - q.leading_zeros() as i32;
    let shift = (qbits - 53).max(0);
    let mut mant = q >> shift;
    let rest = q & ((1u128 << shift) - 1);
    let half = if shift > 0 { 1u128 << (shift - 1) } else { 0 };
    let sticky = r != 0;
    let round_up = if shift == 0 {
        false
    } else if rest > half {
        true
    } else if rest == half {
        sticky || (mant & 1) == 1
    } else {
        false
    };
    if round_up {
        mant += 1;
    }
    let v = (mant as f64) * 2f64.powi(shift - k);
    if neg {
        -v
    } else {
        v
    }
}

// ── relativedelta ────────────────────────────────────────────────────────────

/// The relativedelta forms croniter adds; absolute fields are `Some`.
#[derive(Default, Clone, Copy)]
struct Rd {
    years: i64,
    months: i64,
    days: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
    month: Option<u32>,
    day: Option<u32>,
    hour: Option<u32>,
    minute: Option<u32>,
    second: Option<u32>,
}

fn month_days(year: i64, month: u32) -> i64 {
    let d = DAYS[(month - 1) as usize];
    if month == 2 && is_leap(year) {
        d + 1
    } else {
        d
    }
}

/// `wall + relativedelta(...)`: wall-clock arithmetic; the result has fold=0.
fn rd_add(w: Wall, rd: Rd) -> Res<Wall> {
    let (mut years, mut months) = (rd.years, rd.months);
    if months.abs() > 11 {
        let s = months.signum();
        let (div, md) = ((months * s).div_euclid(12), (months * s).rem_euclid(12));
        months = md * s;
        years += div * s;
    }
    let d = w.t;
    let mut year = d.year() as i64 + years;
    let mut month = rd.month.unwrap_or(d.month()) as i64;
    if months != 0 {
        month += months;
        if month > 12 {
            year += 1;
            month -= 12;
        } else if month < 1 {
            year -= 1;
            month += 12;
        }
    }
    let day = month_days(year, month as u32).min(rd.day.unwrap_or(d.day()) as i64);
    if !(1..=9999).contains(&year) {
        return Err(Fail);
    }
    let date = NaiveDate::from_ymd_opt(year as i32, month as u32, day as u32).ok_or(Fail)?;
    let t = date
        .and_hms_opt(
            rd.hour.unwrap_or(d.hour()),
            rd.minute.unwrap_or(d.minute()),
            rd.second.unwrap_or(d.second()),
        )
        .ok_or(Fail)?;
    let delta = rd
        .days
        .checked_mul(86_400)
        .and_then(|x| x.checked_add(rd.hours.checked_mul(3600)?))
        .and_then(|x| x.checked_add(rd.minutes.checked_mul(60)?))
        .and_then(|x| x.checked_add(rd.seconds))
        .ok_or(Fail)?;
    let t = t
        .checked_add_signed(Duration::try_seconds(delta).ok_or(Fail)?)
        .ok_or(Fail)?;
    Ok(Wall {
        t: checked(t)?,
        fold: false,
    })
}

// ── _calc / _get_next ────────────────────────────────────────────────────────

fn next_nearest_diff(x: i64, to_check: &[Item], range_val: Option<i64>) -> Res<Option<i64>> {
    for d in to_check {
        let v = match (*d, range_val) {
            (Item::L, Some(r)) => r,
            (Item::N(v), _) => v,
            _ => continue,
        };
        if v >= x {
            return Ok(Some(v - x));
        }
    }
    let Some(r) = range_val else { return Ok(None) };
    match to_check.first() {
        Some(Item::N(v)) => Ok(Some(v - x + r)),
        _ => Err(Fail),
    }
}

/// Days of `year-month` falling on `dow` (0 = Sunday, 7 = Sunday).
fn nth_weekdays(year: i32, month: u32, dow: i64) -> Vec<i64> {
    let target = ((dow + 6) % 7) as u32;
    let n = month_days(year as i64, month);
    (1..=n)
        .filter(|d| {
            NaiveDate::from_ymd_opt(year, month, *d as u32)
                .is_some_and(|x| x.weekday().num_days_from_monday() == target)
        })
        .collect()
}

fn has_star(v: &[Item]) -> bool {
    v.contains(&Item::Star)
}

fn hms0() -> Rd {
    Rd {
        hour: Some(0),
        minute: Some(0),
        second: Some(0),
        ..Rd::default()
    }
}

/// One `proc_*` step: `None` = stop (no year left), `Some(true)` = changed.
fn procs(w: &mut Wall, exp: &[Vec<Item>], nth: &[(i64, BTreeSet<Item>)]) -> Res<Option<bool>> {
    let d = w.t;
    let (year, month) = (d.year() as i64, d.month());
    // proc_year
    if exp.len() == YEAR_LEN && !has_star(&exp[YEAR]) {
        match next_nearest_diff(year, &exp[YEAR], None)? {
            None => return Ok(None),
            Some(0) => {}
            Some(dy) => {
                *w = rd_add(
                    *w,
                    Rd {
                        years: dy,
                        month: Some(1),
                        day: Some(1),
                        ..hms0()
                    },
                )?;
                return Ok(Some(true));
            }
        }
    }
    // proc_month
    if !has_star(&exp[MONTH]) {
        if let Some(dm) = next_nearest_diff(month as i64, &exp[MONTH], Some(12))? {
            if dm != 0 {
                *w = rd_add(
                    *w,
                    Rd {
                        months: dm,
                        day: Some(1),
                        ..hms0()
                    },
                )?;
                return Ok(Some(true));
            }
        }
    }
    let days = month_days(year, month);
    // proc_day_of_month
    if !has_star(&exp[DAY]) && !(exp[DAY].contains(&Item::L) && days == d.day() as i64) {
        if let Some(dd) = next_nearest_diff(d.day() as i64, &exp[DAY], Some(days))? {
            if dd != 0 {
                *w = rd_add(*w, Rd { days: dd, ..hms0() })?;
                return Ok(Some(true));
            }
        }
    }
    if !nth.is_empty() {
        // proc_day_of_week_nth
        let mut cands: Vec<i64> = Vec::new();
        for (wday, ns) in nth {
            let c = nth_weekdays(d.year(), month, *wday);
            for n in ns {
                let cand = match n {
                    Item::L => match c.last() {
                        Some(x) => *x,
                        None => return Err(Fail),
                    },
                    Item::N(k) if (c.len() as i64) < *k => continue,
                    Item::N(k) => c[(*k - 1) as usize],
                    Item::Star => continue,
                };
                if d.day() as i64 <= cand {
                    cands.push(cand);
                }
            }
        }
        match cands.iter().min() {
            None => {
                *w = rd_add(
                    *w,
                    Rd {
                        days: days - d.day() as i64 + 1,
                        ..hms0()
                    },
                )?;
                return Ok(Some(true));
            }
            Some(&c) if c != d.day() as i64 => {
                *w = rd_add(
                    *w,
                    Rd {
                        days: c - d.day() as i64,
                        ..hms0()
                    },
                )?;
                return Ok(Some(true));
            }
            Some(_) => {}
        }
    } else if !has_star(&exp[DOW]) {
        // proc_day_of_week
        let wd = d.weekday().num_days_from_sunday() as i64;
        if let Some(dd) = next_nearest_diff(wd, &exp[DOW], Some(7))? {
            if dd != 0 {
                *w = rd_add(*w, Rd { days: dd, ..hms0() })?;
                return Ok(Some(true));
            }
        }
    }
    // proc_hour
    if !has_star(&exp[HOUR]) {
        if let Some(dh) = next_nearest_diff(d.hour() as i64, &exp[HOUR], Some(24))? {
            if dh != 0 {
                *w = rd_add(
                    *w,
                    Rd {
                        hours: dh,
                        minute: Some(0),
                        second: Some(0),
                        ..Rd::default()
                    },
                )?;
                return Ok(Some(true));
            }
        }
    }
    // proc_minute
    if !has_star(&exp[MINUTE]) {
        if let Some(dm) = next_nearest_diff(d.minute() as i64, &exp[MINUTE], Some(60))? {
            if dm != 0 {
                *w = rd_add(
                    *w,
                    Rd {
                        minutes: dm,
                        second: Some(0),
                        ..Rd::default()
                    },
                )?;
                return Ok(Some(true));
            }
        }
    }
    // proc_second
    if exp.len() > UNIX_LEN {
        if !has_star(&exp[SECOND]) {
            if let Some(ds) = next_nearest_diff(d.second() as i64, &exp[SECOND], Some(60))? {
                if ds != 0 {
                    *w = rd_add(
                        *w,
                        Rd {
                            seconds: ds,
                            ..Rd::default()
                        },
                    )?;
                    return Ok(Some(true));
                }
            }
        }
    } else {
        *w = rd_add(
            *w,
            Rd {
                second: Some(0),
                ..Rd::default()
            },
        )?;
    }
    Ok(Some(false))
}

/// `croniter._calc(now, expanded, nth, is_prev=False)`: the next match as whole seconds.
fn calc(tz: Tz, now: f64, exp: &[Vec<Item>], nth: &[(i64, BTreeSet<Item>)]) -> Res<i64> {
    let now = now.floor();
    if !now.is_finite() || now.abs() > 1e15 {
        return Err(Fail);
    }
    let offset = if exp.len() > UNIX_LEN { 1 } else { 60 };
    let mut dst = instant_to_wall(tz, now as i64 + offset, 0)?;
    let current_year = dst.t.year() as i64;
    let mut guard = 0u32;
    while (dst.t.year() as i64 - current_year).abs() <= MAX_YEARS_BETWEEN_MATCHES {
        guard += 1;
        if guard > 2_000_000 {
            return Err(Fail);
        }
        match procs(&mut dst, exp, nth)? {
            None => break,
            Some(true) => continue,
            Some(false) => return wall_to_secs(tz, dst),
        }
    }
    Err(Fail)
}

fn get_next(tz: Tz, exp: &Expanded, start: f64) -> Res<i64> {
    let f = &exp.fields;
    let mut result = if f[DAY][0] != Item::Star && f[DOW][0] != Item::Star {
        let mut a = f.clone();
        a[DOW] = vec![Item::Star];
        let t1 = calc(tz, start, &a, &exp.nth)?;
        a[DOW] = f[DOW].clone();
        a[DAY] = vec![Item::Star];
        let t2 = calc(tz, start, &a, &exp.nth)?;
        t1.min(t2)
    } else {
        calc(tz, start, f, &exp.nth)?
    };
    // DST handling for cron jobs spanning days (croniter's lag adjustment).
    let dtstart = float_to_wall(tz, start)?;
    let (ss, _) = split_float_ts(start)?;
    let off_s = offset_at(tz, ss)?;
    let dtresult = instant_to_wall(tz, result, 0)?;
    let off_r = offset_at(tz, result)?;
    let diff_us = (dtresult.t - dtstart.t).num_microseconds().ok_or(Fail)?;
    let lag_hours = div_1e6(diff_us as i128) / 3600.0;
    let lag = (off_r - off_s) as f64;
    let hbm = (24 - dtstart.t.hour() as i64) as f64;
    if off_r != off_s
        && ((lag > 0.0 && lag_hours.abs() >= hbm)
            || (lag < 0.0 && (3600.0 * lag_hours.abs() + lag.abs()) >= hbm * 3600.0))
    {
        let adjusted = Wall {
            t: checked(dtresult.t - Duration::seconds(off_r - off_s))?,
            fold: false,
        };
        let r2 = wall_to_secs(tz, adjusted)?;
        instant_to_wall(tz, r2, 0)?;
        result = r2;
    }
    Ok(result)
}

/// `croniter(expr, base).get_next(datetime)`, as an instant in the base's zone.
/// `None` where croniter raises (see the module docs). Sub-microsecond precision of
/// `base` is dropped (a Python datetime has none).
pub fn next_after(expr: &str, base: DateTime<Tz>) -> Option<DateTime<Tz>> {
    let tz = base.timezone();
    let utc = base.naive_utc();
    if !in_py_range(&utc) || !in_py_range(&base.naive_local()) {
        return None;
    }
    // Floor to whole microseconds (the wall-clock microsecond field), also before 1970.
    let micros = base.timestamp() as i128 * 1_000_000 + base.timestamp_subsec_micros() as i128;
    let start = div_1e6(micros);
    let exp = expand(expr).ok()?;
    let secs = get_next(tz, &exp, start).ok()?;
    tz.timestamp_opt(secs, 0).single()
}

#[cfg(test)]
mod tests {
    //! Differential test against `tests/cron_cases.jsonl`, recorded from croniter 3.0.3
    //! in the automation-service image: `is_valid(e)` and
    //! `croniter(e, base).get_next(datetime).astimezone(utc)` (or the exception).
    use super::*;
    use chrono::Utc;
    use serde_json::Value;

    fn fixture() -> Vec<Value> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("cron_cases.jsonl");
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("fixture line"))
            .collect()
    }

    #[test]
    fn regexes_compile() {
        for r in [
            &STEP_SEARCH,
            &STAR_STEP,
            &SLASH_STEP,
            &SPECIAL_DOW,
            &HASH_EXPR,
        ] {
            assert!(!r.as_str().is_empty());
        }
    }

    #[test]
    fn div_is_correctly_rounded() {
        for n in [
            0i128,
            1,
            -1,
            999_999,
            1_733_800_000_123_456,
            253_402_300_799_999_999,
            -62_135_596_800_000_001,
        ] {
            let exact = n as f64 / 1e6;
            if n.unsigned_abs() < (1u128 << 53) {
                assert_eq!(div_1e6(n), exact, "{n}");
            }
        }
        assert_eq!(div_1e6(253_402_300_799_999_999), 253_402_300_800.0);
    }

    /// Answers recorded from croniter 3.0.3 for branches the fuzz fixture never reached
    /// (base 2026-03-01T00:00:00Z; None = croniter raised).
    #[test]
    fn python_probes() {
        let base = DateTime::<Utc>::from_timestamp(1_772_323_200, 0)
            .expect("base")
            .with_timezone(&Tz::UTC);
        let cases: [(&str, bool, Option<&str>); 10] = [
            ("r(10-20)/0 * * * *", false, None),
            ("R(10-20)/0 * * * *", false, None),
            ("0 0 * * *#2", false, None),
            ("0 0 * * */2#2", false, None),
            ("0 0 * * 1-3#2", false, None),
            ("0 0 * * ?#1", false, None),
            ("0 0 1 * *#3", false, None),
            ("0 0 * * L#1", false, None),
            ("0 0 * * 1#2,*", true, Some("2026-03-09T00:00:00+00:00")),
            ("0 0 * * 5#1,1-5/2#2", false, None),
        ];
        for (e, valid, next) in cases {
            assert_eq!(is_valid(e), valid, "is_valid({e:?})");
            let got = next_after(e, base).map(|d| d.format("%Y-%m-%dT%H:%M:%S+00:00").to_string());
            assert_eq!(got.as_deref(), next, "next_after({e:?})");
        }
    }

    #[test]
    fn differential_against_python() {
        let (mut nv, mut nn, mut skipped, mut bad) = (0usize, 0usize, 0usize, Vec::new());
        for case in fixture() {
            let e = case["e"].as_str().unwrap_or("");
            let tz: Tz = case["z"].as_str().unwrap_or("UTC").parse().expect("zone");
            let us = case["t"].as_i64().expect("t");
            let base = DateTime::<Utc>::from_timestamp_micros(us)
                .expect("base")
                .with_timezone(&tz);
            match &case["v"] {
                Value::Bool(v) => {
                    nv += 1;
                    if is_valid(e) != *v {
                        bad.push(format!("is_valid({e:?}) python={v}"));
                    }
                    // croniter(e, base) raises for an invalid expression: no next time.
                    if !*v && next_after(e, base).is_some() {
                        bad.push(format!(
                            "next_after({e:?}) is Some for an invalid expression"
                        ));
                    }
                }
                _ => skipped += 1,
            }
            let Value::String(want) = &case["n"] else {
                continue;
            };
            if want == "RAND" {
                skipped += 1;
                continue;
            }
            nn += 1;
            let got = next_after(e, base).map(|d| {
                d.with_timezone(&Utc)
                    .format("%Y-%m-%dT%H:%M:%S+00:00")
                    .to_string()
            });
            let ok = match &got {
                Some(g) => g == want,
                None => want.starts_with("ERR:") || want.starts_with("NOBASE:"),
            };
            if !ok {
                bad.push(format!(
                    "next({e:?}, {} [{}]) python={want} rust={got:?}",
                    base.to_rfc3339(),
                    case["z"]
                ));
            }
        }
        for b in bad.iter().take(40) {
            eprintln!("{b}");
        }
        eprintln!("cron: {nv} is_valid + {nn} get_next cases ({skipped} random-only skipped), {} mismatches", bad.len());
        assert!(nv > 10_000 && nn > 5_000 && bad.is_empty());
    }
}
