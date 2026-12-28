//! How SeyalRun shows a time (app/apptime.py): in the platform's default time zone (IST unless
//! an admin changed it). Times are stored and compared in UTC; only text for people goes
//! through here. The zone is a process-wide cache the change engine refreshes.

use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use std::sync::Mutex;
use std::time::Instant;

pub const DEFAULT_ZONE: &str = "Asia/Kolkata";

struct Cache {
    zone: String,
    at: Option<Instant>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache { zone: String::new(), at: None });

fn valid(name: &str) -> bool {
    name.parse::<Tz>().is_ok()
}

pub fn set_zone(name: Option<&str>) {
    let n = name.filter(|s| !s.is_empty()).unwrap_or(DEFAULT_ZONE);
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    g.zone = if valid(n) { n.to_string() } else { DEFAULT_ZONE.to_string() };
    g.at = Some(Instant::now());
}

pub fn zone_name() -> String {
    let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if g.zone.is_empty() { DEFAULT_ZONE.to_string() } else { g.zone.clone() }
}

/// Never set (monotonic "at" 0.0 in Python) counts as stale.
pub fn stale(max_age_s: f64) -> bool {
    let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match g.at {
        None => true,
        Some(t) => t.elapsed().as_secs_f64() > max_age_s,
    }
}

pub fn zone() -> Tz {
    zone_name().parse::<Tz>().unwrap_or(chrono_tz::Asia::Kolkata)
}

pub fn local(dt: &DateTime<Utc>) -> DateTime<Tz> {
    dt.with_timezone(&zone())
}

fn abbr_of(d: &DateTime<Tz>) -> String {
    let name = d.format("%Z").to_string();
    if !name.is_empty() && !name.starts_with('+') && !name.starts_with('-') {
        name
    } else {
        zone_name()
    }
}

/// 'IST' for Asia/Kolkata; the zone's own abbreviation elsewhere.
pub fn abbr(dt: Option<&DateTime<Utc>>) -> String {
    let d = local(&dt.copied().unwrap_or_else(Utc::now));
    abbr_of(&d)
}

pub const DEFAULT_PATTERN: &str = "%a %d %b %Y, %H:%M";

pub fn fmt(dt: Option<&DateTime<Utc>>, pattern: &str) -> String {
    let Some(dt) = dt else { return String::new() };
    let d = local(dt);
    format!("{} {}", d.format(pattern), abbr_of(&d))
}

pub fn fmt_range(start: Option<&DateTime<Utc>>, end: Option<&DateTime<Utc>>) -> String {
    let Some(start) = start else { return String::new() };
    let Some(end) = end else { return fmt(Some(start), DEFAULT_PATTERN) };
    let (s, e) = (local(start), local(end));
    if s.date_naive() == e.date_naive() {
        return format!("{}\u{2013}{} {}", s.format("%a %d %b %Y, %H:%M"), e.format("%H:%M"), abbr_of(&s));
    }
    format!("{} \u{2013} {}", fmt(Some(start), DEFAULT_PATTERN), fmt(Some(end), DEFAULT_PATTERN))
}

/// `naive.replace(tzinfo=zone())` (fold=0: the earlier of two, the pre-gap offset in a gap).
pub fn attach_zone(n: &NaiveDateTime) -> DateTime<FixedOffset> {
    let tz = zone();
    let r = tz.from_local_datetime(n);
    let d = match r {
        chrono::LocalResult::Single(d) => d,
        chrono::LocalResult::Ambiguous(a, _) => a,
        chrono::LocalResult::None => {
            // Python keeps the wall time and uses the offset before the gap
            let before = tz.from_utc_datetime(&(*n - chrono::Duration::hours(3)));
            let off = before.offset().fix();
            return off.from_local_datetime(n).single().unwrap_or_else(|| off.from_utc_datetime(n));
        }
    };
    d.fixed_offset()
}

use chrono::Offset;
