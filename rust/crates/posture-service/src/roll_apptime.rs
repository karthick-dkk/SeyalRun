//! The parts of app/apptime.py the rollout engine uses: how a time is shown to people, in the
//! platform's default time zone (Asia/Kolkata unless an admin changed it). The zone is set by
//! the change-request engine's `refresh_zone` (app/changes_engine.py) through `set_zone`.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;

pub const DEFAULT_ZONE: &str = "Asia/Kolkata";

/// `apptime.set_zone`: Python has one apptime module, so the zone lives in the change-request
/// engine's copy (refreshed by `refresh_zone`); this one only reads it.
#[allow(dead_code)]
pub fn set_zone(name: Option<&str>) {
    crate::changes_core::apptime::set_zone(name)
}

pub fn zone_name() -> String {
    crate::changes_core::apptime::zone_name()
}

fn zone() -> Tz {
    zone_name().parse::<Tz>().unwrap_or(chrono_tz::Asia::Kolkata)
}

/// `apptime.fmt(dt, pattern)`: local time with the pattern, then the zone abbreviation
/// ('IST'), or the zone name where the zone has only a numeric one.
pub fn fmt(dt: Option<DateTime<Utc>>, pattern: &str) -> String {
    let Some(dt) = dt else { return String::new() };
    let d = dt.with_timezone(&zone());
    let name = d.format("%Z").to_string();
    let abbr = if !name.is_empty() && !name.starts_with('+') && !name.starts_with('-') { name } else { zone_name() };
    format!("{} {}", d.format(pattern), abbr)
}
