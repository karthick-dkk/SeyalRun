//! The parts of app/apptime.py the rollout engine uses: how a time is shown to people, in the
//! platform's default time zone (Asia/Kolkata unless an admin changed it). The zone is set by
//! the change-request engine's `refresh_zone` (app/changes_engine.py) through `set_zone`.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use std::sync::RwLock;

pub const DEFAULT_ZONE: &str = "Asia/Kolkata";
static ZONE: RwLock<Option<String>> = RwLock::new(None);

/// `apptime.set_zone`: an unknown or empty name falls back to the default.
pub fn set_zone(name: Option<&str>) {
    let n = name.filter(|n| !n.is_empty()).unwrap_or(DEFAULT_ZONE);
    let ok = n.parse::<Tz>().is_ok();
    *ZONE.write().unwrap_or_else(|e| e.into_inner()) = Some(if ok { n.to_string() } else { DEFAULT_ZONE.to_string() });
}

pub fn zone_name() -> String {
    ZONE.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(|| DEFAULT_ZONE.to_string())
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
