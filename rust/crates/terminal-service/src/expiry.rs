//! ws/_expiry.py: when a time-boxed grant ends, the open session ends with it. Pure logic: the
//! session loop asks `need`, re-asks identity when told to, and feeds the answer to `finish`.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde_json::Value;

pub const WARN_SECONDS: f64 = 300.0;

#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    /// identity could not answer
    Unknown,
    /// the session's account is no longer granted ssh on this host
    Gone,
    /// still granted, by a rule with no end
    Forever,
    At(DateTime<Utc>),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Verdict {
    Warn,
    Expire,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// the deadline has passed
    AtDeadline,
    /// inside the warning window and not warned yet
    InWindow,
}

/// `datetime.fromisoformat(str(value).replace("Z", "+00:00"))`, naive = UTC; None when Python
/// would raise ValueError (or the value is falsy).
pub fn parse_until(value: &Value) -> Option<DateTime<Utc>> {
    if !crate::pyval::truthy(value) {
        return None;
    }
    let s = crate::pyval::py_str(value).replace('Z', "+00:00");
    if let Ok(d) = DateTime::parse_from_rfc3339(&s.replacen(' ', "T", 1)) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(&s, fmt) {
            return Some(Utc.from_utc_datetime(&n));
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(&s, "%Y-%m-%d") {
        return Some(Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0)?));
    }
    None
}

/// Read authz/resolve the way session creation does.
pub fn answer_from_resolve(resolve: &Value, credential_id: &str) -> Answer {
    let empty = serde_json::Map::new();
    let m = resolve.as_object().unwrap_or(&empty);
    let ids = match m.get("credential_ids") {
        Some(v) if crate::pyval::truthy(v) => v.clone(),
        _ => match m.get("credential_id") {
            Some(c) if crate::pyval::truthy(c) => Value::Array(vec![c.clone()]),
            _ => Value::Array(vec![]),
        },
    };
    let has_cred = crate::rest::py_in(credential_id, &ids).unwrap_or(false);
    let actions = m.get("actions").cloned().unwrap_or(Value::Null);
    let no_ssh = crate::pyval::truthy(&actions) && !crate::rest::py_in("ssh", &actions).unwrap_or(false);
    if !has_cred || no_ssh {
        return Answer::Gone;
    }
    match m.get("access_until").and_then(parse_until) {
        Some(d) => Answer::At(d),
        None => Answer::Forever,
    }
}

pub struct AccessDeadline {
    pub until: Option<DateTime<Utc>>,
    warned: bool,
}

impl AccessDeadline {
    pub fn new(until: Option<DateTime<Utc>>) -> Self {
        AccessDeadline { until, warned: false }
    }
    pub fn active(&self) -> bool {
        self.until.is_some()
    }

    pub fn need(&self, now: DateTime<Utc>) -> Need {
        let Some(until) = self.until else {
            return Need::Nothing;
        };
        if now >= until {
            return Need::AtDeadline;
        }
        if self.warned || ((until - now).num_milliseconds() as f64 / 1000.0) > WARN_SECONDS {
            return Need::Nothing;
        }
        Need::InWindow
    }

    pub fn finish(&mut self, need: Need, fresh: Answer, now: DateTime<Utc>) -> Option<Verdict> {
        match need {
            Need::Nothing => None,
            Need::AtDeadline => match fresh {
                Answer::Forever => {
                    self.until = None;
                    None
                }
                Answer::At(f) if f > now => self.moved(f, now),
                _ => Some(Verdict::Expire),
            },
            Need::InWindow => match fresh {
                Answer::Forever => {
                    self.until = None;
                    None
                }
                Answer::At(f) => {
                    if f <= now {
                        self.until = Some(f);
                        return Some(Verdict::Expire);
                    }
                    self.moved(f, now)
                }
                // UNKNOWN or GONE: keep the known end, tell the user; the deadline decides.
                _ => {
                    self.warned = true;
                    Some(Verdict::Warn)
                }
            },
        }
    }

    fn moved(&mut self, fresh: DateTime<Utc>, now: DateTime<Utc>) -> Option<Verdict> {
        self.until = Some(fresh);
        self.warned = ((fresh - now).num_milliseconds() as f64 / 1000.0) <= WARN_SECONDS;
        if self.warned {
            Some(Verdict::Warn)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn warns_then_expires_and_follows_extensions() {
        let now = Utc::now();
        let mut d = AccessDeadline::new(Some(now + Duration::seconds(100)));
        assert_eq!(d.need(now), Need::InWindow);
        assert_eq!(d.finish(Need::InWindow, Answer::Unknown, now), Some(Verdict::Warn));
        assert_eq!(d.need(now), Need::Nothing);
        let later = now + Duration::seconds(101);
        assert_eq!(d.need(later), Need::AtDeadline);
        assert_eq!(d.finish(Need::AtDeadline, Answer::Gone, later), Some(Verdict::Expire));
        let mut d = AccessDeadline::new(Some(now));
        assert_eq!(d.finish(Need::AtDeadline, Answer::At(now + Duration::seconds(3600)), now), None);
        assert!(d.until.unwrap() > now);
        let mut d = AccessDeadline::new(Some(now));
        assert_eq!(d.finish(Need::AtDeadline, Answer::Forever, now), None);
        assert!(!d.active());
    }

    #[test]
    fn parses_like_fromisoformat() {
        assert!(parse_until(&Value::String("2026-12-10T10:00:00Z".into())).is_some());
        assert!(parse_until(&Value::String("2026-12-10T10:00:00+05:30".into())).is_some());
        assert!(parse_until(&Value::String("2026-12-10T10:00:00".into())).is_some());
        assert!(parse_until(&Value::String("not a date".into())).is_none());
        assert!(parse_until(&Value::Null).is_none());
    }
}
