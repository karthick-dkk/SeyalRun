//! Pure helpers of `policy_engine.py` (server policy runs): labels, eligibility, the nightly
//! start time in a time zone (Python `zoneinfo` fold semantics), poll decisions, the
//! interpretation of a finished job's report and the small value rules around requests.
//! Everything that touches the database or other services stays with the orchestration code.

use crate::pystr;
use crate::pyval::{int_from_str, py_str, py_strip, truthy};
use crate::serverpolicy;
use chrono::{DateTime, Duration, NaiveDateTime, Offset, TimeZone, Utc};
use chrono_tz::Tz;
use serde_json::{Map, Value};
use std::str::FromStr;

pub const ACTION: &str = "server_policy";
pub const LIVE: [&str; 4] = ["scheduled", "queued", "awaiting_approval", "running"];
pub const OPEN_REQUEST: [&str; 2] = ["pending_approval", "approved"];
pub const DONE: [&str; 6] = [
    "success",
    "failed",
    "error",
    "cancelled",
    "rejected",
    "timeout",
];
pub const BUSY: [i64; 6] = [0, 409, 500, 502, 503, 504];
pub const MAX_TRIES: i64 = 10;
/// `RELAUNCH_AFTER` in seconds.
pub const RELAUNCH_AFTER_SECS: i64 = 60;
/// `BUSY_RETRY` in seconds (`not_before = now + BUSY_RETRY`).
pub const BUSY_RETRY_SECS: i64 = 30;
/// `MANUAL_STAGGER` in seconds (the n-th apply run is due `n * MANUAL_STAGGER` after now).
pub const MANUAL_STAGGER_SECS: i64 = 1;

pub fn is_done(status: &str) -> bool {
    DONE.contains(&status)
}

/// `exc.status in _BUSY`.
pub fn is_busy(status: i64) -> bool {
    BUSY.contains(&status)
}

// ---------------------------------------------------------------- small value rules

/// `label(policy, version)`: goes into the managed files' header comment, so only safe
/// characters.
pub fn label(policy_name: &str, version: i64) -> String {
    let replaced: String = policy_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '(' | ')' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let stripped = replaced.trim_matches(|c| matches!(c, ' ' | '.' | '-' | '(' | ')'));
    let name = if stripped.is_empty() {
        "policy"
    } else {
        stripped
    };
    format!("{} v{version}", pystr::clip(name, 100))
}

/// `clients.os_family(os_type)` (the posture-service copy): "windows" or "linux".
pub fn os_family(os_type: Option<&str>) -> &'static str {
    if os_type.unwrap_or("").to_lowercase().starts_with("win") {
        "windows"
    } else {
        "linux"
    }
}

/// `eligible(inv)`: an enabled Linux host. `inv` is the inventory host object.
pub fn eligible(inv: &Value) -> bool {
    let os = match inv.get("os_type") {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    };
    os_family(os) == "linux" && inv.get("enabled") != Some(&Value::Bool(false))
}

/// `add_event`: `by[:200]`, `detail[:4000]`.
pub fn event_fields(by: &str, detail: &str) -> (String, String) {
    (pystr::clip(by, 200), pystr::clip(detail, 4000))
}

/// `accountable()`'s result: everyone who may NOT approve applying a version, sorted and
/// without the empty string. `authors` are the `created_by` of every version up to it.
pub fn accountable_ids(
    requester: &str,
    policy_created_by: &str,
    editor_ids: &[String],
    authors: &[String],
) -> Vec<String> {
    let mut set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    set.insert(requester.to_string());
    set.insert(policy_created_by.to_string());
    set.extend(editor_ids.iter().cloned());
    set.extend(authors.iter().cloned());
    set.remove("");
    set.into_iter().collect()
}

/// `approval_of(req)`: a second admin's approval, as automation-service accepts it. None
/// when nobody (else) approved.
pub fn approval_of(
    request_id: &str,
    approved_by: Option<&str>,
    requested_by: &str,
    accountable_ids: &[String],
) -> Option<Value> {
    let by = approved_by.filter(|b| !b.is_empty())?;
    if by == requested_by {
        return None;
    }
    let mut o = Map::new();
    o.insert(
        "reference".into(),
        Value::String(pystr::clip(&format!("policy:{request_id}"), 80)),
    );
    o.insert("approved_by".into(), Value::String(by.to_string()));
    o.insert(
        "accountable_user_ids".into(),
        Value::Array(
            accountable_ids
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    Some(Value::Object(o))
}

/// `list(dict.fromkeys(host_ids))`.
pub fn dedupe_hosts(host_ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for h in host_ids {
        if !out.contains(h) {
            out.push(h.clone());
        }
    }
    out
}

/// One recent request, as `maybe_auto_fix` looks at it.
pub struct RecentRequest {
    pub host_ids: Vec<String>,
    pub status: String,
    pub kind: String,
}

/// `maybe_auto_fix`: true when an open request or an earlier auto-fix already covers the host.
pub fn auto_fix_suppressed(recent: &[RecentRequest], host_id: &str) -> bool {
    recent.iter().any(|r| {
        r.host_ids.iter().any(|h| h == host_id)
            && (OPEN_REQUEST.contains(&r.status.as_str()) || r.kind == "auto_fix")
    })
}

/// `str(timedelta(minutes=m))`.
pub fn timedelta_str(minutes: i64) -> String {
    let total = minutes * 60;
    let days = total.div_euclid(86400);
    let secs = total.rem_euclid(86400);
    let hms = format!("{}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60);
    if days == 0 {
        hms
    } else {
        format!(
            "{days} day{}, {hms}",
            if days.abs() == 1 { "" } else { "s" }
        )
    }
}

/// `_tail(run)`: the last readable lines of a job run's output, for an error message.
/// `run` is the job-run object as automation returns it (None / empty = gone).
pub fn tail(run: Option<&Value>) -> String {
    let run = match run {
        Some(r) if truthy(r) => r,
        _ => return "the job run no longer exists".into(),
    };
    let empty = Value::Array(vec![]);
    let ol = match run.get("output_lines") {
        Some(v) if truthy(v) => v,
        _ => &empty,
    };
    let lines: Vec<String> = ol
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    let t = py_str(x);
                    match t.split_once("] ") {
                        Some((_, rest)) => rest.to_string(),
                        None => t,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let lines: Vec<String> = lines
        .into_iter()
        .filter(|x| {
            !x.is_empty()
                && !x.starts_with("SEYALRUN-")
                && x.chars().count() < 400
                && x.contains(' ')
                && !(x
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
        })
        .collect();
    let from = lines.len().saturating_sub(3);
    let joined = pystr::clip(&lines[from..].join(" / "), 800);
    if joined.is_empty() {
        format!(
            "exit code {}",
            py_str(run.get("exit_code").unwrap_or(&Value::Null))
        )
    } else {
        joined
    }
}

// ---------------------------------------------------------------- nightly sweep

/// Today's start of the nightly check, as Python's aware `datetime` in the configured zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStart {
    /// The wall-clock fields (what `==` between two datetimes of one zone compares).
    pub wall: NaiveDateTime,
    /// PEP 495 `fold` (inherited from "now" in that zone by `replace`).
    pub fold: bool,
    /// The instant (`start.astimezone(UTC)`).
    pub utc: DateTime<Utc>,
    pub tz: Tz,
}

impl LocalStart {
    /// `_nightly_done == start` (same zone: wall-clock fields only, fold ignored).
    pub fn same_as(&self, other: &LocalStart) -> bool {
        self.tz == other.tz && self.wall == other.wall
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NightlyStart {
    /// POSTURE_POLICY_CHECK_TIME is empty or "off": no nightly check (Python `None`).
    Off,
    /// Unparseable time or unknown zone: Python logs
    /// `POSTURE_POLICY_CHECK_TIME/TIMEZONE is invalid: <msg>` and returns None.
    Invalid,
    /// An hour/minute outside 0..23 / 0..59: Python raises ValueError out of
    /// `nightly_start` (the tick logs "nightly policy scheduling failed").
    Crash(String),
    Start(LocalStart),
}

fn offset_secs(tz: Tz, utc: &NaiveDateTime) -> i32 {
    tz.offset_from_utc_datetime(utc).fix().local_minus_utc()
}

/// `nightly_start(day_now)` with the two settings passed in.
pub fn nightly_start(check_time: &str, timezone: &str, day_now: DateTime<Utc>) -> NightlyStart {
    let at = py_strip(check_time).to_lowercase();
    if at.is_empty() || at == "off" {
        return NightlyStart::Off;
    }
    let parts: Vec<&str> = at.split(':').collect();
    if parts.len() != 2 {
        return NightlyStart::Invalid;
    }
    let (Some(hh), Some(mm)) = (int_from_str(parts[0]), int_from_str(parts[1])) else {
        return NightlyStart::Invalid;
    };
    let zone = if timezone.is_empty() { "UTC" } else { timezone };
    let Ok(tz) = Tz::from_str(zone) else {
        return NightlyStart::Invalid;
    };
    if !(0..=23).contains(&hh) {
        return NightlyStart::Crash("hour must be in 0..23".into());
    }
    if !(0..=59).contains(&mm) {
        return NightlyStart::Crash("minute must be in 0..59".into());
    }
    let now_naive = day_now.naive_utc();
    let local_now = now_naive + Duration::seconds(offset_secs(tz, &now_naive) as i64);
    // fold of "now" in the zone: 1 in the second pass through an overlap.
    let fold = match tz.offset_from_local_datetime(&local_now) {
        chrono::LocalResult::Ambiguous(_, later) => {
            later.fix().local_minus_utc() == offset_secs(tz, &now_naive)
        }
        _ => false,
    };
    let wall = local_now
        .date()
        .and_hms_opt(hh as u32, mm as u32, 0)
        .expect("range checked");
    let off = match tz.offset_from_local_datetime(&wall) {
        chrono::LocalResult::Single(o) => o.fix().local_minus_utc(),
        chrono::LocalResult::Ambiguous(first, later) => {
            if fold {
                later.fix().local_minus_utc()
            } else {
                first.fix().local_minus_utc()
            }
        }
        chrono::LocalResult::None => {
            // A time that does not exist: fold 0 uses the offset before the gap, fold 1 after.
            let before = offset_secs(tz, &(wall - Duration::days(1)));
            let after = offset_secs(tz, &(wall + Duration::days(1)));
            if fold {
                after
            } else {
                before
            }
        }
    };
    let utc = DateTime::<Utc>::from_naive_utc_and_offset(wall - Duration::seconds(off as i64), Utc);
    NightlyStart::Start(LocalStart {
        wall,
        fold,
        utc,
        tz,
    })
}

/// The early exits of `schedule_nightly`, as "should the sweep run now": false when `at` is
/// before today's start or tonight's sweep was already scheduled (`_nightly_done == start`).
pub fn nightly_due(at: DateTime<Utc>, start: &LocalStart, done: Option<&LocalStart>) -> bool {
    !(at < start.utc || done.is_some_and(|d| d.same_as(start)))
}

// ---------------------------------------------------------------- poll / finish

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollAction {
    /// The follower died, not the operation: status "scheduled", `not_before = now`,
    /// `job_run_id = None` (same token, so the host re-attaches or just checks again).
    Relaunch,
    /// `_fail(session, run, message)`.
    Fail(String),
    /// Not finished: set `run.status` to this.
    Status(&'static str),
    /// Terminal: call `finish_outcome`.
    Finish,
}

fn val_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(|x| x.as_str())
}

/// The branches of `poll()` after the job run was fetched (`None` = the job run no longer
/// exists). `started` is `aware(run.started_at) or aware(run.created_at) or now()`.
pub fn poll_decision(
    job: Option<&Value>,
    tries: i64,
    started: DateTime<Utc>,
    now: DateTime<Utc>,
    timeout_minutes: i64,
) -> PollAction {
    let status = job.and_then(|j| val_str(j.get("status")));
    if let Some(j) = job {
        let live = j.get("live").is_some_and(truthy);
        let orphaned = matches!(status, Some("pending") | Some("running"))
            && !live
            && now - started > Duration::seconds(RELAUNCH_AFTER_SECS);
        if (orphaned || matches!(status, Some("error") | Some("timeout"))) && tries < MAX_TRIES {
            return PollAction::Relaunch;
        }
        if !status.is_some_and(is_done) {
            if status != Some("pending_approval")
                && now - started > Duration::minutes(timeout_minutes)
            {
                return PollAction::Fail(format!(
                    "no result after {}; check the run in automation",
                    timedelta_str(timeout_minutes)
                ));
            }
            return PollAction::Status(match status {
                Some("pending_approval") => "awaiting_approval",
                Some("running") => "running",
                _ => "queued",
            });
        }
    }
    PollAction::Finish
}

/// What `_set_host` writes to the host's compliance row.
#[derive(Debug, Clone, PartialEq)]
pub struct HostUpdate {
    pub status: String,
    pub items: Vec<Value>,
    /// None = leave the row's unmanaged list as it is.
    pub unmanaged: Option<Vec<Value>>,
    /// Already clipped to 4000 characters.
    pub error: String,
    pub applied: bool,
}

/// What `_finish` / `_fail` decide for a finished job run.
#[derive(Debug, Clone, PartialEq)]
pub struct Finished {
    /// `run.status`: "ok" or "failed".
    pub run_status: &'static str,
    /// `run.error` (clipped to 4000 characters when it came from `_fail`).
    pub run_error: String,
    /// `run.result`; None when the run failed before a report was read (Python leaves the
    /// column as it was).
    pub run_result: Option<Value>,
    pub host: HostUpdate,
    /// For apply runs: (event, detail) for `add_event` (event not yet in `by`).
    pub apply_event: Option<(&'static str, String)>,
}

fn failed(error: &str) -> Finished {
    let e = pystr::clip(error, 4000);
    Finished {
        run_status: "failed",
        run_error: e.clone(),
        run_result: None,
        host: HostUpdate {
            status: "error".into(),
            items: vec![],
            unmanaged: None,
            error: e,
            applied: false,
        },
        apply_event: None,
    }
}

fn eq_int(v: Option<&Value>, n: i64) -> bool {
    match v {
        Some(Value::Number(x)) => {
            x.as_i64() == Some(n) || (x.is_f64() && x.as_f64() == Some(n as f64))
        }
        _ => false,
    }
}

fn first(v: &Value, key: &str, n: usize) -> Vec<Value> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().take(n).cloned().collect())
        .unwrap_or_default()
}

/// `_finish(session, run, job)`: `kind` is "check" or "apply", `version` the run's version.
pub fn finish_outcome(kind: &str, version: i64, job: Option<&Value>) -> Finished {
    let lines: Vec<Value> = match job.and_then(|j| j.get("output_lines")) {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    let rep = match serverpolicy::parse_report_values(&lines) {
        Ok(r) => r,
        Err(exc) => {
            let jt = job.filter(|j| truthy(j));
            let jstatus = jt.and_then(|j| val_str(j.get("status")));
            let mut reason = match jt {
                Some(j) => tail(Some(j)),
                None => "the job run no longer exists".into(),
            };
            if jstatus == Some("success") {
                reason = exc.0.clone();
            }
            if matches!(jstatus, Some("rejected") | Some("cancelled")) {
                reason = format!("the run was {} in automation", jstatus.unwrap_or(""));
            }
            return failed(&reason);
        }
    };
    let job = job.expect("a report implies a job");
    let status = serverpolicy::report_status(&rep);
    let items: Vec<Value> = rep["items"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|i| i.get("status").and_then(|s| s.as_str()) != Some("ok"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let changed = rep["changed"].clone();
    let mut result = Map::new();
    result.insert("status".into(), Value::String(status.into()));
    result.insert("changed".into(), changed.clone());
    result.insert("changes".into(), Value::Array(first(&rep, "changes", 500)));
    result.insert("backup".into(), rep["backup"].clone());
    result.insert(
        "exit_code".into(),
        job.get("exit_code").cloned().unwrap_or(Value::Null),
    );
    result.insert(
        "items".into(),
        Value::Array(items.iter().take(500).cloned().collect()),
    );
    let ok = val_str(job.get("status")) == Some("success");
    let run_error = if ok {
        String::new()
    } else if eq_int(job.get("exit_code"), 65) {
        "refused: nothing was changed".into()
    } else if eq_int(job.get("exit_code"), 3) {
        "applied, but the host still differs from the policy".into()
    } else {
        tail(Some(job))
    };
    let unmanaged_all = first(&rep, "unmanaged", usize::MAX);
    let unmanaged = if !unmanaged_all.is_empty() || kind == "check" {
        Some(unmanaged_all.into_iter().take(500).collect())
    } else {
        None
    };
    let applied = truthy(&changed);
    let apply_event = (kind == "apply").then(|| {
        let backup = rep["backup"].as_str().unwrap_or("");
        let mut detail = format!("v{version}: {} change(s)", py_str(&changed));
        if !run_error.is_empty() {
            detail.push_str(&format!("; {run_error}"));
        }
        if !backup.is_empty() {
            detail.push_str(&format!("; backups in {backup}"));
        }
        (if ok { "applied" } else { "apply_failed" }, detail)
    });
    Finished {
        run_status: if ok { "ok" } else { "failed" },
        run_error: run_error.clone(),
        run_result: Some(Value::Object(result)),
        host: HostUpdate {
            status: status.into(),
            items: items.into_iter().take(500).collect(),
            unmanaged,
            error: pystr::clip(&run_error, 4000),
            applied,
        },
        apply_event,
    }
}

/// `_set_host`'s change event: `(event, detail)` when the host's status changed.
pub fn host_event(
    before: &str,
    status: &str,
    kind: &str,
    trigger: &str,
    version: i64,
    error: &str,
) -> Option<(String, String)> {
    if before == status {
        return None;
    }
    let mut detail = format!("{kind} ({trigger}) v{version}");
    if !error.is_empty() {
        detail.push_str(&format!(": {}", pystr::clip(error, 300)));
    }
    Some((format!("host_{status}"), detail))
}

/// `_fail`'s run update (for the poll/dispatch paths): the message as stored.
pub fn fail_outcome(error: &str) -> Finished {
    failed(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyval::dumps_db;

    fn data() -> Value {
        serde_json::from_str(include_str!("../testdata/spol/pure.json")).expect("testdata")
    }

    fn dt(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn naive(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap()
    }

    fn strs(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn small_helpers_match_python() {
        let d = data();
        for r in d["label"].as_array().unwrap() {
            assert_eq!(
                label(r[0].as_str().unwrap(), r[1].as_i64().unwrap()),
                r[2].as_str().unwrap(),
                "{r}"
            );
        }
        for r in d["eligible"].as_array().unwrap() {
            assert_eq!(eligible(&r[0]), r[1].as_bool().unwrap(), "{r}");
        }
        for r in d["approval"].as_array().unwrap() {
            let acc = r[3].as_array().map(|_| strs(&r[3])).unwrap_or_default();
            let got = approval_of(
                r[0].as_str().unwrap(),
                r[1].as_str(),
                r[2].as_str().unwrap(),
                &acc,
            );
            // accountable_ids None in Python is `list(None or [])` = []
            assert_eq!(got.unwrap_or(Value::Null), r[4], "{r}");
        }
        for r in d["accountable"].as_array().unwrap() {
            let got = accountable_ids(
                r[0].as_str().unwrap(),
                r[1].as_str().unwrap(),
                &strs(&r[2]),
                &strs(&r[3]),
            );
            assert_eq!(got, strs(&r[4]));
        }
        for r in d["timedelta"].as_array().unwrap() {
            assert_eq!(
                timedelta_str(r[0].as_i64().unwrap()),
                r[1].as_str().unwrap()
            );
        }
        for r in d["tail"].as_array().unwrap() {
            let run = if r[0].is_null() { None } else { Some(&r[0]) };
            assert_eq!(tail(run), r[1].as_str().unwrap(), "{r}");
        }
    }

    /// Zones whose rules differ between the tz database the Python reference ran with and the
    /// one compiled into chrono-tz (a data difference, not a logic one): see KNOWN-DIFFs.
    const TZDB_DRIFT: &[&str] = &["Africa/Casablanca", "America/Havana", "EST", "EST5EDT"];

    fn start_of(c: &Value, now: &str) -> NightlyStart {
        nightly_start(c["t"].as_str().unwrap(), c["z"].as_str().unwrap(), dt(now))
    }

    fn drift_zone(c: &Value) -> bool {
        TZDB_DRIFT.contains(&c["z"].as_str().unwrap())
    }

    #[test]
    fn nightly_start_matches_python_zoneinfo() {
        let d = data();
        let (mut starts, mut folds, mut other) = (0, 0, 0);
        let mut mismatched = std::collections::BTreeSet::new();
        for c in d["nightly"].as_array().unwrap() {
            let got = start_of(c, c["now"].as_str().unwrap());
            let ok = match &c["out"] {
                Value::String(s) if s == "off" => got == NightlyStart::Off,
                Value::String(s) if s == "invalid" => got == NightlyStart::Invalid,
                Value::Object(o) if o.contains_key("crash") => {
                    other += 1;
                    let m = o["crash"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("ValueError: ")
                        .unwrap();
                    got == NightlyStart::Crash(m.into())
                }
                Value::Object(o) => match &got {
                    NightlyStart::Start(s) => {
                        let same = s.wall == naive(o["wall"].as_str().unwrap())
                            && s.fold == (o["fold"].as_i64().unwrap() == 1)
                            && s.utc == dt(o["utc"].as_str().unwrap());
                        if same {
                            starts += 1;
                            folds += usize::from(s.fold);
                        }
                        same
                    }
                    _ => false,
                },
                _ => false,
            };
            if !ok {
                mismatched.insert(c["z"].as_str().unwrap().to_string());
            }
        }
        eprintln!("nightly: {starts} starts ({folds} fold=1), {other} crashes, tzdb-drift zones {mismatched:?}");
        assert!(starts > 1000 && folds > 10);
        assert!(
            mismatched.iter().all(|z| TZDB_DRIFT.contains(&z.as_str())),
            "unexpected zone mismatches {mismatched:?}"
        );
    }

    #[test]
    fn nightly_due_matches_python() {
        let d = data();
        for c in d["due"].as_array().unwrap() {
            if drift_zone(c) {
                continue;
            }
            let NightlyStart::Start(start) = start_of(c, c["now"].as_str().unwrap()) else {
                panic!("{c}")
            };
            let done = match c["done"].as_str().unwrap() {
                "none" => None,
                "same" | "same_fold" => Some(start.clone()),
                _ => match start_of(c, c["done_now"].as_str().unwrap()) {
                    NightlyStart::Start(s) => Some(s),
                    o => panic!("{o:?}"),
                },
            };
            let got = nightly_due(dt(c["at"].as_str().unwrap()), &start, done.as_ref());
            assert_eq!(got, c["out"].as_bool().unwrap(), "{c}");
        }
    }

    #[test]
    fn poll_and_finish_match_python() {
        let d = data();
        let now = dt("2026-12-10T09:00:00+00:00");
        let (mut n_fin, mut n_fail, mut n_relaunch, mut n_status) = (0, 0, 0, 0);
        for s in d["sims"].as_array().unwrap() {
            let out = &s["out"];
            assert!(out.get("crash").is_none(), "{s}");
            let job = match &s["job"] {
                Value::Null => None,
                j => Some(j),
            };
            let off = s["off"].as_i64().unwrap();
            let started = now - Duration::seconds(off);
            let act = poll_decision(
                job,
                s["tries"].as_i64().unwrap(),
                started,
                now,
                s["tmo"].as_i64().unwrap(),
            );
            let ctx = format!("{s}");
            let status = out["status"].as_str().unwrap();
            match act {
                PollAction::Relaunch => {
                    assert_eq!(status, "scheduled", "{ctx}");
                    assert_eq!(out["not_before"], "2026-12-10T09:00:00+00:00", "{ctx}");
                    assert!(out["job_run_id"].is_null(), "{ctx}");
                    n_relaunch += 1;
                }
                PollAction::Status(st) => {
                    assert_eq!(status, st, "{ctx}");
                    assert_eq!(out["finished"], false, "{ctx}");
                    n_status += 1;
                }
                PollAction::Fail(msg) => {
                    assert_eq!(status, "failed", "{ctx}");
                    check_finished(&fail_outcome(&msg), out, s, &ctx);
                    n_fail += 1;
                }
                PollAction::Finish => {
                    let f = finish_outcome(
                        s["kind"].as_str().unwrap(),
                        s["ver"].as_i64().unwrap(),
                        job,
                    );
                    check_finished(&f, out, s, &ctx);
                    n_fin += 1;
                }
            }
        }
        eprintln!("poll: finish {n_fin}, fail {n_fail}, relaunch {n_relaunch}, status {n_status}");
        assert!(n_fin > 200 && n_fail > 5 && n_relaunch > 20 && n_status > 50);
    }

    fn check_finished(f: &Finished, out: &Value, s: &Value, ctx: &str) {
        assert_eq!(f.run_status, out["status"].as_str().unwrap(), "{ctx}");
        assert_eq!(f.run_error, out["error"].as_str().unwrap(), "{ctx}");
        assert_eq!(out["finished"], true, "{ctx}");
        match &f.run_result {
            Some(r) => assert_eq!(dumps_db(r), dumps_db(&out["result"]), "{ctx}"),
            None => assert_eq!(out["result"], serde_json::json!({}), "{ctx}"),
        }
        let h = &out["host"];
        assert_eq!(f.host.status, h["status"].as_str().unwrap(), "{ctx}");
        assert_eq!(f.host.error, h["error"].as_str().unwrap(), "{ctx}");
        assert_eq!(f.host.applied, h["applied"].as_bool().unwrap(), "{ctx}");
        assert_eq!(
            dumps_db(&Value::Array(f.host.items.clone())),
            dumps_db(&h["items"]),
            "{ctx}"
        );
        assert_eq!(
            dumps_db(&Value::Array(f.host.unmanaged.clone().unwrap_or_default())),
            dumps_db(&h["unmanaged"]),
            "{ctx}"
        );
        let mut events: Vec<(String, String)> = vec![];
        if let Some(e) = host_event(
            "unknown",
            &f.host.status,
            s["kind"].as_str().unwrap(),
            s["trig"].as_str().unwrap(),
            s["ver"].as_i64().unwrap(),
            &f.host.error,
        ) {
            events.push(e);
        }
        if let Some((e, dtl)) = &f.apply_event {
            events.push((e.to_string(), dtl.clone()));
        }
        let want: Vec<(String, String)> = out["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().into(), e[1].as_str().unwrap().into()))
            .collect();
        assert_eq!(events, want, "{ctx}");
    }

    #[test]
    fn value_rules() {
        let rr = |h: &[&str], st: &str, k: &str| RecentRequest {
            host_ids: h.iter().map(|s| s.to_string()).collect(),
            status: st.into(),
            kind: k.into(),
        };
        assert!(auto_fix_suppressed(&[rr(&["a"], "approved", "fix")], "a"));
        assert!(auto_fix_suppressed(&[rr(&["a"], "done", "auto_fix")], "a"));
        assert!(!auto_fix_suppressed(&[rr(&["a"], "done", "fix")], "a"));
        assert!(!auto_fix_suppressed(&[rr(&["b"], "approved", "fix")], "a"));
        assert_eq!(
            dedupe_hosts(&["b".into(), "a".into(), "b".into()]),
            vec!["b", "a"]
        );
        assert_eq!(
            event_fields(&"x".repeat(300), &"y".repeat(5000)).1.len(),
            4000
        );
        assert!(is_busy(0) && is_busy(502) && !is_busy(404));
    }
}
