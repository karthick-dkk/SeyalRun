//! Patch rollout decisions: pure functions, no database and no network.
//!
//! Port of `app/rollout_core.py`. Windows, wave planning, package selection, pre/post
//! checks and verification. Dict-shaped values (configs, plans, check results, change
//! records) are `serde_json` objects with the key order of the Python dicts, because they
//! are stored in JSON columns and compared byte for byte.
//!
//! Inputs are expected to have the shapes the Python service produces (strings where it
//! has strings). Where Python would raise `KeyError`/`TypeError` on a malformed input the
//! functions here treat the missing/ill-typed value as absent instead of panicking.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

use chrono::{
    DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveDateTime, Offset, TimeZone, Utc,
};
use chrono_tz::Tz;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::pystr;
use crate::pyval::{py_str, truthy};

/// A JSON object with insertion order preserved (a Python `dict`).
pub type Obj = Map<String, Value>;

pub const SCOPES: [&str; 4] = ["security", "all", "findings", "packages"];
pub const REBOOT_POLICIES: [&str; 3] = ["never", "if_required", "always"];
pub const ZABBIX_MODES: [&str; 3] = ["off", "optional", "required"];
/// exact: install the approved version or fail. at_least: whatever the mirror has by then.
pub const VERSION_MODES: [&str; 2] = ["exact", "at_least"];
pub const PROXY_FAMILIES: [&str; 3] = ["apt", "dnf", "zypper"];

/// `DEFAULTS` of the Python module (key order matters: it is the order of every config).
pub fn defaults() -> &'static Obj {
    static D: OnceLock<Obj> = OnceLock::new();
    D.get_or_init(|| {
        let v = json!({
            "scope": "security", "versions": "exact", "include": [], "exclude": [], "reboot": "if_required",
            "canary_size": 3, "second_percent": 10, "batch_size": 50, "concurrency": 25,
            "max_failures": 0, "soak_minutes": 10, "reboot_wait_seconds": 900,
            "min_free_mb_root": 1024, "min_free_mb_boot": 100, "block_on_sessions": false,
            "health_urls": [], "ignore_services": [], "cluster_group_ids": [],
            "zabbix": "optional", "zabbix_min_severity": 3, "rollback_on_failure": false,
            "drain_template_id": null, "undrain_template_id": null,
            "pre_checks": false, "post_checks": false,
            "pre_health": true, "post_health": true, "health_status": 200, "health_retries": 3,
            "pre_cluster": true, "pre_repo_reachable": true,
            "pre_playbook_id": null, "pre_playbook_timeout": 5, "post_playbook_id": null, "post_playbook_timeout": 10,
            "proxy": "host", "proxy_families": ["apt", "dnf", "zypper"], "proxy_remove_after": false,
        });
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    })
}

const INT_RANGES: [(&str, i128, i128); 14] = [
    ("canary_size", 1, 100),
    ("second_percent", 1, 100),
    ("batch_size", 1, 500),
    ("concurrency", 1, 100),
    ("max_failures", 0, 1000),
    ("soak_minutes", 0, 1440),
    ("reboot_wait_seconds", 60, 3000),
    ("min_free_mb_root", 0, 1_000_000),
    ("min_free_mb_boot", 0, 1_000_000),
    ("zabbix_min_severity", 0, 5),
    ("health_status", 100, 599),
    ("health_retries", 0, 10),
    ("pre_playbook_timeout", 1, 120),
    ("post_playbook_timeout", 1, 120),
];

/// The request cannot become a safe plan; the message is shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError(pub String);

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlanError {}

/// A run's output payload is missing, damaged or incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadError(pub String);

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PayloadError {}

fn plan_err<T>(msg: impl Into<String>) -> Result<T, PlanError> {
    Err(PlanError(msg.into()))
}

fn payload_err<T>(msg: &str) -> Result<T, PayloadError> {
    Err(PayloadError(msg.to_string()))
}

// ── Python character classes ─────────────────────────────────────────────────

/// Zero digit of every Unicode decimal-digit block (`Nd`), Unicode 15.0 as in CPython 3.12.
#[rustfmt::skip]
const ND_ZEROS: &[u32] = &[
    0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0,
    0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620,
    0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0,
    0x112f0, 0x11450, 0x114d0, 0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50,
    0x16a60, 0x16ac0, 0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950,
    0x1fbf0,
];
/// Characters for which `str.isdigit()` is true but `str.isdecimal()` is not (`int()` refuses them).
const OTHER_DIGITS: &[(u32, u32)] = &[
    (0xb2, 0xb3),
    (0xb9, 0xb9),
    (0x1369, 0x1371),
    (0x19da, 0x19da),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247c),
    (0x2488, 0x2490),
    (0x24ea, 0x24ea),
    (0x24f5, 0x24fd),
    (0x24ff, 0x24ff),
    (0x2776, 0x277e),
    (0x2780, 0x2788),
    (0x278a, 0x2792),
    (0x10a40, 0x10a43),
    (0x10e60, 0x10e68),
    (0x11052, 0x1105a),
    (0x1f100, 0x1f10a),
];

/// Value of a Unicode decimal digit (what `\d` matches and `int()` accepts).
fn nd_value(c: char) -> Option<u32> {
    let cp = c as u32;
    let idx = ND_ZEROS.partition_point(|&z| z <= cp);
    if idx == 0 {
        return None;
    }
    let d = cp - ND_ZEROS[idx - 1];
    (d < 10).then_some(d)
}

/// `str.isdigit()` of one character.
fn is_py_digit(c: char) -> bool {
    nd_value(c).is_some()
        || OTHER_DIGITS
            .iter()
            .any(|&(a, b)| (a..=b).contains(&(c as u32)))
}

/// `s.isdigit()`.
fn py_isdigit(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_py_digit)
}

/// `int(s)` of a string whose characters all satisfy `isdigit()`: the ASCII digits without
/// leading zeros, or `None` where Python raises `ValueError` (non-decimal digits such as
/// `²`, or more than 4300 digits).
fn digits_to_dec(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        out.push(char::from_digit(nd_value(c)?, 10)?);
    }
    if out.len() > 4300 {
        return None;
    }
    let t = out.trim_start_matches('0');
    Some(if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    })
}

// ── config ───────────────────────────────────────────────────────────────────

/// An exact Python `int` JSON value (not a bool, no fraction or exponent). Integers beyond
/// `i128` saturate: they are out of every range this module checks.
fn int_of(v: &Value) -> Option<i128> {
    match v {
        Value::Number(n) => {
            let s = n.to_string();
            if s.bytes().all(|b| b == b'-' || b.is_ascii_digit()) && !s.is_empty() {
                Some(s.parse::<i128>().unwrap_or(if s.starts_with('-') {
                    i128::MIN
                } else {
                    i128::MAX
                }))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// `_GLOB`: `[A-Za-z0-9*?][A-Za-z0-9._+*?-]{0,199}\Z`.
fn glob_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 200
        && (is_alnum(b[0]) || b[0] == b'*' || b[0] == b'?')
        && b[1..]
            .iter()
            .all(|&c| is_alnum(c) || b"._+*?-".contains(&c))
}

/// `_UNIT`: `[A-Za-z0-9@*?][A-Za-z0-9:_.@*?\\-]{0,199}\Z`.
fn unit_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 200
        && (is_alnum(b[0]) || b"@*?".contains(&b[0]))
        && b[1..]
            .iter()
            .all(|&c| is_alnum(c) || b":_.@*?\\-".contains(&c))
}

/// `_ID`: `[A-Za-z0-9-]{1,36}\Z`.
fn id_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 36 && b.iter().all(|&c| is_alnum(c) || c == b'-')
}

/// `_HEALTH`: `https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+?&=-]*)?\Z`
/// (`\d` is any Unicode decimal digit).
fn health_ok(s: &str) -> bool {
    let rest = match s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        Some(r) => r,
        None => return false,
    };
    let host_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .unwrap_or(rest.len());
    if host_end == 0 {
        return false;
    }
    let mut rest = &rest[host_end..];
    if let Some(after) = rest.strip_prefix(':') {
        let digits = after.chars().take_while(|&c| nd_value(c).is_some()).count();
        if !(1..=5).contains(&digits) {
            return false;
        }
        let skip: usize = after.chars().take(digits).map(char::len_utf8).sum();
        rest = &after[skip..];
    }
    if rest.is_empty() {
        return true;
    }
    match rest.strip_prefix('/') {
        Some(path) => path
            .bytes()
            .all(|c| is_alnum(c) || b"._~/%+?&=-".contains(&c)),
        None => false,
    }
}

fn is_bool(v: &Value) -> bool {
    matches!(v, Value::Bool(_))
}

fn str_in(v: &Value, allowed: &[&str]) -> bool {
    v.as_str().is_some_and(|s| allowed.contains(&s))
}

/// Defaults + validation. Unknown keys are refused: a misspelt safety setting that is
/// silently ignored is worse than an error.
pub fn normalise_config(raw: &Obj) -> Result<Obj, PlanError> {
    let d = defaults();
    let mut unknown: Vec<&str> = raw
        .keys()
        .filter(|k| !d.contains_key(*k))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return plan_err(format!("unknown setting(s): {}", unknown.join(", ")));
    }
    let mut cfg = d.clone();
    for (k, v) in raw {
        cfg.insert(k.clone(), v.clone());
    }
    for (key, lo, hi) in INT_RANGES {
        let ok = int_of(&cfg[key]).is_some_and(|i| lo <= i && i <= hi);
        if !ok {
            return plan_err(format!("{key} must be a whole number from {lo} to {hi}"));
        }
    }
    for (key, allowed) in [
        ("scope", &SCOPES[..]),
        ("reboot", &REBOOT_POLICIES[..]),
        ("zabbix", &ZABBIX_MODES[..]),
        ("versions", &VERSION_MODES[..]),
    ] {
        if !str_in(&cfg[key], allowed) {
            return plan_err(format!("{key} must be one of {}", allowed.join(", ")));
        }
    }
    for key in [
        "block_on_sessions",
        "rollback_on_failure",
        "pre_checks",
        "post_checks",
        "pre_health",
        "post_health",
        "pre_cluster",
        "pre_repo_reachable",
        "proxy_remove_after",
    ] {
        if !is_bool(&cfg[key]) {
            return plan_err(format!("{key} must be true or false"));
        }
    }
    type Check = fn(&str) -> bool;
    let lists: [(&str, Check, usize); 5] = [
        ("include", glob_ok, 500),
        ("exclude", glob_ok, 500),
        ("ignore_services", unit_ok, 100),
        ("health_urls", health_ok, 10),
        ("cluster_group_ids", id_ok, 100),
    ];
    for (key, rx, limit) in lists {
        let ok = match &cfg[key] {
            Value::Array(a) => a.len() <= limit && a.iter().all(|x| x.as_str().is_some_and(rx)),
            _ => false,
        };
        if !ok {
            return plan_err(format!("{key} has an invalid entry"));
        }
        if let Value::Array(a) = &cfg[key] {
            let mut seen = HashSet::new();
            let dedup: Vec<Value> = a
                .iter()
                .filter(|x| seen.insert(x.as_str().unwrap_or_default()))
                .cloned()
                .collect();
            cfg.insert(key.to_string(), Value::Array(dedup));
        }
    }
    for key in ["drain_template_id", "undrain_template_id"] {
        if !cfg[key].is_null() && !cfg[key].as_str().is_some_and(id_ok) {
            return plan_err(format!("{key} is invalid"));
        }
    }
    if !cfg["pre_playbook_id"].is_null() && !cfg["pre_playbook_id"].as_str().is_some_and(id_ok) {
        return plan_err("pre_playbook_id is invalid");
    }
    let pp = cfg["post_playbook_id"].clone();
    if !pp.is_null() && !pp.as_str().is_some_and(|s| s == "same" || id_ok(s)) {
        return plan_err("post_playbook_id is invalid");
    }
    if pp.as_str() == Some("same") && !truthy(&cfg["pre_playbook_id"]) {
        return plan_err("post_playbook_id 'same' needs a pre-check playbook");
    }
    if !cfg["proxy"]
        .as_str()
        .is_some_and(|s| s == "host" || s == "none" || id_ok(s))
    {
        return plan_err("proxy must be 'host', 'none' or a proxy id");
    }
    let fams: Vec<&str> = match &cfg["proxy_families"] {
        Value::Array(a) if a.iter().all(|f| str_in(f, &PROXY_FAMILIES)) => {
            a.iter().filter_map(Value::as_str).collect()
        }
        _ => return plan_err("proxy_families must list apt, dnf or zypper"),
    };
    let ordered: Vec<Value> = PROXY_FAMILIES
        .iter()
        .filter(|f| fams.contains(f))
        .map(|f| json!(f))
        .collect();
    cfg.insert("proxy_families".to_string(), Value::Array(ordered));
    if truthy(&cfg["drain_template_id"]) != truthy(&cfg["undrain_template_id"]) {
        return plan_err("set both the drain and the undrain template, or neither");
    }
    if cfg["scope"].as_str() == Some("packages") && !truthy(&cfg["include"]) {
        return plan_err("scope 'packages' needs at least one package in include");
    }
    Ok(cfg)
}

/// A plan frozen before the check switches existed ran every check it configured, and
/// none of the checks added with them: it keeps doing exactly that.
fn legacy() -> [(&'static str, Value); 4] {
    [
        ("pre_checks", json!(true)),
        ("post_checks", json!(true)),
        ("pre_repo_reachable", json!(false)),
        ("health_retries", json!(0)),
    ]
}

/// The config the engine acts on, for a plan frozen at any version. The frozen plan
/// itself is never changed: its hash is what was approved.
pub fn effective_config(cfg: &Obj) -> Obj {
    let is_legacy = !cfg.contains_key("pre_checks") && !cfg.contains_key("post_checks");
    let mut out = defaults().clone();
    if is_legacy {
        for (k, v) in legacy() {
            out.insert(k.to_string(), v);
        }
    }
    for (k, v) in cfg {
        out.insert(k.clone(), v.clone());
    }
    for key in ["pre_checks", "post_checks"] {
        if !cfg.contains_key(key) {
            out.insert(key.to_string(), json!(true));
        }
    }
    out
}

static NULL: Value = Value::Null;

fn get<'a>(o: &'a Obj, key: &str) -> &'a Value {
    o.get(key).unwrap_or(&NULL)
}

/// No soak wait when the optional post-checks are off. (`cfg["soak_minutes"]` is an int
/// in every validated config.)
pub fn soak_minutes(cfg: &Obj) -> i64 {
    if truthy(get(cfg, "post_checks")) {
        get(cfg, "soak_minutes").as_i64().unwrap_or(0)
    } else {
        0
    }
}

/// Whether the health URLs are checked in this phase (`pre` | `post`).
pub fn health_on(cfg: &Obj, phase: &str) -> bool {
    truthy(get(cfg, "health_urls"))
        && truthy(get(cfg, &format!("{phase}_checks")))
        && truthy(get(cfg, &format!("{phase}_health")))
}

/// Arguments of the host_reboot `snapshot` op for a pre- or post-check.
pub fn snapshot_args(cfg: &Obj, phase: &str) -> Obj {
    let mut out = Obj::new();
    if !health_on(cfg, phase) {
        out.insert("health_urls".into(), json!([]));
        return out;
    }
    out.insert("health_urls".into(), get(cfg, "health_urls").clone());
    out.insert("health_status".into(), get(cfg, "health_status").clone());
    out.insert("health_retries".into(), get(cfg, "health_retries").clone());
    out
}

// ── maintenance windows ──────────────────────────────────────────────────────

/// Every key the reference Python image resolves with `ZoneInfo(...)` (its `/usr/share/zoneinfo`).
#[rustfmt::skip]
const PY_TZ_KEYS: &[&str] = &[
    "Africa/Abidjan", "Africa/Accra", "Africa/Addis_Ababa", "Africa/Algiers", "Africa/Asmara",
    "Africa/Bamako", "Africa/Bangui", "Africa/Banjul", "Africa/Bissau", "Africa/Blantyre",
    "Africa/Brazzaville", "Africa/Bujumbura", "Africa/Cairo", "Africa/Casablanca", "Africa/Ceuta",
    "Africa/Conakry", "Africa/Dakar", "Africa/Dar_es_Salaam", "Africa/Djibouti", "Africa/Douala",
    "Africa/El_Aaiun", "Africa/Freetown", "Africa/Gaborone", "Africa/Harare", "Africa/Johannesburg",
    "Africa/Juba", "Africa/Kampala", "Africa/Khartoum", "Africa/Kigali", "Africa/Kinshasa", "Africa/Lagos",
    "Africa/Libreville", "Africa/Lome", "Africa/Luanda", "Africa/Lubumbashi", "Africa/Lusaka",
    "Africa/Malabo", "Africa/Maputo", "Africa/Maseru", "Africa/Mbabane", "Africa/Mogadishu",
    "Africa/Monrovia", "Africa/Nairobi", "Africa/Ndjamena", "Africa/Niamey", "Africa/Nouakchott",
    "Africa/Ouagadougou", "Africa/Porto-Novo", "Africa/Sao_Tome", "Africa/Timbuktu", "Africa/Tripoli",
    "Africa/Tunis", "Africa/Windhoek", "America/Adak", "America/Anchorage", "America/Anguilla",
    "America/Antigua", "America/Araguaina", "America/Argentina/Buenos_Aires", "America/Argentina/Catamarca",
    "America/Argentina/Cordoba", "America/Argentina/Jujuy", "America/Argentina/La_Rioja",
    "America/Argentina/Mendoza", "America/Argentina/Rio_Gallegos", "America/Argentina/Salta",
    "America/Argentina/San_Juan", "America/Argentina/San_Luis", "America/Argentina/Tucuman",
    "America/Argentina/Ushuaia", "America/Aruba", "America/Asuncion", "America/Atikokan", "America/Atka",
    "America/Bahia", "America/Bahia_Banderas", "America/Barbados", "America/Belem", "America/Belize",
    "America/Blanc-Sablon", "America/Boa_Vista", "America/Bogota", "America/Boise", "America/Cambridge_Bay",
    "America/Campo_Grande", "America/Cancun", "America/Caracas", "America/Cayenne", "America/Cayman",
    "America/Chicago", "America/Chihuahua", "America/Ciudad_Juarez", "America/Coral_Harbour",
    "America/Costa_Rica", "America/Coyhaique", "America/Creston", "America/Cuiaba", "America/Curacao",
    "America/Danmarkshavn", "America/Dawson", "America/Dawson_Creek", "America/Denver", "America/Detroit",
    "America/Dominica", "America/Edmonton", "America/Eirunepe", "America/El_Salvador", "America/Ensenada",
    "America/Fort_Nelson", "America/Fortaleza", "America/Glace_Bay", "America/Goose_Bay",
    "America/Grand_Turk", "America/Grenada", "America/Guadeloupe", "America/Guatemala", "America/Guayaquil",
    "America/Guyana", "America/Halifax", "America/Havana", "America/Hermosillo",
    "America/Indiana/Indianapolis", "America/Indiana/Knox", "America/Indiana/Marengo",
    "America/Indiana/Petersburg", "America/Indiana/Tell_City", "America/Indiana/Vevay",
    "America/Indiana/Vincennes", "America/Indiana/Winamac", "America/Inuvik", "America/Iqaluit",
    "America/Jamaica", "America/Juneau", "America/Kentucky/Louisville", "America/Kentucky/Monticello",
    "America/Kralendijk", "America/La_Paz", "America/Lima", "America/Los_Angeles", "America/Lower_Princes",
    "America/Maceio", "America/Managua", "America/Manaus", "America/Marigot", "America/Martinique",
    "America/Matamoros", "America/Mazatlan", "America/Menominee", "America/Merida", "America/Metlakatla",
    "America/Mexico_City", "America/Miquelon", "America/Moncton", "America/Monterrey", "America/Montevideo",
    "America/Montreal", "America/Montserrat", "America/Nassau", "America/New_York", "America/Nipigon",
    "America/Nome", "America/Noronha", "America/North_Dakota/Beulah", "America/North_Dakota/Center",
    "America/North_Dakota/New_Salem", "America/Nuuk", "America/Ojinaga", "America/Panama",
    "America/Pangnirtung", "America/Paramaribo", "America/Phoenix", "America/Port-au-Prince",
    "America/Port_of_Spain", "America/Porto_Acre", "America/Porto_Velho", "America/Puerto_Rico",
    "America/Punta_Arenas", "America/Rainy_River", "America/Rankin_Inlet", "America/Recife", "America/Regina",
    "America/Resolute", "America/Rio_Branco", "America/Santa_Isabel", "America/Santarem", "America/Santiago",
    "America/Santo_Domingo", "America/Sao_Paulo", "America/Scoresbysund", "America/Shiprock", "America/Sitka",
    "America/St_Barthelemy", "America/St_Johns", "America/St_Kitts", "America/St_Lucia", "America/St_Thomas",
    "America/St_Vincent", "America/Swift_Current", "America/Tegucigalpa", "America/Thule",
    "America/Thunder_Bay", "America/Tijuana", "America/Toronto", "America/Tortola", "America/Vancouver",
    "America/Virgin", "America/Whitehorse", "America/Winnipeg", "America/Yakutat", "America/Yellowknife",
    "Antarctica/Casey", "Antarctica/Davis", "Antarctica/DumontDUrville", "Antarctica/Macquarie",
    "Antarctica/Mawson", "Antarctica/McMurdo", "Antarctica/Palmer", "Antarctica/Rothera", "Antarctica/Syowa",
    "Antarctica/Troll", "Antarctica/Vostok", "Arctic/Longyearbyen", "Asia/Aden", "Asia/Almaty", "Asia/Amman",
    "Asia/Anadyr", "Asia/Aqtau", "Asia/Aqtobe", "Asia/Ashgabat", "Asia/Atyrau", "Asia/Baghdad",
    "Asia/Bahrain", "Asia/Baku", "Asia/Bangkok", "Asia/Barnaul", "Asia/Beirut", "Asia/Bishkek", "Asia/Brunei",
    "Asia/Chita", "Asia/Chongqing", "Asia/Colombo", "Asia/Damascus", "Asia/Dhaka", "Asia/Dili", "Asia/Dubai",
    "Asia/Dushanbe", "Asia/Famagusta", "Asia/Gaza", "Asia/Harbin", "Asia/Hebron", "Asia/Ho_Chi_Minh",
    "Asia/Hong_Kong", "Asia/Hovd", "Asia/Irkutsk", "Asia/Istanbul", "Asia/Jakarta", "Asia/Jayapura",
    "Asia/Jerusalem", "Asia/Kabul", "Asia/Kamchatka", "Asia/Karachi", "Asia/Kashgar", "Asia/Kathmandu",
    "Asia/Khandyga", "Asia/Kolkata", "Asia/Krasnoyarsk", "Asia/Kuala_Lumpur", "Asia/Kuching", "Asia/Kuwait",
    "Asia/Macau", "Asia/Magadan", "Asia/Makassar", "Asia/Manila", "Asia/Muscat", "Asia/Nicosia",
    "Asia/Novokuznetsk", "Asia/Novosibirsk", "Asia/Omsk", "Asia/Oral", "Asia/Phnom_Penh", "Asia/Pontianak",
    "Asia/Pyongyang", "Asia/Qatar", "Asia/Qostanay", "Asia/Qyzylorda", "Asia/Riyadh", "Asia/Sakhalin",
    "Asia/Samarkand", "Asia/Seoul", "Asia/Shanghai", "Asia/Singapore", "Asia/Srednekolymsk", "Asia/Taipei",
    "Asia/Tashkent", "Asia/Tbilisi", "Asia/Tehran", "Asia/Tel_Aviv", "Asia/Thimphu", "Asia/Tokyo",
    "Asia/Tomsk", "Asia/Ulaanbaatar", "Asia/Urumqi", "Asia/Ust-Nera", "Asia/Vientiane", "Asia/Vladivostok",
    "Asia/Yakutsk", "Asia/Yangon", "Asia/Yekaterinburg", "Asia/Yerevan", "Atlantic/Azores",
    "Atlantic/Bermuda", "Atlantic/Canary", "Atlantic/Cape_Verde", "Atlantic/Faroe", "Atlantic/Jan_Mayen",
    "Atlantic/Madeira", "Atlantic/Reykjavik", "Atlantic/South_Georgia", "Atlantic/St_Helena",
    "Atlantic/Stanley", "Australia/Adelaide", "Australia/Brisbane", "Australia/Broken_Hill",
    "Australia/Canberra", "Australia/Currie", "Australia/Darwin", "Australia/Eucla", "Australia/Hobart",
    "Australia/Lindeman", "Australia/Lord_Howe", "Australia/Melbourne", "Australia/Perth", "Australia/Sydney",
    "Australia/Yancowinna", "Etc/GMT", "Etc/GMT+0", "Etc/GMT+1", "Etc/GMT+10", "Etc/GMT+11", "Etc/GMT+12",
    "Etc/GMT+2", "Etc/GMT+3", "Etc/GMT+4", "Etc/GMT+5", "Etc/GMT+6", "Etc/GMT+7", "Etc/GMT+8", "Etc/GMT+9",
    "Etc/GMT-0", "Etc/GMT-1", "Etc/GMT-10", "Etc/GMT-11", "Etc/GMT-12", "Etc/GMT-13", "Etc/GMT-14",
    "Etc/GMT-2", "Etc/GMT-3", "Etc/GMT-4", "Etc/GMT-5", "Etc/GMT-6", "Etc/GMT-7", "Etc/GMT-8", "Etc/GMT-9",
    "Etc/GMT0", "Etc/Greenwich", "Etc/UCT", "Etc/UTC", "Etc/Universal", "Etc/Zulu", "Europe/Amsterdam",
    "Europe/Andorra", "Europe/Astrakhan", "Europe/Athens", "Europe/Belfast", "Europe/Belgrade",
    "Europe/Berlin", "Europe/Bratislava", "Europe/Brussels", "Europe/Bucharest", "Europe/Budapest",
    "Europe/Busingen", "Europe/Chisinau", "Europe/Copenhagen", "Europe/Dublin", "Europe/Gibraltar",
    "Europe/Guernsey", "Europe/Helsinki", "Europe/Isle_of_Man", "Europe/Istanbul", "Europe/Jersey",
    "Europe/Kaliningrad", "Europe/Kirov", "Europe/Kyiv", "Europe/Lisbon", "Europe/Ljubljana", "Europe/London",
    "Europe/Luxembourg", "Europe/Madrid", "Europe/Malta", "Europe/Mariehamn", "Europe/Minsk", "Europe/Monaco",
    "Europe/Moscow", "Europe/Nicosia", "Europe/Oslo", "Europe/Paris", "Europe/Podgorica", "Europe/Prague",
    "Europe/Riga", "Europe/Rome", "Europe/Samara", "Europe/San_Marino", "Europe/Sarajevo", "Europe/Saratov",
    "Europe/Simferopol", "Europe/Skopje", "Europe/Sofia", "Europe/Stockholm", "Europe/Tallinn",
    "Europe/Tirane", "Europe/Tiraspol", "Europe/Ulyanovsk", "Europe/Vaduz", "Europe/Vatican", "Europe/Vienna",
    "Europe/Vilnius", "Europe/Volgograd", "Europe/Warsaw", "Europe/Zagreb", "Europe/Zurich", "Factory", "GMT",
    "Indian/Antananarivo", "Indian/Chagos", "Indian/Christmas", "Indian/Cocos", "Indian/Comoro",
    "Indian/Kerguelen", "Indian/Mahe", "Indian/Maldives", "Indian/Mauritius", "Indian/Mayotte",
    "Indian/Reunion", "Pacific/Apia", "Pacific/Auckland", "Pacific/Bougainville", "Pacific/Chatham",
    "Pacific/Chuuk", "Pacific/Easter", "Pacific/Efate", "Pacific/Fakaofo", "Pacific/Fiji", "Pacific/Funafuti",
    "Pacific/Galapagos", "Pacific/Gambier", "Pacific/Guadalcanal", "Pacific/Guam", "Pacific/Honolulu",
    "Pacific/Johnston", "Pacific/Kanton", "Pacific/Kiritimati", "Pacific/Kosrae", "Pacific/Kwajalein",
    "Pacific/Majuro", "Pacific/Marquesas", "Pacific/Midway", "Pacific/Nauru", "Pacific/Niue",
    "Pacific/Norfolk", "Pacific/Noumea", "Pacific/Pago_Pago", "Pacific/Palau", "Pacific/Pitcairn",
    "Pacific/Pohnpei", "Pacific/Port_Moresby", "Pacific/Rarotonga", "Pacific/Saipan", "Pacific/Samoa",
    "Pacific/Tahiti", "Pacific/Tarawa", "Pacific/Tongatapu", "Pacific/Wake", "Pacific/Wallis", "Pacific/Yap",
    "UTC", "localtime", "posixrules",
];

/// `ZoneInfo(name)`: only the keys the reference image has data for resolve (its tzdata
/// carries no deprecated `US/*`-style links, so `US/Pacific` is an unknown timezone there);
/// the rules themselves come from `chrono-tz`.
fn tz_lookup(name: &str) -> Option<Tz> {
    PY_TZ_KEYS.binary_search(&name).ok()?;
    match name {
        "Factory" | "localtime" => Some(Tz::UTC),
        "posixrules" => Some(Tz::America__New_York),
        n => n.parse::<Tz>().ok(),
    }
}

/// `_HHMM`: `([01]\d|2[0-3]):([0-5]\d)\Z` with Unicode digits; returns (hour, minute).
fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let c: Vec<char> = s.chars().collect();
    if c.len() != 5 || c[2] != ':' {
        return None;
    }
    let h = match c[0] {
        '0' | '1' => c[0].to_digit(10)? * 10 + nd_value(c[1])?,
        '2' if ('0'..='3').contains(&c[1]) => 20 + c[1].to_digit(10)?,
        _ => return None,
    };
    if !('0'..='5').contains(&c[3]) {
        return None;
    }
    let m = c[3].to_digit(10)? * 10 + nd_value(c[4])?;
    Some((h, m))
}

/// `datetime.isoformat()` of an aware UTC datetime.
pub fn isoformat(dt: DateTime<Utc>) -> String {
    let micros = dt.timestamp_subsec_micros();
    let mut s = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
    if micros != 0 {
        s.push_str(&format!(".{micros:06}"));
    }
    s.push_str("+00:00");
    s
}

pub fn check_window(w: &Value) -> Result<(), PlanError> {
    let Some(obj) = w.as_object() else {
        return plan_err("unknown timezone");
    };
    if !obj
        .get("timezone")
        .and_then(Value::as_str)
        .is_some_and(|t| tz_lookup(t).is_some())
    {
        return plan_err("unknown timezone");
    }
    if !obj
        .get("start")
        .and_then(Value::as_str)
        .is_some_and(|s| parse_hhmm(s).is_some())
    {
        return plan_err("start must be HH:MM (00:00 to 23:59)");
    }
    let days_ok = match obj.get("days") {
        Some(Value::Array(d)) => {
            !d.is_empty()
                && d.iter()
                    .all(|x| int_of(x).is_some_and(|i| (0..=6).contains(&i)))
        }
        _ => false,
    };
    if !days_ok {
        return plan_err("pick at least one day (0 = Monday \u{2026} 6 = Sunday)");
    }
    if !obj
        .get("duration_minutes")
        .and_then(int_of)
        .is_some_and(|i| (15..=1440).contains(&i))
    {
        return plan_err("duration must be 15 to 1440 minutes");
    }
    Ok(())
}

/// A window that passed `check_window`.
struct Window {
    tz: Tz,
    hour: u32,
    minute: u32,
    days: [bool; 7],
    duration: Duration,
}

impl Window {
    fn parse(w: &Value) -> Option<Window> {
        let o = w.as_object()?;
        let tz = tz_lookup(o.get("timezone")?.as_str()?)?;
        let (hour, minute) = parse_hhmm(o.get("start")?.as_str()?)?;
        let mut days = [false; 7];
        for d in o.get("days")?.as_array()? {
            if let Some(i) = int_of(d).filter(|i| (0..=6).contains(i)) {
                days[i as usize] = true;
            }
        }
        let minutes = int_of(o.get("duration_minutes")?)?;
        Some(Window {
            tz,
            hour,
            minute,
            days,
            duration: Duration::try_minutes(i64::try_from(minutes).ok()?)?,
        })
    }

    fn day_in(&self, day: NaiveDate) -> bool {
        self.days[day.weekday().num_days_from_monday() as usize]
    }

    /// One occurrence of the window starting on local date `day`. A wall time that does not
    /// exist (DST gap) resolves to the moment after the gap, an ambiguous one to its first
    /// occurrence (Python `fold=0`: the offset in effect before the transition).
    fn occurrence(&self, day: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let local = day.and_hms_opt(self.hour, self.minute, 0)?;
        let start = match self.tz.from_local_datetime(&local) {
            LocalResult::Single(t) => t.with_timezone(&Utc),
            LocalResult::Ambiguous(first, _) => first.with_timezone(&Utc),
            LocalResult::None => gap_to_utc(self.tz, local)?,
        };
        Some((start, start.checked_add_signed(self.duration)?))
    }
}

fn offset_at(tz: Tz, utc: NaiveDateTime) -> i64 {
    i64::from(tz.offset_from_utc_datetime(&utc).fix().local_minus_utc())
}

/// A local time inside a DST gap, as UTC using the offset in effect before the transition.
fn gap_to_utc(tz: Tz, local: NaiveDateTime) -> Option<DateTime<Utc>> {
    let step = Duration::minutes(15);
    let mut u = local.checked_sub_signed(Duration::hours(60))?;
    let end = local.checked_add_signed(Duration::hours(60))?;
    let mut prev_off = offset_at(tz, u);
    let l = local.and_utc().timestamp();
    while u < end {
        let next = u.checked_add_signed(step)?;
        let off = offset_at(tz, next);
        if off != prev_off {
            // The transition lies in (u, next]: find the first second with the new offset.
            let (mut lo, mut hi) = (0_i64, step.num_seconds());
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if offset_at(tz, u + Duration::seconds(mid)) == prev_off {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let t = u.and_utc().timestamp() + hi;
            if t + prev_off <= l && l < t + off {
                return DateTime::from_timestamp(l - prev_off, 0);
            }
        }
        prev_off = off;
        u = next;
    }
    DateTime::from_timestamp(l - offset_at(tz, local), 0)
}

/// End of the occurrence `now` falls in, or `None` when the window is closed.
pub fn window_end(w: &Value, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let win = Window::parse(w)?;
    let today = now.with_timezone(&win.tz).date_naive();
    for back in 0..2 {
        // an occurrence can start yesterday and cross midnight
        let day = today.checked_sub_signed(Duration::days(back))?;
        if win.day_in(day) {
            let (start, end) = win.occurrence(day)?;
            if start <= now && now < end {
                return Some(end);
            }
        }
    }
    None
}

pub fn next_open(w: &Value, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let win = Window::parse(w)?;
    let today = now.with_timezone(&win.tz).date_naive();
    for ahead in 0..9 {
        let day = today.checked_add_signed(Duration::days(ahead))?;
        if win.day_in(day) {
            let (start, _) = win.occurrence(day)?;
            if start > now {
                return Some(start);
            }
        }
    }
    None
}

// ── fnmatch ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
enum Tok {
    Star,
    Any,
    Lit(char),
    Set(bool, Vec<(char, char)>),
    Never,
}

/// Interpret the body of the regex class `[stuff]` that `fnmatch.translate` builds
/// (as `sre_parse` does). `None` where `re.compile` would raise.
fn parse_class(stuff: &[char]) -> Option<Vec<(char, char)>> {
    let mut chars = stuff.to_vec();
    chars.push(']');
    let mut items = vec![];
    let mut i = 0;
    let mut first = true;
    let lit = |i: &mut usize| -> Option<char> {
        let c = *chars.get(*i)?;
        *i += 1;
        if c == '\\' {
            let e = *chars.get(*i)?;
            *i += 1;
            if e.is_ascii_alphabetic() {
                return None;
            }
            return Some(e);
        }
        Some(c)
    };
    loop {
        if chars.get(i) == Some(&']') && !first {
            break;
        }
        first = false;
        let a = lit(&mut i)?;
        if chars.get(i) == Some(&'-') {
            i += 1;
            if chars.get(i) == Some(&']') {
                items.push((a, a));
                items.push(('-', '-'));
                break;
            }
            let b = lit(&mut i)?;
            if b < a {
                return None;
            }
            items.push((a, b));
        } else {
            items.push((a, a));
        }
    }
    Some(items)
}

/// `fnmatch.translate` (CPython 3.12) as a token list.
fn translate(pat: &str) -> Vec<Tok> {
    let p: Vec<char> = pat.chars().collect();
    let n = p.len();
    let mut res: Vec<Tok> = vec![];
    let mut i = 0;
    while i < n {
        let c = p[i];
        i += 1;
        match c {
            '*' => {
                if !matches!(res.last(), Some(Tok::Star)) {
                    res.push(Tok::Star);
                }
            }
            '?' => res.push(Tok::Any),
            '[' => {
                let mut j = i;
                if j < n && p[j] == '!' {
                    j += 1;
                }
                if j < n && p[j] == ']' {
                    j += 1;
                }
                while j < n && p[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    res.push(Tok::Lit('['));
                    continue;
                }
                let stuff: Vec<char> = if !p[i..j].contains(&'-') {
                    p[i..j]
                        .iter()
                        .flat_map(|&c| if c == '\\' { vec!['\\', '\\'] } else { vec![c] })
                        .collect()
                } else {
                    let mut chunks: Vec<Vec<char>> = vec![];
                    let mut ii = i;
                    let mut k = if p[i] == '!' { i + 2 } else { i + 1 };
                    while let Some(kk) = (k..j).find(|&x| p[x] == '-') {
                        chunks.push(p[ii..kk].to_vec());
                        ii = kk + 1;
                        k = kk + 3;
                    }
                    if ii < j {
                        chunks.push(p[ii..j].to_vec());
                    } else if let Some(last) = chunks.last_mut() {
                        last.push('-');
                    } else {
                        res.push(Tok::Never);
                        i = j + 1;
                        continue;
                    }
                    // Remove empty ranges -- invalid in RE. (Python raises IndexError when
                    // a merge leaves an empty chunk behind: the pattern never matches here.)
                    let mut broken = false;
                    for k in (1..chunks.len()).rev() {
                        let (Some(&a), Some(&b)) = (chunks[k - 1].last(), chunks[k].first()) else {
                            broken = true;
                            break;
                        };
                        if a > b {
                            let mut merged = chunks[k - 1][..chunks[k - 1].len() - 1].to_vec();
                            merged.extend_from_slice(&chunks[k][1..]);
                            chunks[k - 1] = merged;
                            chunks.remove(k);
                        }
                    }
                    if broken {
                        res.push(Tok::Never);
                        i = j + 1;
                        continue;
                    }
                    let mut s = vec![];
                    for (idx, ch) in chunks.iter().enumerate() {
                        if idx > 0 {
                            s.push('-');
                        }
                        for &c in ch {
                            match c {
                                '\\' => s.extend(['\\', '\\']),
                                '-' => s.extend(['\\', '-']),
                                c => s.push(c),
                            }
                        }
                    }
                    s
                };
                // Escape set operations (&&, ~~ and ||).
                let mut stuff: Vec<char> = stuff
                    .into_iter()
                    .flat_map(|c| {
                        if "&~|".contains(c) {
                            vec!['\\', c]
                        } else {
                            vec![c]
                        }
                    })
                    .collect();
                i = j + 1;
                if stuff.is_empty() {
                    res.push(Tok::Never);
                } else if stuff == ['!'] {
                    res.push(Tok::Any);
                } else {
                    let neg = stuff[0] == '!';
                    if neg {
                        stuff.remove(0);
                    } else if stuff[0] == '^' || stuff[0] == '[' {
                        stuff.insert(0, '\\');
                    }
                    match parse_class(&stuff) {
                        Some(items) => res.push(Tok::Set(neg, items)),
                        None => res.push(Tok::Never),
                    }
                }
            }
            c => res.push(Tok::Lit(c)),
        }
    }
    res
}

fn tok_matches(t: &Tok, c: char) -> bool {
    match t {
        Tok::Any => true,
        Tok::Lit(l) => *l == c,
        Tok::Set(neg, items) => items.iter().any(|&(a, b)| a <= c && c <= b) != *neg,
        Tok::Star | Tok::Never => false,
    }
}

fn glob_run(toks: &[Tok], name: &str) -> bool {
    let s: Vec<char> = name.chars().collect();
    let (mut ti, mut si) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    loop {
        if si == s.len() && ti == toks.len() {
            return true;
        }
        match toks.get(ti) {
            Some(Tok::Star) => {
                backtrack = Some((ti, si));
                ti += 1;
                continue;
            }
            Some(t) if si < s.len() && tok_matches(t, s[si]) => {
                ti += 1;
                si += 1;
                continue;
            }
            _ => {}
        }
        match backtrack {
            Some((bt, bs)) if bs < s.len() => {
                backtrack = Some((bt, bs + 1));
                ti = bt + 1;
                si = bs + 1;
            }
            _ => return false,
        }
    }
}

/// `fnmatch.fnmatchcase(name, pat)`.
pub fn fnmatchcase(name: &str, pat: &str) -> bool {
    glob_run(&translate(pat), name)
}

fn compile_globs<S: AsRef<str>>(globs: &[S]) -> Vec<Vec<Tok>> {
    globs.iter().map(|g| translate(g.as_ref())).collect()
}

fn match_any(name: &str, globs: &[Vec<Tok>]) -> bool {
    globs.iter().any(|g| glob_run(g, name))
}

fn str_list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

// ── package selection ────────────────────────────────────────────────────────

fn field_str<'a>(p: &'a Value, key: &str) -> &'a str {
    p.get(key).and_then(Value::as_str).unwrap_or("")
}

/// `p.get(key) or default`.
fn or_value(p: &Value, key: &str, default: &str) -> Value {
    match p.get(key) {
        Some(v) if truthy(v) => v.clone(),
        _ => json!(default),
    }
}

/// Exactly what will be upgraded on one host. Only packages with a pending update are
/// ever selected, so a plan never installs something new by name.
pub fn select_packages(
    pending: &[Value],
    installed: &[Value],
    findings: &[Value],
    cfg: &Obj,
) -> Vec<Value> {
    let affected: HashSet<&str> = findings
        .iter()
        .filter_map(|f| f.get("package").and_then(Value::as_str))
        .collect();
    // source_of: insertion-ordered dict {(name, arch): source}
    let mut entries: Vec<(&str, String)> = vec![];
    let mut index: HashMap<(&str, &str), usize> = HashMap::new();
    let mut first_by_name: HashMap<&str, usize> = HashMap::new();
    for p in installed {
        let name = field_str(p, "name");
        let arch = field_str(p, "arch");
        let source = match field_str(p, "source") {
            "" => name.to_string(),
            s => s.to_string(),
        };
        match index.get(&(name, arch)) {
            Some(&i) => entries[i].1 = source,
            None => {
                index.insert((name, arch), entries.len());
                first_by_name.entry(name).or_insert(entries.len());
                entries.push((name, source));
            }
        }
    }
    let exclude = compile_globs(&str_list(get(cfg, "exclude")));
    let include = compile_globs(&str_list(get(cfg, "include")));
    let scope = get(cfg, "scope").as_str().unwrap_or("");
    let mut out: BTreeMap<(String, String), Value> = BTreeMap::new();
    for p in pending {
        let name = field_str(p, "name");
        let arch = field_str(p, "arch");
        if match_any(name, &exclude) {
            continue;
        }
        let mut chosen = match scope {
            "security" => truthy(p.get("security").unwrap_or(&NULL)),
            "findings" => {
                // Advisories on Debian name the SOURCE package; hosts install binaries.
                let src = index
                    .get(&(name, arch))
                    .map(|&i| entries[i].1.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| first_by_name.get(name).map(|&i| entries[i].1.as_str()))
                    .unwrap_or(name);
                affected.contains(name) || affected.contains(src)
            }
            "packages" => match_any(name, &include),
            _ => true,
        };
        if (scope == "security" || scope == "findings")
            && !include.is_empty()
            && match_any(name, &include)
        {
            chosen = true;
        }
        if chosen {
            let mut rec = Obj::new();
            rec.insert("name".into(), json!(name));
            rec.insert("arch".into(), json!(arch));
            rec.insert("current".into(), or_value(p, "current", ""));
            rec.insert("target".into(), or_value(p, "available", ""));
            rec.insert(
                "security".into(),
                json!(truthy(p.get("security").unwrap_or(&NULL))),
            );
            out.insert((name.to_string(), arch.to_string()), Value::Object(rec));
        }
    }
    out.into_values().collect()
}

// ── waves ────────────────────────────────────────────────────────────────────

struct Host {
    id: String,
    family: String,
    clusters: Vec<String>,
}

struct Planner {
    ordered: Vec<Host>,
    left: HashSet<String>,
    waves: Vec<Vec<String>>,
}

impl Planner {
    fn take(
        &mut self,
        idx: usize,
        size: i64,
        picked: &mut Vec<String>,
        used: &mut HashSet<String>,
    ) -> bool {
        let h = &self.ordered[idx];
        if picked.len() as i64 >= size || h.clusters.iter().any(|c| used.contains(c)) {
            return false;
        }
        picked.push(h.id.clone());
        used.extend(h.clusters.iter().cloned());
        self.left.remove(&h.id);
        true
    }

    fn fill(&mut self, size: i64, cover_families: bool) {
        let mut picked: Vec<String> = vec![];
        let mut used: HashSet<String> = HashSet::new();
        if cover_families {
            let fams: BTreeSet<String> = self.ordered.iter().map(|h| h.family.clone()).collect();
            for fam in fams {
                let cands: Vec<usize> = (0..self.ordered.len())
                    .filter(|&i| {
                        self.ordered[i].family == fam && self.left.contains(&self.ordered[i].id)
                    })
                    .collect();
                for i in cands {
                    if self.take(i, size, &mut picked, &mut used) {
                        break;
                    }
                }
            }
        }
        let cands: Vec<usize> = (0..self.ordered.len())
            .filter(|&i| self.left.contains(&self.ordered[i].id))
            .collect();
        for i in cands {
            if picked.len() as i64 >= size {
                break;
            }
            self.take(i, size, &mut picked, &mut used);
        }
        self.waves.push(picked);
    }
}

/// hosts: `[{host_id, family, clusters: [group ids]}]`. Canary, then `second_percent`,
/// then batches. Two members of one cluster are never in the same wave.
pub fn plan_waves(hosts: &[Value], cfg: &Obj) -> Vec<Vec<String>> {
    let mut ordered: Vec<Host> = hosts
        .iter()
        .map(|h| Host {
            id: field_str(h, "host_id").to_string(),
            family: field_str(h, "family").to_string(),
            clusters: str_list(h.get("clusters").unwrap_or(&NULL)),
        })
        .collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    if ordered.is_empty() {
        return vec![];
    }
    let total = ordered.len() as i64;
    let int = |k: &str| get(cfg, k).as_i64().unwrap_or(0);
    let mut pl = Planner {
        left: ordered.iter().map(|h| h.id.clone()).collect(),
        ordered,
        waves: vec![],
    };
    pl.fill(int("canary_size").max(1), true);
    if !pl.left.is_empty() {
        pl.fill(
            (-(-total * int("second_percent")).div_euclid(100)).max(1),
            false,
        );
    }
    let batch = int("batch_size").max(1);
    while !pl.left.is_empty() {
        pl.fill(batch, false);
    }
    pl.waves.into_iter().filter(|w| !w.is_empty()).collect()
}

/// Approval binds to this: what was approved is byte for byte what runs.
pub fn plan_hash(plan: &Value) -> String {
    hex::encode(Sha256::digest(sr_pyjson::canonical(plan).as_bytes()))
}

// ── run output payloads ──────────────────────────────────────────────────────

/// `_PREFIX.sub("", ln)`: strip a leading `[host:...] ` marker.
fn strip_prefix(ln: &str) -> &str {
    if let Some(rest) = ln.strip_prefix("[host:") {
        if let Some(close) = rest.find(']') {
            let after = &rest[close + 1..];
            return after.strip_prefix(' ').unwrap_or(after);
        }
    }
    ln
}

/// `base64.b64decode(s, validate=True)` of CPython 3.12 (strict mode); `None` on any error.
fn b64_strict(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let pads = b.iter().rev().take_while(|&&c| c == b'=').count();
    if pads > 2 {
        return None;
    }
    let data = &b[..b.len() - pads];
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let ok_pad = match data.len() % 4 {
        0 => pads == 0,
        2 => pads == 2,
        3 => pads == 1,
        _ => false,
    };
    if !ok_pad {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for &c in data {
        acc = (acc << 6) | value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// What `gzip.GzipFile(...).read(limit + 1)` reads without an error and within the limit:
/// every member (concatenated members, zero padding between them), CRC and length checked.
fn gunzip(raw: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = vec![];
    let mut pos = 0;
    while pos < raw.len() {
        if raw.len() - pos < 2 || raw[pos] != 0x1f || raw[pos + 1] != 0x8b {
            return None;
        }
        pos += 2;
        let head = raw.get(pos..pos + 8)?;
        let (method, flag) = (head[0], head[1]);
        pos += 8;
        if method != 8 {
            return None;
        }
        if flag & 4 != 0 {
            let n = usize::from(u16::from_le_bytes([*raw.get(pos)?, *raw.get(pos + 1)?]));
            pos += 2;
            raw.get(pos..pos + n)?;
            pos += n;
        }
        for bit in [8_u8, 16] {
            if flag & bit != 0 {
                while pos < raw.len() {
                    pos += 1;
                    if raw[pos - 1] == 0 {
                        break;
                    }
                }
            }
        }
        if flag & 2 != 0 {
            raw.get(pos..pos + 2)?;
            pos += 2;
        }
        let start = out.len();
        let mut dec = flate2::Decompress::new(false);
        let mut crc = flate2::Crc::new();
        let mut buf = vec![0_u8; 64 * 1024];
        loop {
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec
                .decompress(
                    &raw[pos + before_in as usize..],
                    &mut buf,
                    flate2::FlushDecompress::None,
                )
                .ok()?;
            let produced = (dec.total_out() - before_out) as usize;
            out.extend_from_slice(&buf[..produced]);
            if out.len() > limit {
                return None;
            }
            match status {
                flate2::Status::StreamEnd => break,
                _ if produced == 0 && dec.total_in() == before_in => return None,
                _ => {}
            }
        }
        pos += dec.total_in() as usize;
        crc.update(&out[start..]);
        let trailer = raw.get(pos..pos + 8)?;
        pos += 8;
        if u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) != crc.sum()
            || u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]])
                != ((out.len() - start) as u32)
        {
            return None;
        }
        while pos < raw.len() && raw[pos] == 0 {
            pos += 1;
        }
    }
    Some(out)
}

/// Records of the LAST complete payload of `kind` in a run's output, with the default
/// 32 MiB limit.
pub fn payload<S: AsRef<str>>(lines: &[S], kind: &str) -> Result<Vec<Vec<String>>, PayloadError> {
    payload_with_limit(lines, kind, 32 * 1024 * 1024)
}

/// `_payload(lines, kind, limit)`.
pub fn payload_with_limit<S: AsRef<str>>(
    lines: &[S],
    kind: &str,
    limit: usize,
) -> Result<Vec<Vec<String>>, PayloadError> {
    let clean: Vec<&str> = lines.iter().map(|l| strip_prefix(l.as_ref())).collect();
    let end_marker = format!("SEYALRUN-{kind}-END");
    let begin_marker = format!("SEYALRUN-{kind}-BEGIN v1");
    let Some(end) = clean.iter().rposition(|l| *l == end_marker) else {
        return payload_err("the run produced no result payload");
    };
    let Some(begin) = (0..=end)
        .rev()
        .find(|&i| clean[i].starts_with(&begin_marker))
    else {
        return payload_err("the run produced no result payload");
    };
    let damaged = || payload_err("the result payload is damaged");
    let Some(mut raw) = b64_strict(&clean[begin + 1..end].concat()) else {
        return damaged();
    };
    if clean[begin].ends_with(" gz") {
        match gunzip(&raw, limit) {
            Some(r) => raw = r,
            None => return damaged(),
        }
    }
    // Python raises PayloadError("... too large") inside the try block whose handler turns
    // every ValueError into "damaged", so an oversize payload reads as damaged.
    if raw.len() > limit {
        return damaged();
    }
    let text = String::from_utf8_lossy(&raw);
    let recs: Vec<Vec<String>> = pystr::splitlines(&text)
        .into_iter()
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect();
    if recs
        .last()
        .is_none_or(|r| r.len() != 2 || r[0] != "Z" || r[1] != "end")
    {
        return payload_err("the result payload is incomplete");
    }
    Ok(recs)
}

pub fn parse_changes<S: AsRef<str>>(lines: &[S]) -> Result<Obj, PayloadError> {
    let mut manager = String::new();
    let (mut held, mut removed, mut added, mut plan) = (vec![], vec![], vec![], vec![]);
    for r in payload(lines, "PKG")? {
        let t = r[0].as_str();
        if "MH".contains(t) && r.len() < 2 {
            return payload_err("the result payload is damaged");
        }
        if t == "M" {
            manager = r[1].clone();
        } else if t == "H" {
            held.push(json!(r[1]));
        } else if "+-".contains(t) && r.len() >= 4 {
            let rec = json!({"name": r[1], "arch": r[2], "version": r[3]});
            if t == "+" {
                added.push(rec);
            } else {
                removed.push(rec);
            }
        } else if t == "P" {
            plan.push(json!(r[1..].join("\t")));
        }
    }
    let mut out = Obj::new();
    out.insert("manager".into(), json!(manager));
    out.insert("held".into(), Value::Array(held));
    out.insert("removed".into(), Value::Array(removed));
    out.insert("added".into(), Value::Array(added));
    out.insert("plan".into(), Value::Array(plan));
    Ok(out)
}

fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `[{name, arch, old, new}]` from a `parse_changes` result. old null: newly installed,
/// new null: removed.
pub fn pair_changes(ch: &Obj) -> Vec<Value> {
    let ch = Value::Object(ch.clone());
    let mut keys: Vec<(String, String)> = vec![];
    let mut olds: HashMap<(String, String), std::collections::VecDeque<String>> = HashMap::new();
    for x in items(&ch, "removed") {
        let k = (
            field_str(x, "name").to_string(),
            field_str(x, "arch").to_string(),
        );
        if !olds.contains_key(&k) {
            keys.push(k.clone());
        }
        olds.entry(k)
            .or_default()
            .push_back(field_str(x, "version").to_string());
    }
    let mut out: Vec<Value> = vec![];
    for x in items(&ch, "added") {
        let k = (
            field_str(x, "name").to_string(),
            field_str(x, "arch").to_string(),
        );
        let old = olds.get_mut(&k).and_then(|q| q.pop_front());
        out.push(json!({"name": k.0, "arch": k.1, "old": old, "new": field_str(x, "version")}));
    }
    for k in keys {
        for v in olds.remove(&k).unwrap_or_default() {
            out.push(json!({"name": k.0, "arch": k.1, "old": v, "new": null}));
        }
    }
    out.sort_by(|a, b| {
        (field_str(a, "name"), field_str(a, "arch"))
            .cmp(&(field_str(b, "name"), field_str(b, "arch")))
    });
    out
}

/// `f"{value}"` of a change field.
fn pyfmt(v: &Value) -> String {
    py_str(v)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct MergeKey(String, String, Option<String>);

/// What two runs changed together: the oldest "old" and the newest "new".
pub fn merge_changes(first: &[Value], then: &[Value]) -> Vec<Value> {
    let mut entries: Vec<(MergeKey, Value)> = vec![];
    let mut index: HashMap<MergeKey, usize> = HashMap::new();
    let mut put =
        |entries: &mut Vec<(MergeKey, Value)>, key: MergeKey, v: Value| match index.get(&key) {
            Some(&i) => entries[i].1 = v,
            None => {
                index.insert(key.clone(), entries.len());
                entries.push((key, v));
            }
        };
    let nm = |c: &Value| {
        (
            field_str(c, "name").to_string(),
            field_str(c, "arch").to_string(),
        )
    };
    for c in first {
        let (n, a) = nm(c);
        let third = if get_field(c, "old").is_null() {
            None
        } else {
            Some(String::new())
        };
        put(&mut entries, MergeKey(n, a, third), c.clone());
    }
    for c in then {
        let (n, a) = nm(c);
        let old = get_field(c, "old");
        let hit = if old.is_null() {
            None
        } else {
            entries
                .iter()
                .position(|(k, v)| k.0 == n && k.1 == a && get_field(v, "new") == old)
        };
        match hit {
            Some(i) => {
                if let Value::Object(m) = &mut entries[i].1 {
                    m.insert("new".into(), get_field(c, "new").clone());
                }
            }
            None => {
                let third = if truthy(old) {
                    py_str(old)
                } else {
                    format!("+{}", pyfmt(get_field(c, "new")))
                };
                put(&mut entries, MergeKey(n, a, Some(third)), c.clone());
            }
        }
    }
    let mut out: Vec<Value> = entries
        .into_iter()
        .map(|(_, v)| v)
        .filter(|c| get_field(c, "old") != get_field(c, "new"))
        .collect();
    out.sort_by(|a, b| {
        (field_str(a, "name"), field_str(a, "arch"))
            .cmp(&(field_str(b, "name"), field_str(b, "arch")))
    });
    out
}

fn get_field<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&NULL)
}

/// Parse a pre/post-check snapshot out of a run's output.
pub fn parse_snapshot<S: AsRef<str>>(lines: &[S]) -> Result<Obj, PayloadError> {
    let mut snap = Obj::new();
    for (k, v) in [
        ("marker", json!("")),
        ("kernel", json!("")),
        ("init", json!("")),
        ("state", json!("")),
        ("services", json!([])),
        ("failed", json!([])),
        ("ports", json!([])),
        ("mounts", json!([])),
        ("free_kb", json!({})),
        ("sessions", json!(0)),
        ("health", json!({})),
        ("problems", json!([])),
    ] {
        snap.insert(k.to_string(), v);
    }
    fn push(snap: &mut Obj, key: &str, v: &str) {
        if let Some(Value::Array(a)) = snap.get_mut(key) {
            a.push(json!(v));
        }
    }
    fn put(snap: &mut Obj, key: &str, k: &str, v: Value) {
        if let Some(Value::Object(m)) = snap.get_mut(key) {
            m.insert(k.to_string(), v);
        }
    }
    let int_value = |s: &str| -> Result<Value, PayloadError> {
        let dec =
            digits_to_dec(s).ok_or_else(|| PayloadError("the result payload is damaged".into()))?;
        serde_json::from_str::<Value>(&dec)
            .map_err(|_| PayloadError("the result payload is damaged".into()))
    };
    for r in payload(lines, "SNAP")? {
        let t = r[0].as_str();
        let v = r.get(1).map_or("", String::as_str);
        match t {
            "B" => {
                snap.insert("marker".into(), json!(v));
            }
            "K" => {
                snap.insert("kernel".into(), json!(v));
            }
            "I" => {
                snap.insert("init".into(), json!(v));
            }
            "Y" => {
                snap.insert("state".into(), json!(v));
            }
            "S" => push(&mut snap, "services", v),
            "F" => push(&mut snap, "failed", v),
            "L" => push(&mut snap, "ports", v),
            "D" => push(&mut snap, "mounts", v),
            "A" if r.len() > 2 && py_isdigit(&r[2]) => {
                put(&mut snap, "free_kb", v, int_value(&r[2])?)
            }
            "U" if py_isdigit(v) => {
                snap.insert("sessions".into(), int_value(v)?);
            }
            "X" => push(&mut snap, "problems", v),
            "H" if r.len() > 2 => put(&mut snap, "health", v, json!(r[2])),
            _ => {}
        }
    }
    if get(&snap, "marker").as_str() == Some("") {
        return payload_err("the snapshot has no boot marker");
    }
    Ok(snap)
}

// ── checks ───────────────────────────────────────────────────────────────────

/// `ok` None = not applicable / could not be evaluated, recorded as such.
pub fn check(name: &str, ok: Option<bool>, detail: &str) -> Value {
    let mut m = Obj::new();
    m.insert("name".into(), json!(name));
    m.insert("ok".into(), ok.map_or(Value::Null, Value::Bool));
    m.insert("detail".into(), json!(pystr::clip(detail, 500)));
    Value::Object(m)
}

/// The checks whose `ok` is exactly `false`.
pub fn failed(checks: &[Value]) -> Vec<Value> {
    checks
        .iter()
        .filter(|c| c.get("ok") == Some(&Value::Bool(false)))
        .cloned()
        .collect()
}

/// `n // 1024` of a non-negative integer given as decimal digits.
fn dec_div_1024(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rem = 0_u32;
    for c in s.bytes() {
        rem = rem * 10 + u32::from(c - b'0');
        out.push(char::from_digit(rem / 1024, 10).unwrap_or('0'));
        rem %= 1024;
    }
    let t = out.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

/// `quotient >= need` where `quotient` is a non-negative decimal integer.
fn dec_ge(quotient: &str, need: &Value) -> bool {
    match int_of(need) {
        Some(n) if n <= 0 => true,
        Some(n) => match quotient.parse::<i128>() {
            Ok(q) => q >= n,
            Err(_) => true,
        },
        None => quotient.parse::<f64>().unwrap_or(f64::MAX) >= need.as_f64().unwrap_or(0.0),
    }
}

pub fn precheck(snap: &Obj, cfg: &Obj) -> Vec<Value> {
    let mut out = vec![];
    let free_kb = get(snap, "free_kb");
    for (mount, key) in [
        ("/", "min_free_mb_root"),
        ("/boot", "min_free_mb_boot"),
        ("/var", "min_free_mb_root"),
    ] {
        let name = format!("disk {mount}");
        match free_kb.get(mount) {
            None | Some(Value::Null) => out.push(check(
                &name,
                if mount == "/" { Some(false) } else { None },
                "free space not reported",
            )),
            Some(free) => {
                let q = dec_div_1024(&free.to_string());
                let need = get(cfg, key);
                out.push(check(
                    &name,
                    Some(dec_ge(&q, need)),
                    &format!("{q} MB free, {} MB needed", py_str(need)),
                ));
            }
        }
    }
    let problems = str_list(get(snap, "problems"));
    out.push(check(
        "package database",
        Some(problems.is_empty()),
        &if problems.is_empty() {
            "consistent".to_string()
        } else {
            problems.join("; ")
        },
    ));
    if truthy(get(cfg, "pre_checks")) {
        if truthy(get(cfg, "block_on_sessions")) {
            let sessions = get(snap, "sessions");
            out.push(check(
                "no interactive sessions",
                Some(int_of(sessions) == Some(0)),
                &format!("{} logged in", py_str(sessions)),
            ));
        }
        if health_on(cfg, "pre") {
            out.extend(health(snap, cfg));
        }
    }
    out
}

fn health(snap: &Obj, cfg: &Obj) -> Vec<Value> {
    let want = py_str(get(cfg, "health_status"));
    let mut out = vec![];
    for url in str_list(get(cfg, "health_urls")) {
        let code = get(snap, "health")
            .get(&url)
            .cloned()
            .unwrap_or_else(|| json!("000"));
        let ok = code.as_str() == Some(want.as_str());
        let detail = format!(
            "HTTP {}{}",
            py_str(&code),
            if ok {
                String::new()
            } else {
                format!(", expected {want}")
            }
        );
        out.push(check(&format!("health {url}"), Some(ok), &detail));
    }
    out
}

/// Not services that are expected to survive a reboot unchanged.
const TRANSIENT: [&str; 15] = [
    "session-*",
    "user@*",
    "user-runtime-dir@*",
    "run-*",
    "seyalrun-op-*",
    "systemd-*",
    "getty@*",
    "serial-getty@*",
    "packagekit*",
    "polkit*",
    "apt-daily*",
    "dnf-*",
    "fwupd*",
    "man-db*",
    "unattended-upgrades*",
];

/// Ports worth comparing: the port number on a non-ephemeral range (as the text it had).
fn ports(snap: &Obj) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in str_list(get(snap, "ports")) {
        let num = p.rsplit(':').next().unwrap_or("");
        if !py_isdigit(num) {
            continue;
        }
        // Python raises ValueError from int() for digits such as "²"; they are skipped here.
        if let Some(dec) = digits_to_dec(num) {
            if dec.parse::<u32>().is_ok_and(|n| 0 < n && n < 32768) {
                out.insert(num.to_string());
            }
        }
    }
    out
}

fn port_number(s: &str) -> u32 {
    digits_to_dec(s).and_then(|d| d.parse().ok()).unwrap_or(0)
}

fn set_of(v: &Value) -> BTreeSet<String> {
    str_list(v).into_iter().collect()
}

fn join_first(v: &[String], n: usize) -> String {
    v.iter()
        .take(n)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The basic checks always (back on a new boot, services, ports, mounts, package
/// database); ignored services and health URLs only with the optional post-checks.
pub fn postcheck(before: &Obj, after: &Obj, cfg: &Obj, rebooted: bool) -> Vec<Value> {
    let mine = if truthy(get(cfg, "post_checks")) {
        str_list(get(cfg, "ignore_services"))
    } else {
        vec![]
    };
    let mut patterns: Vec<String> = TRANSIENT
        .iter()
        .map(|s| s.to_string())
        .chain(mine.iter().cloned())
        .collect();
    patterns.extend(
        mine.iter()
            .filter(|i| !i.ends_with(".service"))
            .map(|i| format!("{i}.service")),
    );
    let ignore = compile_globs(&patterns);
    let mut out = vec![];
    let (bm, am) = (get(before, "marker"), get(after, "marker"));
    if rebooted {
        let changed = am != bm;
        out.push(check(
            "rebooted",
            Some(changed),
            if changed {
                "new boot"
            } else {
                "still on the old boot"
            },
        ));
    }
    if get(before, "init").as_str() == Some("systemd") {
        let after_services = set_of(get(after, "services"));
        let gone: Vec<String> = set_of(get(before, "services"))
            .into_iter()
            .filter(|s| !after_services.contains(s) && !match_any(s, &ignore))
            .collect();
        let detail = if gone.is_empty() {
            format!("{} running", str_list(get(after, "services")).len())
        } else {
            format!("missing: {}", join_first(&gone, 10))
        };
        out.push(check("services running", Some(gone.is_empty()), &detail));
        let before_failed = set_of(get(before, "failed"));
        let new_failed: Vec<String> = set_of(get(after, "failed"))
            .into_iter()
            .filter(|s| !before_failed.contains(s) && !match_any(s, &ignore))
            .collect();
        out.push(check(
            "no newly failed services",
            Some(new_failed.is_empty()),
            &join_first(&new_failed, 10),
        ));
    } else {
        out.push(check(
            "services running",
            None,
            "the host does not run systemd",
        ));
    }
    let after_ports = ports(after);
    let mut lost: Vec<String> = ports(before).difference(&after_ports).cloned().collect();
    lost.sort_by_key(|p| port_number(p));
    let detail = if lost.is_empty() {
        format!("{} ports", after_ports.len())
    } else {
        format!("no longer listening: {}", join_first(&lost, 15))
    };
    out.push(check("ports listening", Some(lost.is_empty()), &detail));
    let after_mounts = set_of(get(after, "mounts"));
    let gone: Vec<String> = set_of(get(before, "mounts"))
        .into_iter()
        .filter(|m| !after_mounts.contains(m))
        .collect();
    let detail = if gone.is_empty() {
        format!("{} mounts", str_list(get(after, "mounts")).len())
    } else {
        format!("missing: {}", join_first(&gone, 10))
    };
    out.push(check("mounts present", Some(gone.is_empty()), &detail));
    let problems = str_list(get(after, "problems"));
    out.push(check(
        "package database",
        Some(problems.is_empty()),
        &if problems.is_empty() {
            "consistent".to_string()
        } else {
            problems.join("; ")
        },
    ));
    if health_on(cfg, "post") {
        out.extend(health(after, cfg));
    }
    out
}

fn reboot_pkg(name: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| {
        Regex::new(
            r"^(?:kernel(?:-core|-default|-rt.*|-modules.*)?|linux-image-.*|glibc|libc6|systemd|dbus(?:-broker)?|linux-firmware|openssl-libs|(?:libssl|libopenssl)(.).*)\z",
        )
        .expect("static pattern")
    });
    match rx.captures(name) {
        None => false,
        // `libssl\d.*`: the character after the prefix must be a decimal digit
        Some(c) => c.get(1).is_none_or(|m| {
            m.as_str()
                .chars()
                .next()
                .is_some_and(|ch| nd_value(ch).is_some())
        }),
    }
}

pub fn reboot_needed(policy: &str, flag: Option<bool>, changes: &[Value]) -> (bool, String) {
    if policy == "never" {
        return (false, "policy: never".into());
    }
    if policy == "always" {
        return (true, "policy: always".into());
    }
    if let Some(f) = flag {
        let why = if f {
            "the host reports a reboot is required"
        } else {
            "the host reports no reboot is required"
        };
        return (f, why.into());
    }
    let hit: BTreeSet<&str> = changes
        .iter()
        .filter(|c| truthy(get_field(c, "new")) && reboot_pkg(field_str(c, "name")))
        .map(|c| field_str(c, "name"))
        .collect();
    if hit.is_empty() {
        return (
            false,
            "the host cannot tell; no kernel, libc, systemd or OpenSSL change".into(),
        );
    }
    (
        true,
        format!(
            "the host cannot tell; changed: {}",
            hit.into_iter().take(5).collect::<Vec<_>>().join(", ")
        ),
    )
}

/// One check per planned package: installed at or above the planned version?
pub fn verify_packages<H: AsRef<str>>(
    plan: &[Value],
    installed: &[Value],
    scheme: &str,
    held: &[H],
) -> Vec<Value> {
    let mut have: HashMap<&str, Vec<(&str, &str)>> = HashMap::new();
    for p in installed {
        have.entry(field_str(p, "name"))
            .or_default()
            .push((field_str(p, "arch"), field_str(p, "version")));
    }
    let held: HashSet<&str> = held.iter().map(AsRef::as_ref).collect();
    let mut out = vec![];
    for p in plan {
        let name = field_str(p, "name");
        let label = format!("package {name}");
        if held.contains(name) {
            out.push(check(&label, None, "held on the host, left alone"));
            continue;
        }
        let arch = field_str(p, "arch");
        let all = have.get(name).map_or(&[][..], Vec::as_slice);
        let mut versions: Vec<&str> = all
            .iter()
            .filter(|(a, _)| arch.is_empty() || [arch, "noarch", "all"].contains(a))
            .map(|&(_, v)| v)
            .collect();
        if versions.is_empty() {
            versions = all.iter().map(|&(_, v)| v).collect();
        }
        if versions.is_empty() {
            out.push(check(&label, Some(false), "not installed after the patch"));
            continue;
        }
        // Kernels install side by side: the newest one counts.
        let mut best = versions[0];
        for v in &versions[1..] {
            if crate::vercmp::compare(scheme, v, best) > 0 {
                best = v;
            }
        }
        let target = field_str(p, "target");
        let ok = target.is_empty() || crate::vercmp::compare(scheme, best, target) >= 0;
        out.push(check(
            &label,
            Some(ok),
            &format!(
                "{best} (planned {})",
                if target.is_empty() { "any" } else { target }
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    //! Replays vectors recorded from the real Python `app/rollout_core.py`
    //! (`testdata/roll/*.jsonl.gz`: one `{"f", "a", "r"}` object per line).

    use super::*;
    use std::io::Read;

    type Res = Result<Value, (String, String)>;

    fn load(gz: &[u8]) -> Vec<Value> {
        let mut text = String::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_string(&mut text)
            .expect("gunzip vectors");
        text.lines()
            .map(|l| serde_json::from_str(l).expect("vector line"))
            .collect()
    }

    fn obj(v: &Value) -> &Obj {
        v.as_object().expect("object argument")
    }

    fn arr(v: &Value) -> &[Value] {
        v.as_array().expect("array argument")
    }

    fn strs(v: &Value) -> Vec<String> {
        arr(v)
            .iter()
            .map(|s| s.as_str().expect("string").to_string())
            .collect()
    }

    fn dt(v: &Value) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(v.as_str().expect("iso"))
            .expect("rfc3339")
            .with_timezone(&Utc)
    }

    fn iso(d: Option<DateTime<Utc>>) -> Value {
        d.map_or(Value::Null, |d| json!(isoformat(d)))
    }

    fn plan(r: Result<Value, PlanError>) -> Res {
        r.map_err(|e| ("PlanError".to_string(), e.0))
    }

    fn pay<T>(r: Result<T, PayloadError>, f: impl FnOnce(T) -> Value) -> Res {
        r.map(f).map_err(|e| ("PayloadError".to_string(), e.0))
    }

    fn run(f: &str, a: &[Value]) -> Res {
        match f {
            "normalise_config" => plan(normalise_config(obj(&a[0])).map(Value::Object)),
            "effective_config" => Ok(Value::Object(effective_config(obj(&a[0])))),
            "soak_minutes" => Ok(json!(soak_minutes(obj(&a[0])))),
            "health_on" => Ok(json!(health_on(obj(&a[0]), a[1].as_str().unwrap()))),
            "snapshot_args" => Ok(Value::Object(snapshot_args(
                obj(&a[0]),
                a[1].as_str().unwrap(),
            ))),
            "check_window" => plan(check_window(&a[0]).map(|()| Value::Null)),
            "window_end" => Ok(iso(window_end(&a[0], dt(&a[1])))),
            "next_open" => Ok(iso(next_open(&a[0], dt(&a[1])))),
            "fnmatchcase" => Ok(json!(fnmatchcase(
                a[0].as_str().unwrap(),
                a[1].as_str().unwrap()
            ))),
            "select_packages" => Ok(Value::Array(select_packages(
                arr(&a[0]),
                arr(&a[1]),
                arr(&a[2]),
                obj(&a[3]),
            ))),
            "plan_waves" => Ok(json!(plan_waves(arr(&a[0]), obj(&a[1])))),
            "plan_hash" => Ok(json!(plan_hash(&a[0]))),
            "payload" => pay(
                payload_with_limit(
                    &strs(&a[0]),
                    a[1].as_str().unwrap(),
                    a[2].as_u64().unwrap() as usize,
                ),
                |r| json!(r),
            ),
            "parse_changes" => pay(parse_changes(&strs(&a[0])), Value::Object),
            "pair_changes" => Ok(Value::Array(pair_changes(obj(&a[0])))),
            "merge_changes" => Ok(Value::Array(merge_changes(arr(&a[0]), arr(&a[1])))),
            "parse_snapshot" => pay(parse_snapshot(&strs(&a[0])), Value::Object),
            "check" => Ok(check(
                a[0].as_str().unwrap(),
                a[1].as_bool(),
                a[2].as_str().unwrap(),
            )),
            "failed" => Ok(Value::Array(failed(arr(&a[0])))),
            "precheck" => Ok(Value::Array(precheck(obj(&a[0]), obj(&a[1])))),
            "postcheck" => Ok(Value::Array(postcheck(
                obj(&a[0]),
                obj(&a[1]),
                obj(&a[2]),
                a[3].as_bool().unwrap(),
            ))),
            "reboot_needed" => {
                let (b, why) = reboot_needed(a[0].as_str().unwrap(), a[1].as_bool(), arr(&a[2]));
                Ok(json!([b, why]))
            }
            "verify_packages" => Ok(Value::Array(verify_packages(
                arr(&a[0]),
                arr(&a[1]),
                a[2].as_str().unwrap(),
                &strs(&a[3]),
            ))),
            other => panic!("unknown vector function {other}"),
        }
    }

    /// Replay every vector; returns how many were run. Compares the compact JSON text so
    /// that key order and number spelling are part of the check.
    fn replay(gz: &[u8]) -> usize {
        let cases = load(gz);
        let mut bad = vec![];
        for c in &cases {
            let f = c["f"].as_str().unwrap();
            let args = arr(&c["a"]);
            let got = run(f, args);
            let want: Res = match c["r"].get("ok") {
                Some(v) => Ok(v.clone()),
                None => {
                    let e = arr(&c["r"]["err"]);
                    Err((
                        e[0].as_str().unwrap().to_string(),
                        e[1].as_str().unwrap().to_string(),
                    ))
                }
            };
            let same = match (&got, &want) {
                (Ok(g), Ok(w)) => {
                    serde_json::to_string(g).unwrap() == serde_json::to_string(w).unwrap()
                }
                (Err(g), Err(w)) => g == w,
                _ => false,
            };
            if !same {
                bad.push(format!(
                    "{f} {}\n  got  {got:?}\n  want {want:?}",
                    serde_json::to_string(&c["a"])
                        .unwrap()
                        .chars()
                        .take(400)
                        .collect::<String>()
                ));
            }
        }
        assert!(
            bad.is_empty(),
            "{} of {} vectors differ; first:\n{}",
            bad.len(),
            cases.len(),
            bad.iter().take(6).cloned().collect::<Vec<_>>().join("\n")
        );
        cases.len()
    }

    macro_rules! vectors {
        ($($name:ident => $file:literal, $min:expr;)*) => {$(
            #[test]
            fn $name() {
                let n = replay(include_bytes!(concat!("../testdata/roll/", $file, ".jsonl.gz")));
                assert!(n >= $min, "only {n} vectors");
            }
        )*};
    }

    vectors! {
        vectors_normalise => "normalise", 1000;
        vectors_effective => "effective", 1000;
        vectors_check_window => "check_window", 500;
        vectors_window_end => "win_end", 500;
        vectors_next_open => "win_next", 500;
        vectors_window_history => "hist", 1000;
        vectors_fnmatch => "fnmatch", 1000;
        vectors_select => "select", 300;
        vectors_waves => "waves", 300;
        vectors_hash => "hash", 300;
        vectors_payload => "payload", 300;
        vectors_changes => "changes", 500;
        vectors_snapshot => "snapshot", 300;
        vectors_checks => "checks", 1000;
    }

    #[test]
    fn isoformat_matches_python() {
        let d = DateTime::parse_from_rfc3339("2026-03-29T01:30:00+00:00")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(isoformat(d), "2026-03-29T01:30:00+00:00");
        let d = DateTime::parse_from_rfc3339("2026-03-29T01:30:00.050000+00:00")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(isoformat(d), "2026-03-29T01:30:00.050000+00:00");
    }

    #[test]
    fn unicode_digit_tables() {
        assert_eq!(nd_value('\u{0663}'), Some(3));
        assert_eq!(nd_value('9'), Some(9));
        assert_eq!(nd_value('\u{ff19}'), Some(9));
        assert_eq!(nd_value('a'), None);
        assert!(is_py_digit('\u{00b2}') && nd_value('\u{00b2}').is_none());
        assert_eq!(digits_to_dec("\u{0661}\u{0660}"), Some("10".to_string()));
        assert_eq!(digits_to_dec("007"), Some("7".to_string()));
        assert_eq!(digits_to_dec("\u{00b2}"), None);
    }

    #[test]
    fn division_helpers() {
        assert_eq!(dec_div_1024("0"), "0");
        assert_eq!(dec_div_1024("1023"), "0");
        assert_eq!(dec_div_1024("1024"), "1");
        assert_eq!(
            dec_div_1024("2048000000000000000000000"),
            "2000000000000000000000"
        );
        assert_eq!(dec_div_1024("1048575"), "1023");
    }
}
