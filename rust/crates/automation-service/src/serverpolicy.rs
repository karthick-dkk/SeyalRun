//! Server policy (3.0 M5): the desired state of a Linux host, validated and rendered.
//!
//! A port of `core/libs/serverpolicy/__init__.py`. automation-service validates a
//! policy AGAIN before anything reaches a host and renders the spec the fixed worker
//! script (`server_policy.sh`) reads. The canonical form is a `serde_json::Value`
//! whose object key order is the order Python builds its dicts in, so
//! `content_hash` and the rendered spec are byte-identical to the Python module.
//!
//! Not ported: `parse_report`/`report_status` (they need gzip and only
//! posture-service reads worker reports).

// Ported wholesale: not every item has a caller in the service yet.
#![allow(dead_code)]

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

pub const SCHEMA_VERSION: i64 = 1;
pub const SECTIONS: [&str; 6] = ["users", "groups", "sudoers", "sshd", "password", "files"];

pub const SUDOERS_PATH: &str = "/etc/sudoers.d/90-seyalrun";
pub const SSHD_DROPIN: &str = "/etc/ssh/sshd_config.d/00-seyalrun.conf";

/// Never managed, whatever uid the host gives them.
pub const RESERVED: [&str; 53] = [
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "nogroup",
    "sshd",
    "messagebus",
    "polkitd",
    "adm",
    "shutdown",
    "halt",
    "operator",
    "ftp",
    "dbus",
    "chrony",
    "tss",
    "_apt",
    "nfsnobody",
    "postfix",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "systemd-coredump",
    "syslog",
    "wheel",
    "sudo",
    "shadow",
    "utmp",
    "tty",
    "disk",
    "kmem",
    "audio",
    "video",
    "input",
    "render",
    "staff",
    "users",
    "admin",
    "seyalrun",
];

/// Groups a user may be put into but a policy may not create or renumber.
pub const SYSTEM_GROUPS_JOINABLE: [&str; 8] = [
    "wheel",
    "sudo",
    "adm",
    "admin",
    "users",
    "staff",
    "docker",
    "systemd-journal",
];

const PROTECTED_PREFIXES: [&str; 19] = [
    "/etc/sudo",
    "/etc/ssh",
    "/etc/pam.d",
    "/etc/security",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/login.defs",
    "/etc/cron",
    "/etc/anacrontab",
    "/etc/systemd",
    "/etc/profile",
    "/etc/environment",
    "/etc/ld.so",
    "/etc/rc.d",
    "/etc/init.d",
    "/var/lib/seyalrun",
];

/// `name in RESERVED`.
pub fn is_reserved(name: &str) -> bool {
    RESERVED.contains(&name)
}

fn is_joinable(name: &str) -> bool {
    SYSTEM_GROUPS_JOINABLE.contains(&name)
}

/// How an sshd keyword's value is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshdKind {
    Enum(&'static [&'static str]),
    Int(i64, i64),
    Names,
    Algos,
}

impl SshdKind {
    /// `SSHD_KEYS[key][0]`.
    pub fn tag(&self) -> &'static str {
        match self {
            SshdKind::Enum(_) => "enum",
            SshdKind::Int(..) => "int",
            SshdKind::Names => "names",
            SshdKind::Algos => "algos",
        }
    }
}

const YESNO: &[&str] = &["yes", "no"];

/// The allowlisted sshd_config keywords, in the Python dict's order.
pub const SSHD_KEYS: [(&str, SshdKind); 27] = [
    (
        "PermitRootLogin",
        SshdKind::Enum(&["yes", "no", "prohibit-password", "forced-commands-only"]),
    ),
    ("PasswordAuthentication", SshdKind::Enum(YESNO)),
    ("PubkeyAuthentication", SshdKind::Enum(YESNO)),
    ("KbdInteractiveAuthentication", SshdKind::Enum(YESNO)),
    ("PermitEmptyPasswords", SshdKind::Enum(YESNO)),
    ("HostbasedAuthentication", SshdKind::Enum(YESNO)),
    ("IgnoreRhosts", SshdKind::Enum(YESNO)),
    ("GSSAPIAuthentication", SshdKind::Enum(YESNO)),
    ("X11Forwarding", SshdKind::Enum(YESNO)),
    ("AllowAgentForwarding", SshdKind::Enum(YESNO)),
    (
        "AllowTcpForwarding",
        SshdKind::Enum(&["yes", "no", "local", "remote", "all"]),
    ),
    (
        "PermitTunnel",
        SshdKind::Enum(&["yes", "no", "point-to-point", "ethernet"]),
    ),
    ("PermitUserEnvironment", SshdKind::Enum(YESNO)),
    ("UseDNS", SshdKind::Enum(YESNO)),
    (
        "LogLevel",
        SshdKind::Enum(&[
            "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3",
        ]),
    ),
    ("MaxAuthTries", SshdKind::Int(1, 100)),
    ("MaxSessions", SshdKind::Int(0, 100)),
    ("LoginGraceTime", SshdKind::Int(0, 3600)),
    ("ClientAliveInterval", SshdKind::Int(0, 86400)),
    ("ClientAliveCountMax", SshdKind::Int(0, 100)),
    ("AllowUsers", SshdKind::Names),
    ("AllowGroups", SshdKind::Names),
    ("DenyUsers", SshdKind::Names),
    ("DenyGroups", SshdKind::Names),
    ("Ciphers", SshdKind::Algos),
    ("MACs", SshdKind::Algos),
    ("KexAlgorithms", SshdKind::Algos),
];

/// `SSHD_KEYS.get(key)`.
pub fn sshd_kind(key: &str) -> Option<SshdKind> {
    SSHD_KEYS.iter().find(|(k, _)| *k == key).map(|(_, s)| *s)
}

pub type PasswordKeys = &'static [(&'static str, i64, i64)];

pub const LOGIN_DEFS: PasswordKeys = &[
    ("PASS_MAX_DAYS", 1, 99999),
    ("PASS_MIN_DAYS", 0, 99999),
    ("PASS_WARN_AGE", 0, 99999),
];
pub const PWQUALITY: PasswordKeys = &[
    ("minlen", 6, 128),
    ("dcredit", -10, 10),
    ("ucredit", -10, 10),
    ("lcredit", -10, 10),
    ("ocredit", -10, 10),
    ("minclass", 0, 4),
    ("maxrepeat", 0, 100),
    ("maxclassrepeat", 0, 100),
    ("difok", 0, 100),
    ("retry", 1, 10),
];
pub const FAILLOCK: PasswordKeys = &[
    ("deny", 0, 100),
    ("unlock_time", 0, 604800),
    ("fail_interval", 0, 604800),
];
pub const PASSWORD_FILES: [(&str, PasswordKeys); 3] = [
    ("login_defs", LOGIN_DEFS),
    ("pwquality", PWQUALITY),
    ("faillock", FAILLOCK),
];

pub const MAX_USERS: usize = 200;
pub const MAX_GROUPS: usize = 100;
pub const MAX_RULES: usize = 100;
pub const MAX_FILES: usize = 200;
pub const MAX_KEYS: usize = 50;

fn rx(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .size_limit(256 << 20)
        .dfa_size_limit(64 << 20)
        .build()
        .expect("serverpolicy regex")
}

/// `NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")`, anchored as `NAME.match` uses it.
pub static NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"^[a-z_][a-z0-9_-]{0,31}\z"));
static SHELL: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,9}\z"));
static HOME: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^/(?:home|srv|opt|var/lib)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,8}\z"));
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{16,8192}={0,3}(?: [A-Za-z0-9._@+-]{1,100})?\z",
    )
});
static RUNAS: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^(?:ALL|[a-z_][a-z0-9_-]{0,31})(?::(?:ALL|[a-z_][a-z0-9_-]{0,31}))?\z"));
static CMD: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"^/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,15}(?: [A-Za-z0-9_./+@%-]{1,100}){0,20}\z")
});
static FILE: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"^/(?:etc|opt|srv|var/lib/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){1,12}\z",
    )
});
static ALGO: LazyLock<Regex> = LazyLock::new(|| rx(r"^[a-z0-9][a-z0-9@.+-]{0,63}\z"));
static MODE: LazyLock<Regex> = LazyLock::new(|| rx(r"^0?[0-7]{3}\z"));

/// `NAME.match(s)`.
pub fn name_ok(s: &str) -> bool {
    NAME.is_match(s)
}

/// What `normalize`/`render_spec` raise. `Invalid` is `serverpolicy.PolicyError`;
/// `Type` is a TypeError that leaks out for unhashable JSON values (lists/dicts
/// where Python builds a set or `dict.fromkeys`). `Display` is `str(exc)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Invalid(String),
    Type(String),
}

impl PolicyError {
    /// `isinstance(exc, serverpolicy.PolicyError)`.
    pub fn is_policy_error(&self) -> bool {
        matches!(self, PolicyError::Invalid(_))
    }
    pub fn message(&self) -> &str {
        match self {
            PolicyError::Invalid(m) | PolicyError::Type(m) => m,
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for PolicyError {}

type R<T> = Result<T, PolicyError>;

fn err(where_: &str, msg: &str) -> PolicyError {
    PolicyError::Invalid(format!("{where_}: {msg}"))
}

static NONE: Value = Value::Null;

fn get<'a>(m: &'a Map<String, Value>, k: &str) -> &'a Value {
    m.get(k).unwrap_or(&NONE)
}

fn int_in(v: &Value, lo: i64, hi: i64, where_: &str) -> R<i64> {
    if let Value::Number(n) = v {
        if py::number_is_int(n) {
            let x = py::int_value(n);
            if (lo as i128) <= x && x <= hi as i128 {
                return Ok(x as i64);
            }
        }
    }
    Err(err(
        where_,
        &format!("must be a whole number from {lo} to {hi}"),
    ))
}

fn boolean(v: &Value, where_: &str) -> R<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(err(where_, "must be true or false")),
    }
}

fn name(v: &Value, where_: &str) -> R<String> {
    match v {
        Value::String(s) if NAME.is_match(s) => Ok(s.clone()),
        _ => Err(err(
            where_,
            &format!(
                "{} is not a valid name (lower-case letters, digits, _ and -, at most 32)",
                py::repr_str(py::take_chars(&py::str_of(v), 40))
            ),
        )),
    }
}

fn list<'a>(v: &'a Value, where_: &str, limit: usize) -> R<&'a Vec<Value>> {
    match v {
        Value::Array(a) if a.len() > limit => Err(err(where_, &format!("at most {limit} entries"))),
        Value::Array(a) => Ok(a),
        _ => Err(err(where_, "must be a list")),
    }
}

fn sorted_extra<'a>(m: &'a Map<String, Value>, allowed: &[&str]) -> Vec<&'a str> {
    let mut extra: Vec<&str> = m
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    extra.sort();
    extra
}

fn only<'a>(d: &'a Value, allowed: &[&str], where_: &str) -> R<&'a Map<String, Value>> {
    let Value::Object(m) = d else {
        return Err(err(where_, "must be an object"));
    };
    let extra = sorted_extra(m, allowed);
    if !extra.is_empty() {
        let shown: Vec<&str> = extra.into_iter().take(5).collect();
        return Err(err(
            where_,
            &format!("unknown field(s): {}", shown.join(", ")),
        ));
    }
    Ok(m)
}

fn sorted_names(items: &[Value], where_: &str) -> R<Vec<String>> {
    let mut set = BTreeSet::new();
    for it in items {
        set.insert(name(it, where_)?);
    }
    Ok(set.into_iter().collect())
}

fn opt_str(v: &Value) -> Value {
    v.clone()
}

fn users(raw: &Value) -> R<Vec<Value>> {
    let mut out: Vec<(String, Value)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (i, u) in list(raw, "users", MAX_USERS)?.iter().enumerate() {
        let w = format!("users[{i}]");
        let u = only(
            u,
            &[
                "name",
                "uid",
                "shell",
                "home",
                "groups",
                "locked",
                "ssh_authorized_keys",
            ],
            &w,
        )?;
        let nm = name(get(u, "name"), &format!("{w}.name"))?;
        if is_reserved(&nm) {
            return Err(err(
                &w,
                &format!(
                    "{} is a system account; system accounts are never managed",
                    py::repr_str(&nm)
                ),
            ));
        }
        if seen.contains(&nm) {
            return Err(err(&w, &format!("{} is listed twice", py::repr_str(&nm))));
        }
        seen.push(nm.clone());
        let uid = get(u, "uid");
        let uid = if uid.is_null() {
            Value::Null
        } else {
            Value::from(int_in(uid, 1000, 59999, &format!("{w}.uid"))?)
        };
        let shell = get(u, "shell");
        if !shell.is_null() {
            match shell {
                Value::String(s) if SHELL.is_match(s) && !s.contains("/..") => {}
                _ => {
                    return Err(err(
                        &format!("{w}.shell"),
                        "must be an absolute path such as /bin/bash",
                    ))
                }
            }
        }
        let home = get(u, "home");
        if !home.is_null() {
            match home {
                Value::String(s) if HOME.is_match(s) && !s.contains("/.") => {}
                _ => {
                    return Err(err(
                        &format!("{w}.home"),
                        "must be a path under /home, /srv, /opt or /var/lib",
                    ))
                }
            }
        }
        let groups = get(u, "groups");
        let groups = if groups.is_null() {
            Value::Null
        } else {
            let wg = format!("{w}.groups");
            Value::from(sorted_names(list(groups, &wg, 64)?, &wg)?)
        };
        let keys = get(u, "ssh_authorized_keys");
        let keys = if keys.is_null() {
            Value::Null
        } else {
            let wk = format!("{w}.ssh_authorized_keys");
            let ks = py::dedupe(list(keys, &wk, MAX_KEYS)?).map_err(PolicyError::Type)?;
            let mut stripped = Vec::with_capacity(ks.len());
            for k in &ks {
                match k {
                    Value::String(s) if KEY.is_match(py::strip(s)) => stripped.push(Value::from(py::strip(s))),
                    _ => {
                        return Err(err(
                            &wk,
                            "each key must be one public key line (type, base64, optional comment; no options)",
                        ))
                    }
                }
            }
            Value::Array(stripped)
        };
        let locked = boolean(
            u.get("locked").unwrap_or(&Value::Bool(false)),
            &format!("{w}.locked"),
        )?;
        let mut o = Map::new();
        o.insert("name".into(), Value::from(nm.clone()));
        o.insert("uid".into(), uid);
        o.insert("shell".into(), opt_str(shell));
        o.insert("home".into(), opt_str(home));
        o.insert("groups".into(), groups);
        o.insert("locked".into(), Value::Bool(locked));
        o.insert("ssh_authorized_keys".into(), keys);
        out.push((nm, Value::Object(o)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out.into_iter().map(|x| x.1).collect())
}

fn groups(raw: &Value, user_names: &[String]) -> R<Vec<Value>> {
    let mut out: Vec<(String, Value)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (i, g) in list(raw, "groups", MAX_GROUPS)?.iter().enumerate() {
        let w = format!("groups[{i}]");
        let g = only(g, &["name", "gid", "members"], &w)?;
        let nm = name(get(g, "name"), &format!("{w}.name"))?;
        if is_reserved(&nm) && !is_joinable(&nm) {
            return Err(err(&w, &format!("{} is a system group", py::repr_str(&nm))));
        }
        if seen.contains(&nm) {
            return Err(err(&w, &format!("{} is listed twice", py::repr_str(&nm))));
        }
        seen.push(nm.clone());
        let gid = get(g, "gid");
        let gid = if gid.is_null() {
            Value::Null
        } else {
            if is_joinable(&nm) {
                return Err(err(
                    &format!("{w}.gid"),
                    &format!(
                        "{} is a system group; its gid is not managed",
                        py::repr_str(&nm)
                    ),
                ));
            }
            Value::from(int_in(gid, 1000, 59999, &format!("{w}.gid"))?)
        };
        let wm = format!("{w}.members");
        let empty = Value::Array(vec![]);
        let members = sorted_names(list(py::or(g.get("members"), &empty), &wm, MAX_USERS)?, &wm)?;
        let unknown: Vec<&str> = members
            .iter()
            .filter(|m| !user_names.contains(m))
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            let shown: Vec<&str> = unknown.into_iter().take(5).collect();
            return Err(err(
                &wm,
                &format!(
                    "{} not listed under users; only accounts this policy names are managed",
                    shown.join(", ")
                ),
            ));
        }
        let mut o = Map::new();
        o.insert("name".into(), Value::from(nm.clone()));
        o.insert("gid".into(), gid);
        o.insert("members".into(), Value::from(members));
        out.push((nm, Value::Object(o)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out.into_iter().map(|x| x.1).collect())
}

fn sudoers(raw: &Value) -> R<Value> {
    let raw = only(raw, &["rules"], "sudoers")?;
    let empty = Value::Array(vec![]);
    let mut rules = Vec::new();
    for (i, r) in list(py::or(raw.get("rules"), &empty), "sudoers.rules", MAX_RULES)?
        .iter()
        .enumerate()
    {
        let w = format!("sudoers.rules[{i}]");
        let r = only(r, &["who", "runas", "nopasswd", "commands"], &w)?;
        let who = match get(r, "who") {
            Value::String(s) if NAME.is_match(s.strip_prefix('%').unwrap_or(s)) => s.clone(),
            _ => return Err(err(&format!("{w}.who"), "a user name, or %group")),
        };
        if who.strip_prefix('%').unwrap_or(&who) == "root" {
            return Err(err(&format!("{w}.who"), "root needs no sudo rule"));
        }
        let all = Value::from("ALL");
        let runas = match r.get("runas").unwrap_or(&all) {
            Value::String(s) if RUNAS.is_match(s) => s.clone(),
            _ => {
                return Err(err(
                    &format!("{w}.runas"),
                    "ALL, ALL:ALL, user or user:group",
                ))
            }
        };
        let wc = format!("{w}.commands");
        let cmds = list(py::or(r.get("commands"), &empty), &wc, 50)?;
        if cmds.is_empty() {
            return Err(err(&wc, "at least one command, or ALL"));
        }
        let mut strs: Vec<String> = Vec::new();
        for c in cmds {
            match c {
                Value::String(s) if s == "ALL" || CMD.is_match(s) => strs.push(s.clone()),
                _ => {
                    return Err(err(
                        &wc,
                        &format!(
                            "{}: ALL, or an absolute path with plain arguments (no wildcards, commas, colons, = or backslashes)",
                            py::repr_str(py::take_chars(&py::str_of(c), 60))
                        ),
                    ))
                }
            }
        }
        if strs.iter().any(|c| c == "ALL") && strs.len() > 1 {
            return Err(err(&wc, "ALL already covers every command"));
        }
        let nopasswd = boolean(
            r.get("nopasswd").unwrap_or(&Value::Bool(false)),
            &format!("{w}.nopasswd"),
        )?;
        let mut uniq: Vec<String> = Vec::new();
        for c in strs {
            if !uniq.contains(&c) {
                uniq.push(c);
            }
        }
        let mut o = Map::new();
        o.insert("who".into(), Value::from(who));
        o.insert("runas".into(), Value::from(runas));
        o.insert("nopasswd".into(), Value::Bool(nopasswd));
        o.insert("commands".into(), Value::from(uniq));
        rules.push(Value::Object(o));
    }
    let mut o = Map::new();
    o.insert("rules".into(), Value::Array(rules));
    Ok(Value::Object(o))
}

fn sshd(raw: &Value) -> R<Value> {
    let raw = only(raw, &["settings"], "sshd")?;
    let empty = Value::Object(Map::new());
    let settings = match py::or(raw.get("settings"), &empty) {
        Value::Object(m) if m.len() <= SSHD_KEYS.len() => m,
        _ => {
            return Err(err(
                "sshd.settings",
                "must be an object of sshd_config keywords",
            ))
        }
    };
    let mut out: Vec<(String, Value)> = Vec::new();
    for (key, value) in settings {
        let w = format!("sshd.settings.{key}");
        let Some(spec) = sshd_kind(key) else {
            let mut supported: Vec<&str> = SSHD_KEYS.iter().map(|(k, _)| *k).collect();
            supported.sort();
            return Err(err(
                "sshd.settings",
                &format!(
                    "{} is not a keyword SeyalRun manages (supported: {})",
                    py::repr_str(py::take_chars(key, 40)),
                    supported.join(", ")
                ),
            ));
        };
        let v = match spec {
            SshdKind::Enum(values) => match value {
                Value::String(s) if values.contains(&s.as_str()) => value.clone(),
                _ => return Err(err(&w, &format!("one of {}", values.join(", ")))),
            },
            SshdKind::Int(lo, hi) => Value::from(int_in(value, lo, hi, &w)?),
            SshdKind::Names => {
                let vals = list(value, &w, 100)?;
                if vals.is_empty() {
                    return Err(err(
                        &w,
                        "at least one name (leave the keyword out to not manage it)",
                    ));
                }
                Value::from(sorted_names(vals, &w)?)
            }
            SshdKind::Algos => {
                let vals = list(value, &w, 30)?;
                if vals.is_empty()
                    || !vals
                        .iter()
                        .all(|v| matches!(v, Value::String(s) if ALGO.is_match(s)))
                {
                    return Err(err(&w, "a list of algorithm names"));
                }
                let mut uniq: Vec<Value> = Vec::new();
                for v in vals {
                    if !uniq.contains(v) {
                        uniq.push(v.clone());
                    }
                }
                Value::Array(uniq)
            }
        };
        if let Some(slot) = out.iter_mut().find(|(k, _)| k == key) {
            slot.1 = v;
        } else {
            out.push((key.clone(), v));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    let mut m = Map::new();
    for (k, v) in out {
        m.insert(k, v);
    }
    let mut o = Map::new();
    o.insert("settings".into(), Value::Object(m));
    Ok(Value::Object(o))
}

fn password(raw: &Value) -> R<Value> {
    let parts: Vec<&str> = PASSWORD_FILES.iter().map(|(p, _)| *p).collect();
    let raw = only(raw, &parts, "password")?;
    let mut out = Map::new();
    for (part, keys) in PASSWORD_FILES {
        let vals = get(raw, part);
        if vals.is_null() {
            continue;
        }
        let Value::Object(vals) = vals else {
            return Err(err(&format!("password.{part}"), "must be an object"));
        };
        let names: Vec<&str> = keys.iter().map(|k| k.0).collect();
        let bad = sorted_extra(vals, &names);
        if !bad.is_empty() {
            let shown: Vec<&str> = bad.into_iter().take(5).collect();
            return Err(err(
                &format!("password.{part}"),
                &format!(
                    "unknown key(s) {}; supported: {}",
                    shown.join(", "),
                    names.join(", ")
                ),
            ));
        }
        let mut items: Vec<(&String, &Value)> = vals.iter().collect();
        items.sort_by(|a, b| a.0.cmp(b.0));
        let mut m = Map::new();
        for (k, v) in items {
            let (_, lo, hi) = keys
                .iter()
                .find(|x| x.0 == k)
                .copied()
                .unwrap_or(("", 0, 0));
            m.insert(
                k.clone(),
                Value::from(int_in(v, lo, hi, &format!("password.{part}.{k}"))?),
            );
        }
        out.insert(part.to_string(), Value::Object(m));
    }
    let ld = out.get("login_defs");
    let lmin = ld
        .and_then(|d| d.get("PASS_MIN_DAYS"))
        .and_then(Value::as_i64);
    let lmax = ld
        .and_then(|d| d.get("PASS_MAX_DAYS"))
        .and_then(Value::as_i64);
    if let (Some(a), Some(b)) = (lmin, lmax) {
        if a > b {
            return Err(err(
                "password.login_defs",
                "PASS_MIN_DAYS is larger than PASS_MAX_DAYS",
            ));
        }
    }
    Ok(Value::Object(out))
}

fn files(raw: &Value) -> R<Vec<Value>> {
    let mut out: Vec<(String, Value)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (i, f) in list(raw, "files", MAX_FILES)?.iter().enumerate() {
        let w = format!("files[{i}]");
        let f = only(f, &["path", "owner", "group", "mode"], &w)?;
        let path = match get(f, "path") {
            Value::String(s) if FILE.is_match(s) && !s.contains("/.") => s.clone(),
            _ => {
                return Err(err(
                    &format!("{w}.path"),
                    "an absolute path under /etc, /opt, /srv or /var/lib/<app> (no '..', no hidden components, no wildcards)",
                ))
            }
        };
        if PROTECTED_PREFIXES.iter().any(|p| path.starts_with(p))
            || path == SUDOERS_PATH
            || path == SSHD_DROPIN
        {
            return Err(err(
                &format!("{w}.path"),
                &format!("{path} decides who can log in or use sudo; manage it with the sshd/sudoers/password sections instead"),
            ));
        }
        if seen.contains(&path) {
            return Err(err(&w, &format!("{path} is listed twice")));
        }
        seen.push(path.clone());
        let root = Value::from("root");
        let owner = match get(f, "owner") {
            Value::Null => Value::Null,
            o if *o == root => root.clone(),
            o => Value::from(name(o, &format!("{w}.owner"))?),
        };
        let group = match get(f, "group") {
            Value::Null => Value::Null,
            g if *g == root => root.clone(),
            g => Value::from(name(g, &format!("{w}.group"))?),
        };
        let mode = match get(f, "mode") {
            Value::Null => Value::Null,
            Value::String(m) if MODE.is_match(m) => Value::from(format!("0{}", &m[m.len() - 3..])),
            _ => {
                return Err(err(
                    &format!("{w}.mode"),
                    "three octal digits such as 0644 (setuid, setgid and sticky bits are refused)",
                ))
            }
        };
        if owner.is_null() && group.is_null() && mode.is_null() {
            return Err(err(&w, "set at least one of owner, group, mode"));
        }
        let mut o = Map::new();
        o.insert("path".into(), Value::from(path.clone()));
        o.insert("owner".into(), owner);
        o.insert("group".into(), group);
        o.insert("mode".into(), mode);
        out.push((path, Value::Object(o)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out.into_iter().map(|x| x.1).collect())
}

/// The canonical form of a policy (`normalize`), or the error Python raises.
/// Absent sections stay `null`. Key order is Python's.
pub fn normalize(content: &Value) -> Result<Value, PolicyError> {
    let Value::Object(c) = content else {
        return Err(PolicyError::Invalid(
            "policy content must be an object".into(),
        ));
    };
    let mut allowed: Vec<&str> = SECTIONS.to_vec();
    allowed.push("schema");
    let extra = sorted_extra(c, &allowed);
    if !extra.is_empty() {
        let shown: Vec<&str> = extra.into_iter().take(5).collect();
        return Err(PolicyError::Invalid(format!(
            "unknown section(s): {}",
            shown.join(", ")
        )));
    }
    let one = Value::from(SCHEMA_VERSION);
    let schema = c.get("schema").unwrap_or(&one);
    if !py::eq(schema, &one) {
        return Err(PolicyError::Invalid(format!(
            "unsupported schema version {}",
            py::repr(schema)
        )));
    }
    let raw_groups = get(c, "groups");
    if let Value::Array(gs) = raw_groups {
        for g in gs {
            if let Value::Object(g) = g {
                if let Some(e) = py::unhashable(get(g, "name")) {
                    return Err(PolicyError::Type(e));
                }
            }
        }
    }
    let mut out = Map::new();
    out.insert("schema".into(), Value::from(SCHEMA_VERSION));
    let us = if get(c, "users").is_null() {
        None
    } else {
        Some(users(get(c, "users"))?)
    };
    let user_names: Vec<String> = us
        .iter()
        .flatten()
        .filter_map(|u| u.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    out.insert("users".into(), us.map_or(Value::Null, Value::Array));
    let gs = if raw_groups.is_null() {
        Value::Null
    } else {
        Value::Array(groups(raw_groups, &user_names)?)
    };
    out.insert("groups".into(), gs);
    let su = if get(c, "sudoers").is_null() {
        Value::Null
    } else {
        sudoers(get(c, "sudoers"))?
    };
    out.insert("sudoers".into(), su);
    let sd = if get(c, "sshd").is_null() {
        Value::Null
    } else {
        sshd(get(c, "sshd"))?
    };
    out.insert("sshd".into(), sd);
    let pw = if get(c, "password").is_null() {
        Value::Null
    } else {
        password(get(c, "password"))?
    };
    out.insert("password".into(), pw);
    let fs = if get(c, "files").is_null() {
        Value::Null
    } else {
        Value::Array(files(get(c, "files"))?)
    };
    out.insert("files".into(), fs);
    if let Some(rules) = out["sudoers"].get("rules").and_then(Value::as_array) {
        for r in rules {
            let who = r["who"].as_str().unwrap_or("");
            if !who.starts_with('%') && is_reserved(who) {
                return Err(PolicyError::Invalid(format!(
                    "sudoers: {who} is a system account"
                )));
            }
        }
    }
    if SECTIONS.iter().all(|s| out[*s].is_null()) {
        return Err(PolicyError::Invalid(
            "the policy manages nothing: add at least one section".into(),
        ));
    }
    Ok(Value::Object(out))
}

/// `sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")))`.
pub fn content_hash(canonical: &Value) -> String {
    hex::encode(Sha256::digest(
        py::json_dumps_compact(canonical, true).as_bytes(),
    ))
}

/// The sections a canonical policy manages.
pub fn managed_sections(canonical: &Value) -> Vec<&'static str> {
    SECTIONS
        .iter()
        .copied()
        .filter(|s| canonical.get(*s).is_some_and(|v| !v.is_null()))
        .collect()
}

fn present<'a>(d: &'a Value, k: &str) -> Option<&'a Value> {
    d.get(k).filter(|v| !v.is_null())
}

fn str_items(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// What two canonical policies would both manage on one host. Empty = they can share it.
pub fn conflicts(a: &Value, b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (key, sec) in [("name", "users"), ("name", "groups"), ("path", "files")] {
        if let (Some(x), Some(y)) = (present(a, sec), present(b, sec)) {
            let xs: BTreeSet<&str> = x
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e[key].as_str())
                .collect();
            let ys: BTreeSet<&str> = y
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e[key].as_str())
                .collect();
            out.extend(xs.intersection(&ys).map(|v| format!("{sec}: {v}")));
        }
    }
    for sec in ["sudoers", "sshd"] {
        if present(a, sec).is_some() && present(b, sec).is_some() {
            out.push(sec.to_string());
        }
    }
    let empty = Value::Object(Map::new());
    let pa = py::or(a.get("password"), &empty);
    let pb = py::or(b.get("password"), &empty);
    for (part, _) in PASSWORD_FILES {
        let ka: BTreeSet<&str> = py::or(pa.get(part), &empty)
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .collect();
        let kb: BTreeSet<&str> = py::or(pb.get(part), &empty)
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .collect();
        out.extend(
            ka.intersection(&kb)
                .map(|k| format!("password.{part}: {k}")),
        );
    }
    out
}

// ── rendering ────────────────────────────────────────────────────────────────

/// The sudoers drop-in for a canonical `sudoers` section.
pub fn render_sudoers(sec: &Value, label: &str) -> String {
    let mut lines = vec![
        format!(
            "# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted."
        ),
        String::new(),
    ];
    for r in sec["rules"].as_array().into_iter().flatten() {
        let tag = if r["nopasswd"].as_bool() == Some(true) {
            "NOPASSWD: "
        } else {
            ""
        };
        lines.push(format!(
            "{} ALL=({}) {}{}",
            r["who"].as_str().unwrap_or(""),
            r["runas"].as_str().unwrap_or(""),
            tag,
            str_items(&r["commands"]).join(", ")
        ));
    }
    lines.join("\n") + "\n"
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => py::str_of(other),
    }
}

/// The sshd drop-in for a canonical `sshd` section.
pub fn render_sshd(sec: &Value, label: &str) -> String {
    let mut lines = vec![format!(
        "# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted."
    )];
    for (key, value) in sec["settings"].as_object().into_iter().flatten() {
        match sshd_kind(key) {
            Some(SshdKind::Names) => lines.push(format!("{key} {}", str_items(value).join(" "))),
            Some(SshdKind::Algos) => lines.push(format!("{key} {}", str_items(value).join(","))),
            _ => lines.push(format!("{key} {}", scalar_text(value))),
        }
    }
    lines.join("\n") + "\n"
}

/// (sshd -T keyword, expected value) as the worker normalises `sshd -T` output.
pub fn sshd_effective(sec: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in sec["settings"].as_object().into_iter().flatten() {
        let mut v = match sshd_kind(key) {
            Some(SshdKind::Names) => {
                let mut n = str_items(value);
                n.sort();
                n.join(" ")
            }
            Some(SshdKind::Algos) => str_items(value).join(","),
            _ => scalar_text(value).to_lowercase(),
        };
        if key == "PermitRootLogin" && v == "prohibit-password" {
            v = "without-password".into();
        }
        out.push((key.to_lowercase(), v));
    }
    out
}

pub fn authorized_keys(keys: &[&str]) -> String {
    keys.iter().map(|k| format!("{k}\n")).collect()
}

fn b64(text: &str) -> String {
    use base64::Engine;
    if text.is_empty() {
        "!".into()
    } else {
        base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
    }
}

/// Each listed user's exact supplementary groups, or None when not managed.
pub fn user_groups(canonical: &Value) -> Vec<(String, Option<Vec<String>>)> {
    let empty = Value::Array(vec![]);
    let policy_groups: Vec<(&str, Vec<&str>)> = py::or(canonical.get("groups"), &empty)
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| (g["name"].as_str().unwrap_or(""), str_items(&g["members"])))
        .collect();
    let mut out = Vec::new();
    for u in py::or(canonical.get("users"), &empty)
        .as_array()
        .into_iter()
        .flatten()
    {
        let nm = u["name"].as_str().unwrap_or("").to_string();
        if u["groups"].is_null() {
            out.push((nm, None));
        } else {
            let mut set: BTreeSet<String> = str_items(&u["groups"])
                .into_iter()
                .map(String::from)
                .collect();
            for (g, m) in &policy_groups {
                if m.contains(&nm.as_str()) {
                    set.insert(g.to_string());
                }
            }
            out.push((nm, Some(set.into_iter().collect())));
        }
    }
    out
}

/// Each policy group's members among the listed users.
pub fn group_members(canonical: &Value) -> Vec<(String, Vec<String>)> {
    let empty = Value::Array(vec![]);
    let listed: Vec<&Value> = py::or(canonical.get("users"), &empty)
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let mut out = Vec::new();
    for g in py::or(canonical.get("groups"), &empty)
        .as_array()
        .into_iter()
        .flatten()
    {
        let gname = g["name"].as_str().unwrap_or("");
        let mut set: BTreeSet<String> = str_items(&g["members"])
            .into_iter()
            .map(String::from)
            .collect();
        for u in &listed {
            if py::truthy(&u["groups"]) && str_items(&u["groups"]).contains(&gname) {
                set.insert(u["name"].as_str().unwrap_or("").to_string());
            }
        }
        out.push((gname.to_string(), set.into_iter().collect()));
    }
    out
}

/// The worker's input (`render_spec`): the content is normalized first, so this
/// never renders what was not validated here.
pub fn render_spec(content: &Value, label: &str) -> Result<String, PolicyError> {
    let c = normalize(content)?;
    let mut lines = vec![format!("V\t{SCHEMA_VERSION}")];
    if let Some(us) = c["users"].as_array() {
        lines.push("M\tusers".into());
        let exact = user_groups(&c);
        for u in us {
            let nm = u["name"].as_str().unwrap_or("");
            let g = exact
                .iter()
                .find(|(n, _)| n == nm)
                .and_then(|(_, g)| g.clone());
            let keys = &u["ssh_authorized_keys"];
            lines.push(
                [
                    "U".to_string(),
                    nm.to_string(),
                    if u["uid"].is_null() {
                        "-".into()
                    } else {
                        py::str_of(&u["uid"])
                    },
                    u["shell"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("-")
                        .to_string(),
                    u["home"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("-")
                        .to_string(),
                    if u["locked"].as_bool() == Some(true) {
                        "1".into()
                    } else {
                        "0".into()
                    },
                    match g {
                        None => "-".into(),
                        Some(g) if g.is_empty() => "!".into(),
                        Some(g) => g.join(","),
                    },
                    if keys.is_null() {
                        "-".into()
                    } else {
                        b64(&authorized_keys(&str_items(keys)))
                    },
                ]
                .join("\t"),
            );
        }
    }
    if let Some(gs) = c["groups"].as_array() {
        let members = group_members(&c);
        for g in gs {
            let nm = g["name"].as_str().unwrap_or("");
            let m = members
                .iter()
                .find(|(n, _)| n == nm)
                .map(|(_, m)| m.join(","))
                .unwrap_or_default();
            lines.push(
                [
                    "G".to_string(),
                    nm.to_string(),
                    if g["gid"].is_null() {
                        "-".into()
                    } else {
                        py::str_of(&g["gid"])
                    },
                    if m.is_empty() { "!".into() } else { m },
                ]
                .join("\t"),
            );
        }
    }
    if !c["sudoers"].is_null() {
        let has_rules = py::truthy(&c["sudoers"]["rules"]);
        lines.push(format!(
            "S\t{}",
            if has_rules {
                b64(&render_sudoers(&c["sudoers"], label))
            } else {
                "!".into()
            }
        ));
    }
    if !c["sshd"].is_null() {
        let sec = &c["sshd"];
        let has = py::truthy(&sec["settings"]);
        lines.push(format!(
            "D\t{}",
            if has {
                b64(&render_sshd(sec, label))
            } else {
                "!".into()
            }
        ));
        for (key, value) in sshd_effective(sec) {
            lines.push(format!("E\t{key}\t{}", b64(&value)));
        }
    }
    for (part, vals) in c["password"].as_object().into_iter().flatten() {
        for (k, v) in vals.as_object().into_iter().flatten() {
            lines.push(format!("P\t{part}\t{k}\t{}", py::str_of(v)));
        }
    }
    for f in c["files"].as_array().into_iter().flatten() {
        let s = |k: &str| {
            f[k].as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_string()
        };
        lines.push(
            [
                "F".to_string(),
                s("path"),
                s("owner"),
                s("group"),
                s("mode"),
            ]
            .join("\t"),
        );
    }
    Ok(lines.join("\n") + "\n")
}

// ── SeyalRun's own login ─────────────────────────────────────────────────────

/// What in this (canonical) policy would cut off SeyalRun's own login to the host.
pub fn lockout_problems(canonical: &Value, login: &str, auth: &str) -> Vec<String> {
    let mut out = Vec::new();
    let empty_a = Value::Array(vec![]);
    let empty_o = Value::Object(Map::new());
    let users: Vec<&str> = py::or(canonical.get("users"), &empty_a)
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|u| u["name"].as_str())
        .collect();
    let rl = py::repr_str(login);
    if users.contains(&login) {
        out.push(format!(
            "SeyalRun logs in to this host as {rl}; a policy cannot manage that account"
        ));
    }
    let s = py::or(
        py::or(canonical.get("sshd"), &empty_o).get("settings"),
        &empty_o,
    );
    let sv = |k: &str| s.get(k).and_then(Value::as_str);
    if login == "root" {
        let prl = sv("PermitRootLogin");
        if matches!(prl, Some("no") | Some("forced-commands-only"))
            || (prl == Some("prohibit-password") && auth != "publickey")
        {
            out.push(format!(
                "PermitRootLogin {} would refuse SeyalRun's root login",
                prl.unwrap_or("None")
            ));
        }
    }
    if auth == "publickey" && sv("PubkeyAuthentication") == Some("no") {
        out.push("PubkeyAuthentication no would refuse SeyalRun's key login".into());
    }
    if auth == "password"
        && sv("PasswordAuthentication") == Some("no")
        && sv("KbdInteractiveAuthentication") != Some("yes")
    {
        out.push("PasswordAuthentication no would refuse SeyalRun's password login".into());
    }
    if let Some(allow) = s.get("AllowUsers") {
        if !str_items(allow).contains(&login) {
            out.push(format!(
                "AllowUsers does not include {rl}, the account SeyalRun logs in with"
            ));
        }
    }
    if s.get("DenyUsers")
        .is_some_and(|d| str_items(d).contains(&login))
    {
        out.push(format!(
            "DenyUsers includes {rl}, the account SeyalRun logs in with"
        ));
    }
    out
}

/// Python semantics the policy and host-operation validators lean on: `str()` and
/// `repr()` of JSON values, `str.strip`/`split`/`isspace`, `\d` (Unicode `Nd`),
/// truthiness, `int`-vs-`float` of a JSON number, and `==`/hash equality of the
/// hashable JSON values (`1 == 1.0 == True`).
///
/// A JSON number is a Python `int` when its literal is only `-` and digits (the
/// same rule as `pyval.rs`), otherwise a `float`.
pub mod py {
    use serde_json::{Number, Value};

    /// Python `str.isspace` for one char.
    pub fn is_space(c: char) -> bool {
        PY_SPACES.binary_search(&(c as u32)).is_ok()
    }

    /// `str.strip()` with no argument.
    pub fn strip(s: &str) -> &str {
        s.trim_matches(is_space)
    }

    /// `str.split()` with no argument.
    pub fn split_ws(s: &str) -> Vec<&str> {
        s.split(is_space).filter(|p| !p.is_empty()).collect()
    }

    /// The value of a Python `\d` (Unicode `Nd`) digit, as `int()` reads it.
    pub fn digit_value(c: char) -> Option<u32> {
        let u = c as u32;
        let i = PY_DIGIT_ZEROS.partition_point(|&z| z <= u);
        if i == 0 {
            return None;
        }
        let z = PY_DIGIT_ZEROS[i - 1];
        (u - z < 10).then_some(u - z)
    }

    /// A regex character-class body equal to Python's `\d` (Unicode 15.0 `Nd`).
    pub fn digit_class() -> String {
        PY_DIGIT_ZEROS
            .iter()
            .map(|z| format!("\\x{{{:x}}}-\\x{{{:x}}}", z, z + 9))
            .collect()
    }

    /// A regex character-class body equal to Python's `\s` (`str.isspace`).
    pub fn space_class() -> String {
        PY_SPACES.iter().map(|z| format!("\\x{{{z:x}}}")).collect()
    }

    pub fn is_printable(c: char) -> bool {
        let u = c as u32;
        let i = PY_NONPRINTABLE.partition_point(|&(lo, _)| lo <= u);
        !(i > 0 && u <= PY_NONPRINTABLE[i - 1].1)
    }

    /// `repr(str)`.
    pub fn repr_str(s: &str) -> String {
        let quote = if s.contains('\'') && !s.contains('"') {
            '"'
        } else {
            '\''
        };
        let mut out = String::with_capacity(s.len() + 2);
        out.push(quote);
        for c in s.chars() {
            let u = c as u32;
            if c == quote || c == '\\' {
                out.push('\\');
                out.push(c);
            } else if c == '\t' {
                out.push_str("\\t");
            } else if c == '\n' {
                out.push_str("\\n");
            } else if c == '\r' {
                out.push_str("\\r");
            } else if u < 0x20 || u == 0x7f {
                out.push_str(&format!("\\x{u:02x}"));
            } else if u < 0x7f || is_printable(c) {
                out.push(c);
            } else if u <= 0xff {
                out.push_str(&format!("\\x{u:02x}"));
            } else if u <= 0xffff {
                out.push_str(&format!("\\u{u:04x}"));
            } else {
                out.push_str(&format!("\\U{u:08x}"));
            }
        }
        out.push(quote);
        out
    }

    /// The first `n` characters (code points), like `s[:n]`.
    pub fn take_chars(s: &str, n: usize) -> &str {
        match s.char_indices().nth(n) {
            Some((i, _)) => &s[..i],
            None => s,
        }
    }

    /// Python `len()` of a str.
    pub fn len_chars(s: &str) -> usize {
        s.chars().count()
    }

    /// True when the JSON number is a Python `int`.
    pub fn number_is_int(n: &Number) -> bool {
        let t = n.to_string();
        !t.is_empty() && t.bytes().all(|b| b == b'-' || b.is_ascii_digit())
    }

    /// `type(v) is int` (a bool is not).
    pub fn is_int(v: &Value) -> bool {
        matches!(v, Value::Number(n) if number_is_int(n))
    }

    /// The decimal text of an int literal as Python prints it ("-0" is "0").
    pub fn int_text(n: &Number) -> String {
        let t = n.to_string();
        let (neg, digits) = match t.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, t.as_str()),
        };
        let digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            "0".into()
        } else if neg {
            format!("-{digits}")
        } else {
            digits.into()
        }
    }

    /// The value of an int, saturated to the i128 range (enough for every range check).
    pub fn int_value(n: &Number) -> i128 {
        let t = int_text(n);
        t.parse::<i128>().unwrap_or(if t.starts_with('-') {
            i128::MIN
        } else {
            i128::MAX
        })
    }

    /// The Python float a non-int JSON number becomes (`float(literal)`).
    pub fn float_value(n: &Number) -> f64 {
        n.to_string().parse::<f64>().unwrap_or(f64::NAN)
    }

    /// `repr(float)`.
    pub fn float_repr(f: f64) -> String {
        if f.is_nan() {
            return "nan".into();
        }
        if f.is_infinite() {
            return if f > 0.0 { "inf".into() } else { "-inf".into() };
        }
        if f == 0.0 {
            return if f.is_sign_negative() {
                "-0.0".into()
            } else {
                "0.0".into()
            };
        }
        let sci = format!("{:e}", f.abs());
        let (mant, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
        let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
        let exp: i32 = exp.parse().unwrap_or(0);
        let decpt = exp + 1;
        let sign = if f < 0.0 { "-" } else { "" };
        let n = digits.len() as i32;
        let body = if decpt <= -4 || decpt > 16 {
            let mut s = digits[..1].to_string();
            if n > 1 {
                s.push('.');
                s.push_str(&digits[1..]);
            }
            let e = decpt - 1;
            s.push_str(&format!("e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs()));
            s
        } else if decpt <= 0 {
            format!("0.{}{}", "0".repeat((-decpt) as usize), digits)
        } else if decpt >= n {
            format!("{}{}.0", digits, "0".repeat((decpt - n) as usize))
        } else {
            format!(
                "{}.{}",
                &digits[..decpt as usize],
                &digits[decpt as usize..]
            )
        };
        format!("{sign}{body}")
    }

    /// `repr()` of a JSON value as Python holds it after `json.loads`.
    pub fn repr(v: &Value) -> String {
        match v {
            Value::String(s) => repr_str(s),
            _ => str_of(v),
        }
    }

    /// `str()` of a JSON value as Python holds it after `json.loads`.
    pub fn str_of(v: &Value) -> String {
        match v {
            Value::Null => "None".into(),
            Value::Bool(true) => "True".into(),
            Value::Bool(false) => "False".into(),
            Value::Number(n) if number_is_int(n) => int_text(n),
            Value::Number(n) => float_repr(float_value(n)),
            Value::String(s) => s.clone(),
            Value::Array(a) => {
                let parts: Vec<String> = a.iter().map(repr).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Object(o) => {
                let parts: Vec<String> = o
                    .iter()
                    .map(|(k, v)| format!("{}: {}", repr_str(k), repr(v)))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// Python's `type(v).__name__`.
    pub fn type_name(v: &Value) -> &'static str {
        match v {
            Value::Null => "NoneType",
            Value::Bool(_) => "bool",
            Value::Number(n) if number_is_int(n) => "int",
            Value::Number(_) => "float",
            Value::String(_) => "str",
            Value::Array(_) => "list",
            Value::Object(_) => "dict",
        }
    }

    /// Python truthiness.
    pub fn truthy(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) if number_is_int(n) => int_text(n) != "0",
            Value::Number(n) => float_value(n) != 0.0,
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
        }
    }

    /// `x or default`.
    pub fn or<'a>(v: Option<&'a Value>, default: &'a Value) -> &'a Value {
        match v {
            Some(x) if truthy(x) => x,
            _ => default,
        }
    }

    /// `hash(v)` would raise for a list or dict: the TypeError text.
    pub fn unhashable(v: &Value) -> Option<String> {
        match v {
            Value::Array(_) | Value::Object(_) => {
                Some(format!("unhashable type: '{}'", type_name(v)))
            }
            _ => None,
        }
    }

    /// The exact integer a number (or bool) equals, as normalized decimal text;
    /// None for a float with a fraction or a non-number.
    fn integral_text(v: &Value) -> Option<String> {
        match v {
            Value::Bool(b) => Some(if *b { "1".into() } else { "0".into() }),
            Value::Number(n) if number_is_int(n) => Some(int_text(n)),
            Value::Number(n) => {
                let f = float_value(n);
                if f.is_finite() && f.fract() == 0.0 {
                    let t = format!("{f:.0}");
                    Some(if t == "-0" { "0".into() } else { t })
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// `a == b` for JSON values (lists and dicts compare element-wise).
    pub fn eq(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Null, Value::Null) => true,
            (Value::String(x), Value::String(y)) => x == y,
            (Value::Array(x), Value::Array(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(p, q)| eq(p, q))
            }
            (Value::Object(x), Value::Object(y)) => {
                x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| eq(v, w)))
            }
            (Value::Bool(_) | Value::Number(_), Value::Bool(_) | Value::Number(_)) => {
                match (integral_text(a), integral_text(b)) {
                    (Some(x), Some(y)) => x == y,
                    (None, None) => match (a, b) {
                        (Value::Number(x), Value::Number(y)) => float_value(x) == float_value(y),
                        _ => false,
                    },
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// `list(dict.fromkeys(items))`: TypeError text for an unhashable item.
    pub fn dedupe(items: &[Value]) -> Result<Vec<Value>, String> {
        let mut out: Vec<Value> = Vec::new();
        for it in items {
            if let Some(e) = unhashable(it) {
                return Err(e);
            }
            if !out.iter().any(|o| eq(o, it)) {
                out.push(it.clone());
            }
        }
        Ok(out)
    }

    /// `json.dumps(v, sort_keys=sort_keys, separators=(",", ":"))` (ensure_ascii).
    pub fn json_dumps_compact(v: &Value, sort_keys: bool) -> String {
        let mut out = String::new();
        dump(v, sort_keys, &mut out);
        out
    }

    fn dump(v: &Value, sort_keys: bool, out: &mut String) {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) if number_is_int(n) => out.push_str(&int_text(n)),
            Value::Number(n) => {
                let f = float_value(n);
                out.push_str(&if f.is_nan() {
                    "NaN".to_string()
                } else if f.is_infinite() {
                    if f > 0.0 {
                        "Infinity".to_string()
                    } else {
                        "-Infinity".to_string()
                    }
                } else {
                    float_repr(f)
                })
            }
            Value::String(s) => dump_str(s, out),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    dump(x, sort_keys, out);
                }
                out.push(']');
            }
            Value::Object(o) => {
                let mut items: Vec<(&String, &Value)> = o.iter().collect();
                if sort_keys {
                    items.sort_by(|a, b| a.0.cmp(b.0));
                }
                out.push('{');
                for (i, (k, x)) in items.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    dump_str(k, out);
                    out.push(':');
                    dump(x, sort_keys, out);
                }
                out.push('}');
            }
        }
    }

    fn dump_str(s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                    let mut buf = [0u16; 2];
                    for u in c.encode_utf16(&mut buf) {
                        out.push_str(&format!("\\u{u:04x}"));
                    }
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    /// Python 3.12 (Unicode 15.0) `Nd` digits: the code point of each run's zero.
    const PY_DIGIT_ZEROS: [u32; 68] = [
        0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66,
        0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
        0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0,
        0xff10, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
        0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60,
        0x16ac0, 0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0,
        0x1e950, 0x1fbf0,
    ];
    /// Python `str.isspace` code points.
    const PY_SPACES: [u32; 29] = [
        0x9, 0xa, 0xb, 0xc, 0xd, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001,
        0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029,
        0x202f, 0x205f, 0x3000,
    ];
    /// Python 3.12 non-printable ranges (inclusive), for `repr()`.
    const PY_NONPRINTABLE: [(u32, u32); 712] = [
        (0x0, 0x1f),
        (0x7f, 0xa0),
        (0xad, 0xad),
        (0x378, 0x379),
        (0x380, 0x383),
        (0x38b, 0x38b),
        (0x38d, 0x38d),
        (0x3a2, 0x3a2),
        (0x530, 0x530),
        (0x557, 0x558),
        (0x58b, 0x58c),
        (0x590, 0x590),
        (0x5c8, 0x5cf),
        (0x5eb, 0x5ee),
        (0x5f5, 0x605),
        (0x61c, 0x61c),
        (0x6dd, 0x6dd),
        (0x70e, 0x70f),
        (0x74b, 0x74c),
        (0x7b2, 0x7bf),
        (0x7fb, 0x7fc),
        (0x82e, 0x82f),
        (0x83f, 0x83f),
        (0x85c, 0x85d),
        (0x85f, 0x85f),
        (0x86b, 0x86f),
        (0x88f, 0x897),
        (0x8e2, 0x8e2),
        (0x984, 0x984),
        (0x98d, 0x98e),
        (0x991, 0x992),
        (0x9a9, 0x9a9),
        (0x9b1, 0x9b1),
        (0x9b3, 0x9b5),
        (0x9ba, 0x9bb),
        (0x9c5, 0x9c6),
        (0x9c9, 0x9ca),
        (0x9cf, 0x9d6),
        (0x9d8, 0x9db),
        (0x9de, 0x9de),
        (0x9e4, 0x9e5),
        (0x9ff, 0xa00),
        (0xa04, 0xa04),
        (0xa0b, 0xa0e),
        (0xa11, 0xa12),
        (0xa29, 0xa29),
        (0xa31, 0xa31),
        (0xa34, 0xa34),
        (0xa37, 0xa37),
        (0xa3a, 0xa3b),
        (0xa3d, 0xa3d),
        (0xa43, 0xa46),
        (0xa49, 0xa4a),
        (0xa4e, 0xa50),
        (0xa52, 0xa58),
        (0xa5d, 0xa5d),
        (0xa5f, 0xa65),
        (0xa77, 0xa80),
        (0xa84, 0xa84),
        (0xa8e, 0xa8e),
        (0xa92, 0xa92),
        (0xaa9, 0xaa9),
        (0xab1, 0xab1),
        (0xab4, 0xab4),
        (0xaba, 0xabb),
        (0xac6, 0xac6),
        (0xaca, 0xaca),
        (0xace, 0xacf),
        (0xad1, 0xadf),
        (0xae4, 0xae5),
        (0xaf2, 0xaf8),
        (0xb00, 0xb00),
        (0xb04, 0xb04),
        (0xb0d, 0xb0e),
        (0xb11, 0xb12),
        (0xb29, 0xb29),
        (0xb31, 0xb31),
        (0xb34, 0xb34),
        (0xb3a, 0xb3b),
        (0xb45, 0xb46),
        (0xb49, 0xb4a),
        (0xb4e, 0xb54),
        (0xb58, 0xb5b),
        (0xb5e, 0xb5e),
        (0xb64, 0xb65),
        (0xb78, 0xb81),
        (0xb84, 0xb84),
        (0xb8b, 0xb8d),
        (0xb91, 0xb91),
        (0xb96, 0xb98),
        (0xb9b, 0xb9b),
        (0xb9d, 0xb9d),
        (0xba0, 0xba2),
        (0xba5, 0xba7),
        (0xbab, 0xbad),
        (0xbba, 0xbbd),
        (0xbc3, 0xbc5),
        (0xbc9, 0xbc9),
        (0xbce, 0xbcf),
        (0xbd1, 0xbd6),
        (0xbd8, 0xbe5),
        (0xbfb, 0xbff),
        (0xc0d, 0xc0d),
        (0xc11, 0xc11),
        (0xc29, 0xc29),
        (0xc3a, 0xc3b),
        (0xc45, 0xc45),
        (0xc49, 0xc49),
        (0xc4e, 0xc54),
        (0xc57, 0xc57),
        (0xc5b, 0xc5c),
        (0xc5e, 0xc5f),
        (0xc64, 0xc65),
        (0xc70, 0xc76),
        (0xc8d, 0xc8d),
        (0xc91, 0xc91),
        (0xca9, 0xca9),
        (0xcb4, 0xcb4),
        (0xcba, 0xcbb),
        (0xcc5, 0xcc5),
        (0xcc9, 0xcc9),
        (0xcce, 0xcd4),
        (0xcd7, 0xcdc),
        (0xcdf, 0xcdf),
        (0xce4, 0xce5),
        (0xcf0, 0xcf0),
        (0xcf4, 0xcff),
        (0xd0d, 0xd0d),
        (0xd11, 0xd11),
        (0xd45, 0xd45),
        (0xd49, 0xd49),
        (0xd50, 0xd53),
        (0xd64, 0xd65),
        (0xd80, 0xd80),
        (0xd84, 0xd84),
        (0xd97, 0xd99),
        (0xdb2, 0xdb2),
        (0xdbc, 0xdbc),
        (0xdbe, 0xdbf),
        (0xdc7, 0xdc9),
        (0xdcb, 0xdce),
        (0xdd5, 0xdd5),
        (0xdd7, 0xdd7),
        (0xde0, 0xde5),
        (0xdf0, 0xdf1),
        (0xdf5, 0xe00),
        (0xe3b, 0xe3e),
        (0xe5c, 0xe80),
        (0xe83, 0xe83),
        (0xe85, 0xe85),
        (0xe8b, 0xe8b),
        (0xea4, 0xea4),
        (0xea6, 0xea6),
        (0xebe, 0xebf),
        (0xec5, 0xec5),
        (0xec7, 0xec7),
        (0xecf, 0xecf),
        (0xeda, 0xedb),
        (0xee0, 0xeff),
        (0xf48, 0xf48),
        (0xf6d, 0xf70),
        (0xf98, 0xf98),
        (0xfbd, 0xfbd),
        (0xfcd, 0xfcd),
        (0xfdb, 0xfff),
        (0x10c6, 0x10c6),
        (0x10c8, 0x10cc),
        (0x10ce, 0x10cf),
        (0x1249, 0x1249),
        (0x124e, 0x124f),
        (0x1257, 0x1257),
        (0x1259, 0x1259),
        (0x125e, 0x125f),
        (0x1289, 0x1289),
        (0x128e, 0x128f),
        (0x12b1, 0x12b1),
        (0x12b6, 0x12b7),
        (0x12bf, 0x12bf),
        (0x12c1, 0x12c1),
        (0x12c6, 0x12c7),
        (0x12d7, 0x12d7),
        (0x1311, 0x1311),
        (0x1316, 0x1317),
        (0x135b, 0x135c),
        (0x137d, 0x137f),
        (0x139a, 0x139f),
        (0x13f6, 0x13f7),
        (0x13fe, 0x13ff),
        (0x1680, 0x1680),
        (0x169d, 0x169f),
        (0x16f9, 0x16ff),
        (0x1716, 0x171e),
        (0x1737, 0x173f),
        (0x1754, 0x175f),
        (0x176d, 0x176d),
        (0x1771, 0x1771),
        (0x1774, 0x177f),
        (0x17de, 0x17df),
        (0x17ea, 0x17ef),
        (0x17fa, 0x17ff),
        (0x180e, 0x180e),
        (0x181a, 0x181f),
        (0x1879, 0x187f),
        (0x18ab, 0x18af),
        (0x18f6, 0x18ff),
        (0x191f, 0x191f),
        (0x192c, 0x192f),
        (0x193c, 0x193f),
        (0x1941, 0x1943),
        (0x196e, 0x196f),
        (0x1975, 0x197f),
        (0x19ac, 0x19af),
        (0x19ca, 0x19cf),
        (0x19db, 0x19dd),
        (0x1a1c, 0x1a1d),
        (0x1a5f, 0x1a5f),
        (0x1a7d, 0x1a7e),
        (0x1a8a, 0x1a8f),
        (0x1a9a, 0x1a9f),
        (0x1aae, 0x1aaf),
        (0x1acf, 0x1aff),
        (0x1b4d, 0x1b4f),
        (0x1b7f, 0x1b7f),
        (0x1bf4, 0x1bfb),
        (0x1c38, 0x1c3a),
        (0x1c4a, 0x1c4c),
        (0x1c89, 0x1c8f),
        (0x1cbb, 0x1cbc),
        (0x1cc8, 0x1ccf),
        (0x1cfb, 0x1cff),
        (0x1f16, 0x1f17),
        (0x1f1e, 0x1f1f),
        (0x1f46, 0x1f47),
        (0x1f4e, 0x1f4f),
        (0x1f58, 0x1f58),
        (0x1f5a, 0x1f5a),
        (0x1f5c, 0x1f5c),
        (0x1f5e, 0x1f5e),
        (0x1f7e, 0x1f7f),
        (0x1fb5, 0x1fb5),
        (0x1fc5, 0x1fc5),
        (0x1fd4, 0x1fd5),
        (0x1fdc, 0x1fdc),
        (0x1ff0, 0x1ff1),
        (0x1ff5, 0x1ff5),
        (0x1fff, 0x200f),
        (0x2028, 0x202f),
        (0x205f, 0x206f),
        (0x2072, 0x2073),
        (0x208f, 0x208f),
        (0x209d, 0x209f),
        (0x20c1, 0x20cf),
        (0x20f1, 0x20ff),
        (0x218c, 0x218f),
        (0x2427, 0x243f),
        (0x244b, 0x245f),
        (0x2b74, 0x2b75),
        (0x2b96, 0x2b96),
        (0x2cf4, 0x2cf8),
        (0x2d26, 0x2d26),
        (0x2d28, 0x2d2c),
        (0x2d2e, 0x2d2f),
        (0x2d68, 0x2d6e),
        (0x2d71, 0x2d7e),
        (0x2d97, 0x2d9f),
        (0x2da7, 0x2da7),
        (0x2daf, 0x2daf),
        (0x2db7, 0x2db7),
        (0x2dbf, 0x2dbf),
        (0x2dc7, 0x2dc7),
        (0x2dcf, 0x2dcf),
        (0x2dd7, 0x2dd7),
        (0x2ddf, 0x2ddf),
        (0x2e5e, 0x2e7f),
        (0x2e9a, 0x2e9a),
        (0x2ef4, 0x2eff),
        (0x2fd6, 0x2fef),
        (0x2ffc, 0x3000),
        (0x3040, 0x3040),
        (0x3097, 0x3098),
        (0x3100, 0x3104),
        (0x3130, 0x3130),
        (0x318f, 0x318f),
        (0x31e4, 0x31ef),
        (0x321f, 0x321f),
        (0xa48d, 0xa48f),
        (0xa4c7, 0xa4cf),
        (0xa62c, 0xa63f),
        (0xa6f8, 0xa6ff),
        (0xa7cb, 0xa7cf),
        (0xa7d2, 0xa7d2),
        (0xa7d4, 0xa7d4),
        (0xa7da, 0xa7f1),
        (0xa82d, 0xa82f),
        (0xa83a, 0xa83f),
        (0xa878, 0xa87f),
        (0xa8c6, 0xa8cd),
        (0xa8da, 0xa8df),
        (0xa954, 0xa95e),
        (0xa97d, 0xa97f),
        (0xa9ce, 0xa9ce),
        (0xa9da, 0xa9dd),
        (0xa9ff, 0xa9ff),
        (0xaa37, 0xaa3f),
        (0xaa4e, 0xaa4f),
        (0xaa5a, 0xaa5b),
        (0xaac3, 0xaada),
        (0xaaf7, 0xab00),
        (0xab07, 0xab08),
        (0xab0f, 0xab10),
        (0xab17, 0xab1f),
        (0xab27, 0xab27),
        (0xab2f, 0xab2f),
        (0xab6c, 0xab6f),
        (0xabee, 0xabef),
        (0xabfa, 0xabff),
        (0xd7a4, 0xd7af),
        (0xd7c7, 0xd7ca),
        (0xd7fc, 0xf8ff),
        (0xfa6e, 0xfa6f),
        (0xfada, 0xfaff),
        (0xfb07, 0xfb12),
        (0xfb18, 0xfb1c),
        (0xfb37, 0xfb37),
        (0xfb3d, 0xfb3d),
        (0xfb3f, 0xfb3f),
        (0xfb42, 0xfb42),
        (0xfb45, 0xfb45),
        (0xfbc3, 0xfbd2),
        (0xfd90, 0xfd91),
        (0xfdc8, 0xfdce),
        (0xfdd0, 0xfdef),
        (0xfe1a, 0xfe1f),
        (0xfe53, 0xfe53),
        (0xfe67, 0xfe67),
        (0xfe6c, 0xfe6f),
        (0xfe75, 0xfe75),
        (0xfefd, 0xff00),
        (0xffbf, 0xffc1),
        (0xffc8, 0xffc9),
        (0xffd0, 0xffd1),
        (0xffd8, 0xffd9),
        (0xffdd, 0xffdf),
        (0xffe7, 0xffe7),
        (0xffef, 0xfffb),
        (0xfffe, 0xffff),
        (0x1000c, 0x1000c),
        (0x10027, 0x10027),
        (0x1003b, 0x1003b),
        (0x1003e, 0x1003e),
        (0x1004e, 0x1004f),
        (0x1005e, 0x1007f),
        (0x100fb, 0x100ff),
        (0x10103, 0x10106),
        (0x10134, 0x10136),
        (0x1018f, 0x1018f),
        (0x1019d, 0x1019f),
        (0x101a1, 0x101cf),
        (0x101fe, 0x1027f),
        (0x1029d, 0x1029f),
        (0x102d1, 0x102df),
        (0x102fc, 0x102ff),
        (0x10324, 0x1032c),
        (0x1034b, 0x1034f),
        (0x1037b, 0x1037f),
        (0x1039e, 0x1039e),
        (0x103c4, 0x103c7),
        (0x103d6, 0x103ff),
        (0x1049e, 0x1049f),
        (0x104aa, 0x104af),
        (0x104d4, 0x104d7),
        (0x104fc, 0x104ff),
        (0x10528, 0x1052f),
        (0x10564, 0x1056e),
        (0x1057b, 0x1057b),
        (0x1058b, 0x1058b),
        (0x10593, 0x10593),
        (0x10596, 0x10596),
        (0x105a2, 0x105a2),
        (0x105b2, 0x105b2),
        (0x105ba, 0x105ba),
        (0x105bd, 0x105ff),
        (0x10737, 0x1073f),
        (0x10756, 0x1075f),
        (0x10768, 0x1077f),
        (0x10786, 0x10786),
        (0x107b1, 0x107b1),
        (0x107bb, 0x107ff),
        (0x10806, 0x10807),
        (0x10809, 0x10809),
        (0x10836, 0x10836),
        (0x10839, 0x1083b),
        (0x1083d, 0x1083e),
        (0x10856, 0x10856),
        (0x1089f, 0x108a6),
        (0x108b0, 0x108df),
        (0x108f3, 0x108f3),
        (0x108f6, 0x108fa),
        (0x1091c, 0x1091e),
        (0x1093a, 0x1093e),
        (0x10940, 0x1097f),
        (0x109b8, 0x109bb),
        (0x109d0, 0x109d1),
        (0x10a04, 0x10a04),
        (0x10a07, 0x10a0b),
        (0x10a14, 0x10a14),
        (0x10a18, 0x10a18),
        (0x10a36, 0x10a37),
        (0x10a3b, 0x10a3e),
        (0x10a49, 0x10a4f),
        (0x10a59, 0x10a5f),
        (0x10aa0, 0x10abf),
        (0x10ae7, 0x10aea),
        (0x10af7, 0x10aff),
        (0x10b36, 0x10b38),
        (0x10b56, 0x10b57),
        (0x10b73, 0x10b77),
        (0x10b92, 0x10b98),
        (0x10b9d, 0x10ba8),
        (0x10bb0, 0x10bff),
        (0x10c49, 0x10c7f),
        (0x10cb3, 0x10cbf),
        (0x10cf3, 0x10cf9),
        (0x10d28, 0x10d2f),
        (0x10d3a, 0x10e5f),
        (0x10e7f, 0x10e7f),
        (0x10eaa, 0x10eaa),
        (0x10eae, 0x10eaf),
        (0x10eb2, 0x10efc),
        (0x10f28, 0x10f2f),
        (0x10f5a, 0x10f6f),
        (0x10f8a, 0x10faf),
        (0x10fcc, 0x10fdf),
        (0x10ff7, 0x10fff),
        (0x1104e, 0x11051),
        (0x11076, 0x1107e),
        (0x110bd, 0x110bd),
        (0x110c3, 0x110cf),
        (0x110e9, 0x110ef),
        (0x110fa, 0x110ff),
        (0x11135, 0x11135),
        (0x11148, 0x1114f),
        (0x11177, 0x1117f),
        (0x111e0, 0x111e0),
        (0x111f5, 0x111ff),
        (0x11212, 0x11212),
        (0x11242, 0x1127f),
        (0x11287, 0x11287),
        (0x11289, 0x11289),
        (0x1128e, 0x1128e),
        (0x1129e, 0x1129e),
        (0x112aa, 0x112af),
        (0x112eb, 0x112ef),
        (0x112fa, 0x112ff),
        (0x11304, 0x11304),
        (0x1130d, 0x1130e),
        (0x11311, 0x11312),
        (0x11329, 0x11329),
        (0x11331, 0x11331),
        (0x11334, 0x11334),
        (0x1133a, 0x1133a),
        (0x11345, 0x11346),
        (0x11349, 0x1134a),
        (0x1134e, 0x1134f),
        (0x11351, 0x11356),
        (0x11358, 0x1135c),
        (0x11364, 0x11365),
        (0x1136d, 0x1136f),
        (0x11375, 0x113ff),
        (0x1145c, 0x1145c),
        (0x11462, 0x1147f),
        (0x114c8, 0x114cf),
        (0x114da, 0x1157f),
        (0x115b6, 0x115b7),
        (0x115de, 0x115ff),
        (0x11645, 0x1164f),
        (0x1165a, 0x1165f),
        (0x1166d, 0x1167f),
        (0x116ba, 0x116bf),
        (0x116ca, 0x116ff),
        (0x1171b, 0x1171c),
        (0x1172c, 0x1172f),
        (0x11747, 0x117ff),
        (0x1183c, 0x1189f),
        (0x118f3, 0x118fe),
        (0x11907, 0x11908),
        (0x1190a, 0x1190b),
        (0x11914, 0x11914),
        (0x11917, 0x11917),
        (0x11936, 0x11936),
        (0x11939, 0x1193a),
        (0x11947, 0x1194f),
        (0x1195a, 0x1199f),
        (0x119a8, 0x119a9),
        (0x119d8, 0x119d9),
        (0x119e5, 0x119ff),
        (0x11a48, 0x11a4f),
        (0x11aa3, 0x11aaf),
        (0x11af9, 0x11aff),
        (0x11b0a, 0x11bff),
        (0x11c09, 0x11c09),
        (0x11c37, 0x11c37),
        (0x11c46, 0x11c4f),
        (0x11c6d, 0x11c6f),
        (0x11c90, 0x11c91),
        (0x11ca8, 0x11ca8),
        (0x11cb7, 0x11cff),
        (0x11d07, 0x11d07),
        (0x11d0a, 0x11d0a),
        (0x11d37, 0x11d39),
        (0x11d3b, 0x11d3b),
        (0x11d3e, 0x11d3e),
        (0x11d48, 0x11d4f),
        (0x11d5a, 0x11d5f),
        (0x11d66, 0x11d66),
        (0x11d69, 0x11d69),
        (0x11d8f, 0x11d8f),
        (0x11d92, 0x11d92),
        (0x11d99, 0x11d9f),
        (0x11daa, 0x11edf),
        (0x11ef9, 0x11eff),
        (0x11f11, 0x11f11),
        (0x11f3b, 0x11f3d),
        (0x11f5a, 0x11faf),
        (0x11fb1, 0x11fbf),
        (0x11ff2, 0x11ffe),
        (0x1239a, 0x123ff),
        (0x1246f, 0x1246f),
        (0x12475, 0x1247f),
        (0x12544, 0x12f8f),
        (0x12ff3, 0x12fff),
        (0x13430, 0x1343f),
        (0x13456, 0x143ff),
        (0x14647, 0x167ff),
        (0x16a39, 0x16a3f),
        (0x16a5f, 0x16a5f),
        (0x16a6a, 0x16a6d),
        (0x16abf, 0x16abf),
        (0x16aca, 0x16acf),
        (0x16aee, 0x16aef),
        (0x16af6, 0x16aff),
        (0x16b46, 0x16b4f),
        (0x16b5a, 0x16b5a),
        (0x16b62, 0x16b62),
        (0x16b78, 0x16b7c),
        (0x16b90, 0x16e3f),
        (0x16e9b, 0x16eff),
        (0x16f4b, 0x16f4e),
        (0x16f88, 0x16f8e),
        (0x16fa0, 0x16fdf),
        (0x16fe5, 0x16fef),
        (0x16ff2, 0x16fff),
        (0x187f8, 0x187ff),
        (0x18cd6, 0x18cff),
        (0x18d09, 0x1afef),
        (0x1aff4, 0x1aff4),
        (0x1affc, 0x1affc),
        (0x1afff, 0x1afff),
        (0x1b123, 0x1b131),
        (0x1b133, 0x1b14f),
        (0x1b153, 0x1b154),
        (0x1b156, 0x1b163),
        (0x1b168, 0x1b16f),
        (0x1b2fc, 0x1bbff),
        (0x1bc6b, 0x1bc6f),
        (0x1bc7d, 0x1bc7f),
        (0x1bc89, 0x1bc8f),
        (0x1bc9a, 0x1bc9b),
        (0x1bca0, 0x1ceff),
        (0x1cf2e, 0x1cf2f),
        (0x1cf47, 0x1cf4f),
        (0x1cfc4, 0x1cfff),
        (0x1d0f6, 0x1d0ff),
        (0x1d127, 0x1d128),
        (0x1d173, 0x1d17a),
        (0x1d1eb, 0x1d1ff),
        (0x1d246, 0x1d2bf),
        (0x1d2d4, 0x1d2df),
        (0x1d2f4, 0x1d2ff),
        (0x1d357, 0x1d35f),
        (0x1d379, 0x1d3ff),
        (0x1d455, 0x1d455),
        (0x1d49d, 0x1d49d),
        (0x1d4a0, 0x1d4a1),
        (0x1d4a3, 0x1d4a4),
        (0x1d4a7, 0x1d4a8),
        (0x1d4ad, 0x1d4ad),
        (0x1d4ba, 0x1d4ba),
        (0x1d4bc, 0x1d4bc),
        (0x1d4c4, 0x1d4c4),
        (0x1d506, 0x1d506),
        (0x1d50b, 0x1d50c),
        (0x1d515, 0x1d515),
        (0x1d51d, 0x1d51d),
        (0x1d53a, 0x1d53a),
        (0x1d53f, 0x1d53f),
        (0x1d545, 0x1d545),
        (0x1d547, 0x1d549),
        (0x1d551, 0x1d551),
        (0x1d6a6, 0x1d6a7),
        (0x1d7cc, 0x1d7cd),
        (0x1da8c, 0x1da9a),
        (0x1daa0, 0x1daa0),
        (0x1dab0, 0x1deff),
        (0x1df1f, 0x1df24),
        (0x1df2b, 0x1dfff),
        (0x1e007, 0x1e007),
        (0x1e019, 0x1e01a),
        (0x1e022, 0x1e022),
        (0x1e025, 0x1e025),
        (0x1e02b, 0x1e02f),
        (0x1e06e, 0x1e08e),
        (0x1e090, 0x1e0ff),
        (0x1e12d, 0x1e12f),
        (0x1e13e, 0x1e13f),
        (0x1e14a, 0x1e14d),
        (0x1e150, 0x1e28f),
        (0x1e2af, 0x1e2bf),
        (0x1e2fa, 0x1e2fe),
        (0x1e300, 0x1e4cf),
        (0x1e4fa, 0x1e7df),
        (0x1e7e7, 0x1e7e7),
        (0x1e7ec, 0x1e7ec),
        (0x1e7ef, 0x1e7ef),
        (0x1e7ff, 0x1e7ff),
        (0x1e8c5, 0x1e8c6),
        (0x1e8d7, 0x1e8ff),
        (0x1e94c, 0x1e94f),
        (0x1e95a, 0x1e95d),
        (0x1e960, 0x1ec70),
        (0x1ecb5, 0x1ed00),
        (0x1ed3e, 0x1edff),
        (0x1ee04, 0x1ee04),
        (0x1ee20, 0x1ee20),
        (0x1ee23, 0x1ee23),
        (0x1ee25, 0x1ee26),
        (0x1ee28, 0x1ee28),
        (0x1ee33, 0x1ee33),
        (0x1ee38, 0x1ee38),
        (0x1ee3a, 0x1ee3a),
        (0x1ee3c, 0x1ee41),
        (0x1ee43, 0x1ee46),
        (0x1ee48, 0x1ee48),
        (0x1ee4a, 0x1ee4a),
        (0x1ee4c, 0x1ee4c),
        (0x1ee50, 0x1ee50),
        (0x1ee53, 0x1ee53),
        (0x1ee55, 0x1ee56),
        (0x1ee58, 0x1ee58),
        (0x1ee5a, 0x1ee5a),
        (0x1ee5c, 0x1ee5c),
        (0x1ee5e, 0x1ee5e),
        (0x1ee60, 0x1ee60),
        (0x1ee63, 0x1ee63),
        (0x1ee65, 0x1ee66),
        (0x1ee6b, 0x1ee6b),
        (0x1ee73, 0x1ee73),
        (0x1ee78, 0x1ee78),
        (0x1ee7d, 0x1ee7d),
        (0x1ee7f, 0x1ee7f),
        (0x1ee8a, 0x1ee8a),
        (0x1ee9c, 0x1eea0),
        (0x1eea4, 0x1eea4),
        (0x1eeaa, 0x1eeaa),
        (0x1eebc, 0x1eeef),
        (0x1eef2, 0x1efff),
        (0x1f02c, 0x1f02f),
        (0x1f094, 0x1f09f),
        (0x1f0af, 0x1f0b0),
        (0x1f0c0, 0x1f0c0),
        (0x1f0d0, 0x1f0d0),
        (0x1f0f6, 0x1f0ff),
        (0x1f1ae, 0x1f1e5),
        (0x1f203, 0x1f20f),
        (0x1f23c, 0x1f23f),
        (0x1f249, 0x1f24f),
        (0x1f252, 0x1f25f),
        (0x1f266, 0x1f2ff),
        (0x1f6d8, 0x1f6db),
        (0x1f6ed, 0x1f6ef),
        (0x1f6fd, 0x1f6ff),
        (0x1f777, 0x1f77a),
        (0x1f7da, 0x1f7df),
        (0x1f7ec, 0x1f7ef),
        (0x1f7f1, 0x1f7ff),
        (0x1f80c, 0x1f80f),
        (0x1f848, 0x1f84f),
        (0x1f85a, 0x1f85f),
        (0x1f888, 0x1f88f),
        (0x1f8ae, 0x1f8af),
        (0x1f8b2, 0x1f8ff),
        (0x1fa54, 0x1fa5f),
        (0x1fa6e, 0x1fa6f),
        (0x1fa7d, 0x1fa7f),
        (0x1fa89, 0x1fa8f),
        (0x1fabe, 0x1fabe),
        (0x1fac6, 0x1facd),
        (0x1fadc, 0x1fadf),
        (0x1fae9, 0x1faef),
        (0x1faf9, 0x1faff),
        (0x1fb93, 0x1fb93),
        (0x1fbcb, 0x1fbef),
        (0x1fbfa, 0x1ffff),
        (0x2a6e0, 0x2a6ff),
        (0x2b73a, 0x2b73f),
        (0x2b81e, 0x2b81f),
        (0x2cea2, 0x2ceaf),
        (0x2ebe1, 0x2f7ff),
        (0x2fa1e, 0x2ffff),
        (0x3134b, 0x3134f),
        (0x323b0, 0xe00ff),
        (0xe01f0, 0x10ffff),
    ];
}

#[cfg(test)]
pub(crate) mod tests {
    //! Differential test against `tests/serverpolicy_cases.jsonl`, recorded from the
    //! Python module (`libs/serverpolicy`) in the automation-service image. Line 1 holds
    //! the base policies; each case is a base plus replayable mutation ops.
    use super::*;
    use serde_json::Value;

    pub(crate) fn fixture(name: &str) -> Vec<Value> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(name);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("fixture line"))
            .collect()
    }

    fn step<'a>(v: &'a mut Value, k: &Value) -> &'a mut Value {
        match v {
            Value::Object(m) => m.get_mut(k.as_str().expect("key")).expect("path"),
            Value::Array(a) => &mut a[k.as_u64().expect("index") as usize],
            _ => panic!("bad path"),
        }
    }

    /// Replays the recorder's `apply(base, ops)`.
    pub(crate) fn apply_ops(base: &Value, ops: &Value) -> Value {
        let mut v = base.clone();
        for op in ops.as_array().into_iter().flatten() {
            let kind = op[0].as_str().unwrap_or("");
            let path = op[1].as_array().cloned().unwrap_or_default();
            if kind == "append" {
                let mut t = &mut v;
                for k in &path {
                    t = step(t, k);
                }
                t.as_array_mut().expect("list").push(op[2].clone());
                continue;
            }
            if path.is_empty() {
                v = op[2].clone();
                continue;
            }
            let mut t = &mut v;
            for k in &path[..path.len() - 1] {
                t = step(t, k);
            }
            let last = &path[path.len() - 1];
            match (t, kind) {
                (Value::Object(m), "del") => {
                    m.shift_remove(last.as_str().expect("key"));
                }
                (Value::Array(a), "del") => {
                    a.remove(last.as_u64().expect("index") as usize);
                }
                (Value::Object(m), _) => {
                    m.insert(last.as_str().expect("key").to_string(), op[2].clone());
                }
                (Value::Array(a), _) => a[last.as_u64().expect("index") as usize] = op[2].clone(),
                _ => panic!("bad op"),
            }
        }
        v
    }

    pub(crate) fn sha_hex(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    /// `{"ok": v}` or `{"okhash": [sha256, len]}` of the compact JSON dump.
    pub(crate) fn same_ok(expected: &Value, got: &Value) -> bool {
        let txt = py::json_dumps_compact(got, false);
        if let Some(ok) = expected.get("ok") {
            return py::json_dumps_compact(ok, false) == txt;
        }
        let h = &expected["okhash"];
        h[0].as_str() == Some(sha_hex(&txt).as_str())
            && h[1].as_u64() == Some(txt.chars().count() as u64)
    }

    fn pairs(v: &[(String, String)]) -> Value {
        Value::Array(
            v.iter()
                .map(|(a, b)| Value::from(vec![a.clone(), b.clone()]))
                .collect(),
        )
    }

    #[test]
    fn regexes_compile() {
        for r in [
            &NAME, &SHELL, &HOME, &KEY, &RUNAS, &CMD, &FILE, &ALGO, &MODE,
        ] {
            assert!(!r.as_str().is_empty());
        }
        assert!(KEY.is_match(&format!("ssh-rsa {}", "A".repeat(8192))));
        assert!(!KEY.is_match(&format!("ssh-rsa {}", "A".repeat(8193))));
    }

    #[test]
    fn python_reprs() {
        assert_eq!(py::repr_str("it's"), "\"it's\"");
        assert_eq!(py::repr_str("a'\"b"), "'a\\'\"b'");
        assert_eq!(
            py::repr_str("\u{7f}\u{85}\u{a0}é\u{200b}\u{1F600}"),
            "'\\x7f\\x85\\xa0é\\u200b\u{1F600}'"
        );
        for (f, s) in [
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (1e-5, "1e-05"),
            (-0.0, "-0.0"),
            (1.5, "1.5"),
            (1e300, "1e+300"),
        ] {
            assert_eq!(py::float_repr(f), s);
        }
    }

    #[test]
    fn differential_against_python() {
        let lines = fixture("serverpolicy_cases.jsonl");
        let bases = lines[0]["bases"].as_array().expect("bases").clone();
        let other = normalize(&lines[0]["other"]).expect("other policy");
        let (mut n, mut bad) = (0usize, Vec::new());
        for case in &lines[1..] {
            n += 1;
            let content = apply_ops(
                &bases[case["b"].as_u64().expect("b") as usize],
                &case["ops"],
            );
            let label = case["label"].as_str().unwrap_or("");
            let mut fails: Vec<String> = Vec::new();
            match (normalize(&content), case["norm"].get("err")) {
                (Err(e), Some(x)) => {
                    let kind = if e.is_policy_error() {
                        "PolicyError"
                    } else {
                        "TypeError"
                    };
                    if x[0] != kind || x[1] != e.is_policy_error() || x[2] != e.to_string() {
                        fails.push(format!("err {x} vs {kind} {e}"));
                    }
                }
                (Err(e), None) => fails.push(format!("rust error {e}")),
                (Ok(_), Some(x)) => fails.push(format!("python error {x}")),
                (Ok(c), None) => {
                    if !same_ok(&case["norm"], &c) {
                        fails.push(format!("canonical {}", py::json_dumps_compact(&c, false)));
                    }
                    let spec = render_spec(&content, label).unwrap_or_default();
                    let spec_ok = match &case["spec"] {
                        Value::String(s) => *s == spec,
                        h => {
                            h["sha"].as_str() == Some(sha_hex(&spec).as_str())
                                && h["len"].as_u64() == Some(spec.chars().count() as u64)
                        }
                    };
                    if !spec_ok {
                        fails.push(format!("spec {spec:?}"));
                    }
                    if case["hash"].as_str() != Some(content_hash(&c).as_str()) {
                        fails.push("content_hash".into());
                    }
                    if case["managed"] != Value::from(managed_sections(&c)) {
                        fails.push("managed_sections".into());
                    }
                    if case["conflicts"] != Value::from(conflicts(&c, &other)) {
                        fails.push(format!("conflicts {:?}", conflicts(&c, &other)));
                    }
                    for l in case["lockout"].as_array().into_iter().flatten() {
                        let got = lockout_problems(
                            &c,
                            l[0].as_str().unwrap_or(""),
                            l[1].as_str().unwrap_or(""),
                        );
                        if l[2] != Value::from(got.clone()) {
                            fails.push(format!("lockout {l} vs {got:?}"));
                        }
                    }
                    let eff = if c["sshd"].is_null() {
                        Value::Null
                    } else {
                        pairs(&sshd_effective(&c["sshd"]))
                    };
                    if case["eff"] != eff {
                        fails.push(format!("sshd_effective {eff}"));
                    }
                }
            }
            if !fails.is_empty() {
                bad.push(format!(
                    "case {n}: {} :: {}",
                    py::json_dumps_compact(&content, false),
                    fails.join(" | ")
                ));
            }
        }
        for b in bad.iter().take(25) {
            eprintln!("{}", py::take_chars(b, 1500));
        }
        eprintln!("serverpolicy: {n} cases, {} mismatches", bad.len());
        assert!(n > 1000 && bad.is_empty());
    }
}
