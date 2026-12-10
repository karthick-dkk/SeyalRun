//! Server policy language (port of `core/libs/serverpolicy/__init__.py`): validation and
//! canonical form of a policy, its content hash, the worker spec, the lock-out rail and the
//! worker report parser. Byte-compatible with the Python original (same normalised JSON,
//! same key order, same error text).

use crate::pystr;
use crate::pyval::{py_repr, py_str, py_strip, truthy};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::sync::OnceLock;

pub const SCHEMA_VERSION: i64 = 1;
pub const SECTIONS: [&str; 6] = ["users", "groups", "sudoers", "sshd", "password", "files"];
pub const SUDOERS_PATH: &str = "/etc/sudoers.d/90-seyalrun";
pub const SSHD_DROPIN: &str = "/etc/ssh/sshd_config.d/00-seyalrun.conf";
pub const MAX_USERS: usize = 200;
pub const MAX_GROUPS: usize = 100;
pub const MAX_RULES: usize = 100;
pub const MAX_FILES: usize = 200;
pub const MAX_KEYS: usize = 50;
pub const MAX_REPORT: usize = 8 * 1024 * 1024;

pub const RESERVED: &[&str] = &[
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

pub const PROTECTED_PREFIXES: [&str; 19] = [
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshdSpec {
    Enum(&'static [&'static str]),
    Int(i64, i64),
    Names,
    Algos,
}

const YESNO: &[&str] = &["yes", "no"];

/// `SSHD_KEYS` in the Python dict's insertion order.
pub static SSHD_KEYS: [(&str, SshdSpec); 27] = [
    (
        "PermitRootLogin",
        SshdSpec::Enum(&["yes", "no", "prohibit-password", "forced-commands-only"]),
    ),
    ("PasswordAuthentication", SshdSpec::Enum(YESNO)),
    ("PubkeyAuthentication", SshdSpec::Enum(YESNO)),
    ("KbdInteractiveAuthentication", SshdSpec::Enum(YESNO)),
    ("PermitEmptyPasswords", SshdSpec::Enum(YESNO)),
    ("HostbasedAuthentication", SshdSpec::Enum(YESNO)),
    ("IgnoreRhosts", SshdSpec::Enum(YESNO)),
    ("GSSAPIAuthentication", SshdSpec::Enum(YESNO)),
    ("X11Forwarding", SshdSpec::Enum(YESNO)),
    ("AllowAgentForwarding", SshdSpec::Enum(YESNO)),
    (
        "AllowTcpForwarding",
        SshdSpec::Enum(&["yes", "no", "local", "remote", "all"]),
    ),
    (
        "PermitTunnel",
        SshdSpec::Enum(&["yes", "no", "point-to-point", "ethernet"]),
    ),
    ("PermitUserEnvironment", SshdSpec::Enum(YESNO)),
    ("UseDNS", SshdSpec::Enum(YESNO)),
    (
        "LogLevel",
        SshdSpec::Enum(&[
            "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3",
        ]),
    ),
    ("MaxAuthTries", SshdSpec::Int(1, 100)),
    ("MaxSessions", SshdSpec::Int(0, 100)),
    ("LoginGraceTime", SshdSpec::Int(0, 3600)),
    ("ClientAliveInterval", SshdSpec::Int(0, 86400)),
    ("ClientAliveCountMax", SshdSpec::Int(0, 100)),
    ("AllowUsers", SshdSpec::Names),
    ("AllowGroups", SshdSpec::Names),
    ("DenyUsers", SshdSpec::Names),
    ("DenyGroups", SshdSpec::Names),
    ("Ciphers", SshdSpec::Algos),
    ("MACs", SshdSpec::Algos),
    ("KexAlgorithms", SshdSpec::Algos),
];

fn sshd_spec(key: &str) -> Option<SshdSpec> {
    SSHD_KEYS.iter().find(|(k, _)| *k == key).map(|(_, s)| *s)
}

type Bounds = &'static [(&'static str, i64, i64)];
pub const LOGIN_DEFS: Bounds = &[
    ("PASS_MAX_DAYS", 1, 99999),
    ("PASS_MIN_DAYS", 0, 99999),
    ("PASS_WARN_AGE", 0, 99999),
];
pub const PWQUALITY: Bounds = &[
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
pub const FAILLOCK: Bounds = &[
    ("deny", 0, 100),
    ("unlock_time", 0, 604800),
    ("fail_interval", 0, 604800),
];
pub const PASSWORD_FILES: [(&str, Bounds); 3] = [
    ("login_defs", LOGIN_DEFS),
    ("pwquality", PWQUALITY),
    ("faillock", FAILLOCK),
];

// ---------------------------------------------------------------- errors

/// The policy content is not one SeyalRun will apply (Python `PolicyError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What `normalize` can fail with. `Crash` is a Python exception that is NOT a `PolicyError`
/// (an unhashable list/dict where Python hashes it): the Python service answers 500 there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormError {
    Policy(PolicyError),
    Crash(String),
}

impl NormError {
    pub fn message(&self) -> &str {
        match self {
            NormError::Policy(p) => &p.0,
            NormError::Crash(m) => m,
        }
    }
}

type R<T> = Result<T, NormError>;

fn perr(msg: impl Into<String>) -> NormError {
    NormError::Policy(PolicyError(msg.into()))
}

fn err(w: &str, msg: &str) -> NormError {
    perr(format!("{w}: {msg}"))
}

// ---------------------------------------------------------------- patterns

struct Pats {
    name: Regex,
    shell: Regex,
    home: Regex,
    key: Regex,
    runas: Regex,
    cmd: Regex,
    file: Regex,
    algo: Regex,
    mode: Regex,
}

fn rx(p: &str) -> Regex {
    regex::RegexBuilder::new(&format!(r"\A(?:{p})\z"))
        .size_limit(256 << 20)
        .build()
        .expect("static pattern")
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| Pats {
        name: rx(r"[a-z_][a-z0-9_-]{0,31}"),
        shell: rx(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,9}"),
        home: rx(r"/(?:home|srv|opt|var/lib)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){0,8}"),
        key: rx(
            r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{16,8192}={0,3}(?: [A-Za-z0-9._@+-]{1,100})?",
        ),
        runas: rx(
            r"(?:ALL|[a-z_][a-z0-9_-]{0,31})(?::(?:ALL|[a-z_][a-z0-9_-]{0,31}))?",
        ),
        cmd: rx(
            r"/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,15}(?: [A-Za-z0-9_./+@%-]{1,100}){0,20}",
        ),
        file: rx(
            r"/(?:etc|opt|srv|var/lib/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){1,12}",
        ),
        algo: rx(r"[a-z0-9][a-z0-9@.+-]{0,63}"),
        mode: rx(r"0?[0-7]{3}"),
    })
}

fn is_reserved(n: &str) -> bool {
    RESERVED.contains(&n)
}

fn joinable(n: &str) -> bool {
    SYSTEM_GROUPS_JOINABLE.contains(&n)
}

// ---------------------------------------------------------------- value helpers

/// Python `isinstance(v, int)` (not bool) as a value: JSON integer literals. Beyond i128
/// saturates, which is out of every range anyway.
fn as_int(v: &Value) -> Option<i128> {
    if let Value::Number(n) = v {
        let lit = n.to_string();
        if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
            return Some(lit.parse::<i128>().unwrap_or(if lit.starts_with('-') {
                i128::MIN
            } else {
                i128::MAX
            }));
        }
    }
    None
}

fn int(v: &Value, lo: i64, hi: i64, w: &str) -> R<i64> {
    match as_int(v) {
        Some(i) if i >= lo as i128 && i <= hi as i128 => Ok(i as i64),
        _ => Err(err(w, &format!("must be a whole number from {lo} to {hi}"))),
    }
}

fn boolean(v: &Value, w: &str) -> R<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(err(w, "must be true or false")),
    }
}

fn clip_repr(v: &Value, n: usize) -> String {
    py_repr(&Value::String(pystr::clip(&py_str(v), n)))
}

fn name(v: &Value, w: &str) -> R<String> {
    match v {
        Value::String(s) if pats().name.is_match(s) => Ok(s.clone()),
        _ => Err(err(
            w,
            &format!(
                "{} is not a valid name (lower-case letters, digits, _ and -, at most 32)",
                clip_repr(v, 40)
            ),
        )),
    }
}

fn list<'a>(v: &'a Value, w: &str, limit: usize) -> R<&'a Vec<Value>> {
    match v {
        Value::Array(a) => {
            if a.len() > limit {
                Err(err(w, &format!("at most {limit} entries")))
            } else {
                Ok(a)
            }
        }
        _ => Err(err(w, "must be a list")),
    }
}

fn only<'a>(d: &'a Value, allowed: &[&str], w: &str) -> R<&'a Map<String, Value>> {
    let Value::Object(m) = d else {
        return Err(err(w, "must be an object"));
    };
    let mut extra: Vec<&str> = m
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !allowed.contains(k))
        .collect();
    if !extra.is_empty() {
        extra.sort_unstable();
        extra.truncate(5);
        return Err(err(w, &format!("unknown field(s): {}", extra.join(", "))));
    }
    Ok(m)
}

/// `d.get(k)` where None and absent are the same (`is not None` checks).
fn getn<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
    m.get(k).filter(|v| !v.is_null())
}

/// `d.get(k) or default-empty` for a list-or-falsy field.
fn get_or_empty<'a>(m: &'a Map<String, Value>, k: &str, empty: &'a Value) -> &'a Value {
    match m.get(k) {
        Some(v) if truthy(v) => v,
        _ => empty,
    }
}

fn s(x: &str) -> Value {
    Value::String(x.to_string())
}

fn num(i: i64) -> Value {
    Value::from(i)
}

fn str_list(v: &[String]) -> Value {
    Value::Array(v.iter().map(|x| s(x)).collect())
}

fn opt_str(v: Option<&String>) -> Value {
    v.map(|x| s(x)).unwrap_or(Value::Null)
}

fn unhashable(v: &Value) -> Option<String> {
    match v {
        Value::Array(_) => Some("unhashable type: 'list'".into()),
        Value::Object(_) => Some("unhashable type: 'dict'".into()),
        _ => None,
    }
}

// ---------------------------------------------------------------- sections

fn users(raw: &Value) -> R<Value> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<(String, Map<String, Value>)> = vec![];
    for (i, u) in list(raw, "users", MAX_USERS)?.iter().enumerate() {
        let w = format!("users[{i}]");
        let um = only(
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
        let nm = name(um.get("name").unwrap_or(&Value::Null), &format!("{w}.name"))?;
        if is_reserved(&nm) {
            return Err(err(
                &w,
                &format!(
                    "{} is a system account; system accounts are never managed",
                    py_repr(&s(&nm))
                ),
            ));
        }
        if !seen.insert(nm.clone()) {
            return Err(err(&w, &format!("{} is listed twice", py_repr(&s(&nm)))));
        }
        let uid = match getn(um, "uid") {
            Some(v) => Some(int(v, 1000, 59999, &format!("{w}.uid"))?),
            None => None,
        };
        let shell = match getn(um, "shell") {
            Some(Value::String(sh)) if pats().shell.is_match(sh) && !sh.contains("/..") => {
                Some(sh.clone())
            }
            Some(_) => {
                return Err(err(
                    &format!("{w}.shell"),
                    "must be an absolute path such as /bin/bash",
                ))
            }
            None => None,
        };
        let home = match getn(um, "home") {
            Some(Value::String(h)) if pats().home.is_match(h) && !h.contains("/.") => {
                Some(h.clone())
            }
            Some(_) => {
                return Err(err(
                    &format!("{w}.home"),
                    "must be a path under /home, /srv, /opt or /var/lib",
                ))
            }
            None => None,
        };
        let groups = match getn(um, "groups") {
            Some(g) => {
                let gw = format!("{w}.groups");
                let mut set = BTreeSet::new();
                for x in list(g, &gw, 64)? {
                    set.insert(name(x, &gw)?);
                }
                Some(set.into_iter().collect::<Vec<_>>())
            }
            None => None,
        };
        let keys = match getn(um, "ssh_authorized_keys") {
            Some(k) => {
                let kw = format!("{w}.ssh_authorized_keys");
                let items = list(k, &kw, MAX_KEYS)?;
                if let Some(m) = items.iter().find_map(unhashable) {
                    return Err(NormError::Crash(m));
                }
                let mut uniq: Vec<&str> = vec![];
                let mut bad = false;
                for it in items {
                    match it {
                        Value::String(t) => {
                            if !uniq.contains(&t.as_str()) {
                                uniq.push(t);
                            }
                        }
                        _ => bad = true,
                    }
                }
                if bad || uniq.iter().any(|t| !pats().key.is_match(py_strip(t))) {
                    return Err(err(
                        &kw,
                        "each key must be one public key line (type, base64, optional comment; no options)",
                    ));
                }
                Some(
                    uniq.iter()
                        .map(|t| py_strip(t).to_string())
                        .collect::<Vec<_>>(),
                )
            }
            None => None,
        };
        let locked = match um.get("locked") {
            None => false,
            Some(v) => boolean(v, &format!("{w}.locked"))?,
        };
        let mut o = Map::new();
        o.insert("name".into(), s(&nm));
        o.insert("uid".into(), uid.map(num).unwrap_or(Value::Null));
        o.insert("shell".into(), opt_str(shell.as_ref()));
        o.insert("home".into(), opt_str(home.as_ref()));
        o.insert(
            "groups".into(),
            groups.as_deref().map(str_list).unwrap_or(Value::Null),
        );
        o.insert("locked".into(), Value::Bool(locked));
        o.insert(
            "ssh_authorized_keys".into(),
            keys.as_deref().map(str_list).unwrap_or(Value::Null),
        );
        out.push((nm, o));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Value::Array(
        out.into_iter().map(|(_, o)| Value::Object(o)).collect(),
    ))
}

fn groups(raw: &Value, user_names: &BTreeSet<String>) -> R<Value> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<(String, Map<String, Value>)> = vec![];
    let empty = Value::Array(vec![]);
    for (i, g) in list(raw, "groups", MAX_GROUPS)?.iter().enumerate() {
        let w = format!("groups[{i}]");
        let gm = only(g, &["name", "gid", "members"], &w)?;
        let nm = name(gm.get("name").unwrap_or(&Value::Null), &format!("{w}.name"))?;
        if is_reserved(&nm) && !joinable(&nm) {
            return Err(err(&w, &format!("{} is a system group", py_repr(&s(&nm)))));
        }
        if !seen.insert(nm.clone()) {
            return Err(err(&w, &format!("{} is listed twice", py_repr(&s(&nm)))));
        }
        let gid = match getn(gm, "gid") {
            Some(v) => {
                if joinable(&nm) {
                    return Err(err(
                        &format!("{w}.gid"),
                        &format!(
                            "{} is a system group; its gid is not managed",
                            py_repr(&s(&nm))
                        ),
                    ));
                }
                Some(int(v, 1000, 59999, &format!("{w}.gid"))?)
            }
            None => None,
        };
        let mw = format!("{w}.members");
        let mut set = BTreeSet::new();
        for x in list(get_or_empty(gm, "members", &empty), &mw, MAX_USERS)? {
            set.insert(name(x, &mw)?);
        }
        let members: Vec<String> = set.into_iter().collect();
        let unknown: Vec<&str> = members
            .iter()
            .filter(|m| !user_names.contains(*m))
            .map(|m| m.as_str())
            .collect();
        if !unknown.is_empty() {
            return Err(err(
                &mw,
                &format!(
                    "{} not listed under users; only accounts this policy names are managed",
                    unknown
                        .iter()
                        .take(5)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        let mut o = Map::new();
        o.insert("name".into(), s(&nm));
        o.insert("gid".into(), gid.map(num).unwrap_or(Value::Null));
        o.insert("members".into(), str_list(&members));
        out.push((nm, o));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Value::Array(
        out.into_iter().map(|(_, o)| Value::Object(o)).collect(),
    ))
}

fn sudoers(raw: &Value) -> R<Value> {
    let m = only(raw, &["rules"], "sudoers")?;
    let empty = Value::Array(vec![]);
    let mut rules = vec![];
    for (i, r) in list(get_or_empty(m, "rules", &empty), "sudoers.rules", MAX_RULES)?
        .iter()
        .enumerate()
    {
        let w = format!("sudoers.rules[{i}]");
        let rm = only(r, &["who", "runas", "nopasswd", "commands"], &w)?;
        let who = match rm.get("who") {
            Some(Value::String(x)) if pats().name.is_match(x.strip_prefix('%').unwrap_or(x)) => {
                x.clone()
            }
            _ => return Err(err(&format!("{w}.who"), "a user name, or %group")),
        };
        if who.strip_prefix('%').unwrap_or(&who) == "root" {
            return Err(err(&format!("{w}.who"), "root needs no sudo rule"));
        }
        let runas = match rm.get("runas") {
            None => "ALL".to_string(),
            Some(Value::String(x)) if pats().runas.is_match(x) => x.clone(),
            Some(_) => {
                return Err(err(
                    &format!("{w}.runas"),
                    "ALL, ALL:ALL, user or user:group",
                ))
            }
        };
        let cw = format!("{w}.commands");
        let cmds = list(get_or_empty(rm, "commands", &empty), &cw, 50)?;
        if cmds.is_empty() {
            return Err(err(&cw, "at least one command, or ALL"));
        }
        let mut cs: Vec<&str> = vec![];
        for c in cmds {
            match c {
                Value::String(t) if t == "ALL" || pats().cmd.is_match(t) => cs.push(t),
                _ => {
                    return Err(err(
                        &cw,
                        &format!(
                            "{}: ALL, or an absolute path with plain arguments (no wildcards, commas, colons, = or backslashes)",
                            clip_repr(c, 60)
                        ),
                    ))
                }
            }
        }
        if cs.contains(&"ALL") && cs.len() > 1 {
            return Err(err(&cw, "ALL already covers every command"));
        }
        let nopasswd = match rm.get("nopasswd") {
            None => false,
            Some(v) => boolean(v, &format!("{w}.nopasswd"))?,
        };
        let mut uniq: Vec<String> = vec![];
        for c in cs {
            if !uniq.iter().any(|u| u == c) {
                uniq.push(c.to_string());
            }
        }
        let mut o = Map::new();
        o.insert("who".into(), s(&who));
        o.insert("runas".into(), s(&runas));
        o.insert("nopasswd".into(), Value::Bool(nopasswd));
        o.insert("commands".into(), str_list(&uniq));
        rules.push(Value::Object(o));
    }
    let mut o = Map::new();
    o.insert("rules".into(), Value::Array(rules));
    Ok(Value::Object(o))
}

fn sshd(raw: &Value) -> R<Value> {
    let m = only(raw, &["settings"], "sshd")?;
    let empty = Value::Object(Map::new());
    let st = get_or_empty(m, "settings", &empty);
    let bad = || err("sshd.settings", "must be an object of sshd_config keywords");
    let Value::Object(settings) = st else {
        return Err(bad());
    };
    if settings.len() > SSHD_KEYS.len() {
        return Err(bad());
    }
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    for (key, value) in settings {
        let w = format!("sshd.settings.{key}");
        let Some(spec) = sshd_spec(key) else {
            let mut all: Vec<&str> = SSHD_KEYS.iter().map(|(k, _)| *k).collect();
            all.sort_unstable();
            return Err(err(
                "sshd.settings",
                &format!(
                    "{} is not a keyword SeyalRun manages (supported: {})",
                    py_repr(&s(&pystr::clip(key, 40))),
                    all.join(", ")
                ),
            ));
        };
        match spec {
            SshdSpec::Enum(vals) => match value {
                Value::String(x) if vals.contains(&x.as_str()) => {
                    out.insert(key.clone(), value.clone());
                }
                _ => return Err(err(&w, &format!("one of {}", vals.join(", ")))),
            },
            SshdSpec::Int(lo, hi) => {
                out.insert(key.clone(), num(int(value, lo, hi, &w)?));
            }
            SshdSpec::Names => {
                let vals = list(value, &w, 100)?;
                if vals.is_empty() {
                    return Err(err(
                        &w,
                        "at least one name (leave the keyword out to not manage it)",
                    ));
                }
                let mut set = BTreeSet::new();
                for v in vals {
                    set.insert(name(v, &w)?);
                }
                out.insert(key.clone(), str_list(&set.into_iter().collect::<Vec<_>>()));
            }
            SshdSpec::Algos => {
                let vals = list(value, &w, 30)?;
                let ok = !vals.is_empty()
                    && vals
                        .iter()
                        .all(|v| matches!(v, Value::String(x) if pats().algo.is_match(x)));
                if !ok {
                    return Err(err(&w, "a list of algorithm names"));
                }
                let mut uniq: Vec<String> = vec![];
                for v in vals {
                    if let Value::String(x) = v {
                        if !uniq.contains(x) {
                            uniq.push(x.clone());
                        }
                    }
                }
                out.insert(key.clone(), str_list(&uniq));
            }
        }
    }
    let mut so = Map::new();
    for (k, v) in out {
        so.insert(k, v);
    }
    let mut o = Map::new();
    o.insert("settings".into(), Value::Object(so));
    Ok(Value::Object(o))
}

fn password(raw: &Value) -> R<Value> {
    let names: Vec<&str> = PASSWORD_FILES.iter().map(|(n, _)| *n).collect();
    let m = only(raw, &names, "password")?;
    let mut out = Map::new();
    for (part, keys) in PASSWORD_FILES {
        let Some(vals) = m.get(part).filter(|v| !v.is_null()) else {
            continue;
        };
        let Value::Object(vm) = vals else {
            return Err(err(&format!("password.{part}"), "must be an object"));
        };
        let mut bad: Vec<&str> = vm
            .keys()
            .map(|k| k.as_str())
            .filter(|k| !keys.iter().any(|(n, _, _)| n == k))
            .collect();
        if !bad.is_empty() {
            bad.sort_unstable();
            bad.truncate(5);
            return Err(err(
                &format!("password.{part}"),
                &format!(
                    "unknown key(s) {}; supported: {}",
                    bad.join(", "),
                    keys.iter()
                        .map(|(n, _, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        let mut sorted: Vec<(&String, &Value)> = vm.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let mut po = Map::new();
        for (k, v) in sorted {
            let (_, lo, hi) = keys.iter().find(|(n, _, _)| n == k).expect("checked");
            po.insert(
                k.clone(),
                num(int(v, *lo, *hi, &format!("password.{part}.{k}"))?),
            );
        }
        out.insert(part.to_string(), Value::Object(po));
    }
    let get = |k: &str| {
        out.get("login_defs")
            .and_then(|l| l.get(k))
            .and_then(|v| v.as_i64())
    };
    if let (Some(lmin), Some(lmax)) = (get("PASS_MIN_DAYS"), get("PASS_MAX_DAYS")) {
        if lmin > lmax {
            return Err(err(
                "password.login_defs",
                "PASS_MIN_DAYS is larger than PASS_MAX_DAYS",
            ));
        }
    }
    Ok(Value::Object(out))
}

fn owner_group(v: Option<&Value>, w: &str) -> R<Option<String>> {
    match v {
        None => Ok(None),
        Some(Value::String(t)) if t == "root" => Ok(Some(t.clone())),
        Some(x) => Ok(Some(name(x, w)?)),
    }
}

fn files(raw: &Value) -> R<Value> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<(String, Value)> = vec![];
    for (i, f) in list(raw, "files", MAX_FILES)?.iter().enumerate() {
        let w = format!("files[{i}]");
        let fm = only(f, &["path", "owner", "group", "mode"], &w)?;
        let pw = format!("{w}.path");
        let path = match fm.get("path") {
            Some(Value::String(p)) if pats().file.is_match(p) && !p.contains("/.") => p.clone(),
            _ => {
                return Err(err(
                    &pw,
                    "an absolute path under /etc, /opt, /srv or /var/lib/<app> (no '..', no hidden components, no wildcards)",
                ))
            }
        };
        if PROTECTED_PREFIXES.iter().any(|p| path.starts_with(p))
            || path == SUDOERS_PATH
            || path == SSHD_DROPIN
        {
            return Err(err(
                &pw,
                &format!(
                    "{path} decides who can log in or use sudo; manage it with the sshd/sudoers/password sections instead"
                ),
            ));
        }
        if !seen.insert(path.clone()) {
            return Err(err(&w, &format!("{path} is listed twice")));
        }
        let owner = owner_group(getn(fm, "owner"), &format!("{w}.owner"))?;
        let group = owner_group(getn(fm, "group"), &format!("{w}.group"))?;
        let mode =
            match getn(fm, "mode") {
                None => None,
                Some(Value::String(t)) if pats().mode.is_match(t) => {
                    Some(format!("0{}", &t[t.len() - 3..]))
                }
                Some(_) => return Err(err(
                    &format!("{w}.mode"),
                    "three octal digits such as 0644 (setuid, setgid and sticky bits are refused)",
                )),
            };
        if owner.is_none() && group.is_none() && mode.is_none() {
            return Err(err(&w, "set at least one of owner, group, mode"));
        }
        let mut o = Map::new();
        o.insert("path".into(), s(&path));
        o.insert("owner".into(), opt_str(owner.as_ref()));
        o.insert("group".into(), opt_str(group.as_ref()));
        o.insert("mode".into(), opt_str(mode.as_ref()));
        out.push((path, Value::Object(o)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Value::Array(out.into_iter().map(|(_, v)| v).collect()))
}

/// `schema != SCHEMA_VERSION` in Python: 1, 1.0 and true all equal 1.
fn schema_is_one(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => match as_int(v) {
            Some(i) => i == 1,
            None => n.as_f64() == Some(1.0),
        },
        _ => false,
    }
}

/// The canonical form of a policy. Absent sections stay `null`. Output key order:
/// schema, users, groups, sudoers, sshd, password, files.
pub fn normalize(content: &Value) -> Result<Value, NormError> {
    let Value::Object(c) = content else {
        return Err(perr("policy content must be an object"));
    };
    let mut extra: Vec<&str> = c
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !SECTIONS.contains(k) && *k != "schema")
        .collect();
    if !extra.is_empty() {
        extra.sort_unstable();
        extra.truncate(5);
        return Err(perr(format!("unknown section(s): {}", extra.join(", "))));
    }
    if let Some(sch) = c.get("schema") {
        if !schema_is_one(sch) {
            return Err(perr(format!("unsupported schema version {}", py_repr(sch))));
        }
    }
    let raw_groups = c.get("groups");
    if let Some(Value::Array(gs)) = raw_groups {
        for g in gs {
            if let Value::Object(gm) = g {
                if let Some(m) = gm.get("name").and_then(unhashable) {
                    return Err(NormError::Crash(m));
                }
            }
        }
    }
    let sect = |k: &str| c.get(k).filter(|v| !v.is_null());
    let u = match sect("users") {
        Some(v) => users(v)?,
        None => Value::Null,
    };
    let user_names: BTreeSet<String> = u
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let g = match raw_groups.filter(|v| !v.is_null()) {
        Some(v) => groups(v, &user_names)?,
        None => Value::Null,
    };
    let su = match sect("sudoers") {
        Some(v) => sudoers(v)?,
        None => Value::Null,
    };
    let sh = match sect("sshd") {
        Some(v) => sshd(v)?,
        None => Value::Null,
    };
    let pw = match sect("password") {
        Some(v) => password(v)?,
        None => Value::Null,
    };
    let fi = match sect("files") {
        Some(v) => files(v)?,
        None => Value::Null,
    };
    if let Some(rules) = su.get("rules").and_then(|r| r.as_array()) {
        for r in rules {
            let who = r.get("who").and_then(|w| w.as_str()).unwrap_or("");
            if !who.starts_with('%') && is_reserved(who) {
                return Err(perr(format!("sudoers: {who} is a system account")));
            }
        }
    }
    if [&u, &g, &su, &sh, &pw, &fi].iter().all(|v| v.is_null()) {
        return Err(perr("the policy manages nothing: add at least one section"));
    }
    let mut o = Map::new();
    o.insert("schema".into(), num(SCHEMA_VERSION));
    o.insert("users".into(), u);
    o.insert("groups".into(), g);
    o.insert("sudoers".into(), su);
    o.insert("sshd".into(), sh);
    o.insert("password".into(), pw);
    o.insert("files".into(), fi);
    Ok(Value::Object(o))
}

/// sha256 hex of `json.dumps(canonical, sort_keys=True, separators=(",", ":"))`.
pub fn content_hash(canonical: &Value) -> String {
    hex::encode(Sha256::digest(sr_pyjson::canonical(canonical).as_bytes()))
}

pub fn managed_sections(canonical: &Value) -> Vec<&'static str> {
    SECTIONS
        .iter()
        .copied()
        .filter(|s| canonical.get(*s).is_some_and(|v| !v.is_null()))
        .collect()
}

fn sec<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

fn keys_of(v: &Value, key: &str) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get(key).and_then(|k| k.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// What two policies would both manage on one host. Empty = they can share it.
pub fn conflicts(a: &Value, b: &Value) -> Vec<String> {
    let mut out = vec![];
    for (key, section) in [("name", "users"), ("name", "groups"), ("path", "files")] {
        if let (Some(x), Some(y)) = (sec(a, section), sec(b, section)) {
            let (kx, ky) = (keys_of(x, key), keys_of(y, key));
            out.extend(kx.intersection(&ky).map(|v| format!("{section}: {v}")));
        }
    }
    for section in ["sudoers", "sshd"] {
        if sec(a, section).is_some() && sec(b, section).is_some() {
            out.push(section.to_string());
        }
    }
    let empty = Value::Object(Map::new());
    let pa = sec(a, "password").unwrap_or(&empty);
    let pb = sec(b, "password").unwrap_or(&empty);
    for (part, _) in PASSWORD_FILES {
        let ka = pa
            .get(part)
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        let kb = pb
            .get(part)
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        out.extend(
            ka.intersection(&kb)
                .map(|k| format!("password.{part}: {k}")),
        );
    }
    out
}

// ---------------------------------------------------------------- rendering

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn text(v: &Value) -> String {
    py_str(v)
}

pub fn render_sudoers(section: &Value, label: &str) -> String {
    let mut lines = vec![
        format!(
            "# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted."
        ),
        String::new(),
    ];
    for r in section
        .get("rules")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
    {
        let tag = if r.get("nopasswd").and_then(|v| v.as_bool()).unwrap_or(false) {
            "NOPASSWD: "
        } else {
            ""
        };
        lines.push(format!(
            "{} ALL=({}) {}{}",
            text(&r["who"]),
            text(&r["runas"]),
            tag,
            strs(&r["commands"]).join(", ")
        ));
    }
    lines.join("\n") + "\n"
}

fn settings_of(section: &Value) -> Vec<(&String, &Value)> {
    section
        .get("settings")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().collect())
        .unwrap_or_default()
}

pub fn render_sshd(section: &Value, label: &str) -> String {
    let mut lines = vec![format!(
        "# Managed by SeyalRun ({label}). Manual changes are reported as drift and reverted."
    )];
    for (key, value) in settings_of(section) {
        match sshd_spec(key) {
            Some(SshdSpec::Names) => lines.push(format!("{key} {}", strs(value).join(" "))),
            Some(SshdSpec::Algos) => lines.push(format!("{key} {}", strs(value).join(","))),
            _ => lines.push(format!("{key} {}", text(value))),
        }
    }
    lines.join("\n") + "\n"
}

/// `(sshd -T keyword, expected value)` as the worker normalises `sshd -T` output.
pub fn sshd_effective(section: &Value) -> Vec<(String, String)> {
    let mut out = vec![];
    for (key, value) in settings_of(section) {
        let mut v = match sshd_spec(key) {
            Some(SshdSpec::Names) => {
                let mut l = strs(value);
                l.sort();
                l.join(" ")
            }
            Some(SshdSpec::Algos) => strs(value).join(","),
            _ => text(value).to_lowercase(),
        };
        if key == "PermitRootLogin" && v == "prohibit-password" {
            v = "without-password".into();
        }
        out.push((key.to_lowercase(), v));
    }
    out
}

pub fn authorized_keys(keys: &[String]) -> String {
    keys.iter().map(|k| format!("{k}\n")).collect()
}

fn b64(t: &str) -> String {
    use base64::Engine;
    if t.is_empty() {
        "!".into()
    } else {
        base64::engine::general_purpose::STANDARD.encode(t.as_bytes())
    }
}

/// Each listed user's exact supplementary groups (None = not managed), in user order.
pub fn user_groups(canonical: &Value) -> Vec<(String, Option<Vec<String>>)> {
    let mut policy_groups: Vec<(String, BTreeSet<String>)> = vec![];
    for g in canonical
        .get("groups")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        policy_groups.push((text(&g["name"]), strs(&g["members"]).into_iter().collect()));
    }
    let mut out = vec![];
    for u in canonical
        .get("users")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let n = text(&u["name"]);
        match u.get("groups").filter(|g| !g.is_null()) {
            None => out.push((n, None)),
            Some(g) => {
                let mut set: BTreeSet<String> = strs(g).into_iter().collect();
                for (gn, m) in &policy_groups {
                    if m.contains(&n) {
                        set.insert(gn.clone());
                    }
                }
                out.push((n, Some(set.into_iter().collect())));
            }
        }
    }
    out
}

/// Each policy group's members among the listed users, in group order.
pub fn group_members(canonical: &Value) -> Vec<(String, Vec<String>)> {
    let listed: Vec<&Value> = canonical
        .get("users")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .collect();
    let mut out = vec![];
    for g in canonical
        .get("groups")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let gn = text(&g["name"]);
        let mut m: BTreeSet<String> = strs(&g["members"]).into_iter().collect();
        for u in &listed {
            if truthy(&u["groups"]) && strs(&u["groups"]).contains(&gn) {
                m.insert(text(&u["name"]));
            }
        }
        out.push((gn, m.into_iter().collect()));
    }
    out
}

fn dash(v: &Value) -> String {
    match v {
        Value::String(t) if !t.is_empty() => t.clone(),
        _ => "-".into(),
    }
}

/// The worker's input: one tab-separated record per line. Validates (normalises) first.
pub fn render_spec(canonical: &Value, label: &str) -> Result<String, NormError> {
    let c = normalize(canonical)?;
    let mut lines = vec![format!("V\t{SCHEMA_VERSION}")];
    if let Some(us) = sec(&c, "users") {
        lines.push("M\tusers".into());
        let exact: HashMap<String, Option<Vec<String>>> = user_groups(&c).into_iter().collect();
        for u in us.as_array().into_iter().flatten() {
            let n = text(&u["name"]);
            let g = match &exact[&n] {
                None => "-".to_string(),
                Some(l) if l.is_empty() => "!".to_string(),
                Some(l) => l.join(","),
            };
            let keys = match u.get("ssh_authorized_keys").filter(|k| !k.is_null()) {
                None => "-".to_string(),
                Some(k) => b64(&authorized_keys(&strs(k))),
            };
            let uid = match &u["uid"] {
                Value::Null => "-".to_string(),
                v => text(v),
            };
            lines.push(
                [
                    "U".to_string(),
                    n,
                    uid,
                    dash(&u["shell"]),
                    dash(&u["home"]),
                    if u["locked"].as_bool() == Some(true) {
                        "1"
                    } else {
                        "0"
                    }
                    .to_string(),
                    g,
                    keys,
                ]
                .join("\t"),
            );
        }
    }
    if let Some(gs) = sec(&c, "groups") {
        let members: HashMap<String, Vec<String>> = group_members(&c).into_iter().collect();
        for g in gs.as_array().into_iter().flatten() {
            let n = text(&g["name"]);
            let gid = match &g["gid"] {
                Value::Null => "-".to_string(),
                v => text(v),
            };
            let m = members[&n].join(",");
            lines.push(format!(
                "G\t{n}\t{gid}\t{}",
                if m.is_empty() { "!" } else { &m }
            ));
        }
    }
    if let Some(su) = sec(&c, "sudoers") {
        let has = su
            .get("rules")
            .and_then(|r| r.as_array())
            .is_some_and(|r| !r.is_empty());
        lines.push(format!(
            "S\t{}",
            if has {
                b64(&render_sudoers(su, label))
            } else {
                "!".into()
            }
        ));
    }
    if let Some(sh) = sec(&c, "sshd") {
        let has = sh
            .get("settings")
            .and_then(|r| r.as_object())
            .is_some_and(|r| !r.is_empty());
        lines.push(format!(
            "D\t{}",
            if has {
                b64(&render_sshd(sh, label))
            } else {
                "!".into()
            }
        ));
        for (k, v) in sshd_effective(sh) {
            lines.push(format!("E\t{k}\t{}", b64(&v)));
        }
    }
    if let Some(Value::Object(pw)) = sec(&c, "password") {
        for (part, vals) in pw {
            for (k, v) in vals.as_object().into_iter().flatten() {
                lines.push(format!("P\t{part}\t{k}\t{}", text(v)));
            }
        }
    }
    for f in sec(&c, "files")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        lines.push(format!(
            "F\t{}\t{}\t{}\t{}",
            text(&f["path"]),
            dash(&f["owner"]),
            dash(&f["group"]),
            dash(&f["mode"])
        ));
    }
    Ok(lines.join("\n") + "\n")
}

/// What in this policy would cut off SeyalRun's own login to the host.
pub fn lockout_problems(canonical: &Value, login: &str, auth: &str) -> Vec<String> {
    let mut out = vec![];
    let lr = py_repr(&s(login));
    if canonical
        .get("users")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .any(|u| u["name"].as_str() == Some(login))
    {
        out.push(format!(
            "SeyalRun logs in to this host as {lr}; a policy cannot manage that account"
        ));
    }
    let empty = Value::Object(Map::new());
    let st = sec(canonical, "sshd")
        .and_then(|v| v.get("settings"))
        .filter(|v| truthy(v))
        .unwrap_or(&empty);
    let get = |k: &str| st.get(k);
    if login == "root" {
        let prl = get("PermitRootLogin").and_then(|v| v.as_str());
        if let Some(p) = prl {
            if p == "no"
                || p == "forced-commands-only"
                || (p == "prohibit-password" && auth != "publickey")
            {
                out.push(format!(
                    "PermitRootLogin {p} would refuse SeyalRun's root login"
                ));
            }
        }
    }
    if auth == "publickey" && get("PubkeyAuthentication").and_then(|v| v.as_str()) == Some("no") {
        out.push("PubkeyAuthentication no would refuse SeyalRun's key login".into());
    }
    if auth == "password"
        && get("PasswordAuthentication").and_then(|v| v.as_str()) == Some("no")
        && get("KbdInteractiveAuthentication").and_then(|v| v.as_str()) != Some("yes")
    {
        out.push("PasswordAuthentication no would refuse SeyalRun's password login".into());
    }
    if let Some(au) = get("AllowUsers") {
        if !strs(au).iter().any(|x| x == login) {
            out.push(format!(
                "AllowUsers does not include {lr}, the account SeyalRun logs in with"
            ));
        }
    }
    if get("DenyUsers").is_some_and(|d| strs(d).iter().any(|x| x == login)) {
        out.push(format!(
            "DenyUsers includes {lr}, the account SeyalRun logs in with"
        ));
    }
    out
}

// ---------------------------------------------------------------- the worker's report

/// The run did not produce a complete, readable policy report (Python `ReportError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportError(pub String);

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn rep_err(m: &str) -> ReportError {
    ReportError(m.into())
}

/// CPython `binascii.a2b_base64(data, strict_mode=True)` (= `b64decode(validate=True)`).
pub fn b64decode_strict(data: &str) -> Option<Vec<u8>> {
    let b = data.as_bytes();
    if b.first() == Some(&b'=') {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = vec![];
    let (mut quad, mut pads, mut started) = (0usize, 0usize, false);
    let mut left = 0u32;
    let n = b.len();
    for (i, &ch) in b.iter().enumerate() {
        let remaining = n - i;
        if ch == b'=' {
            started = true;
            if quad < 2 {
                return None;
            }
            pads += 1;
            if quad + pads >= 4 {
                if remaining > 1 {
                    return None;
                }
                return Some(out);
            }
            continue;
        }
        let v = val(ch)?;
        if started {
            return None;
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                out.push(((left << 2) | (v >> 4)) as u8);
                left = v & 0xf;
                quad = 2;
            }
            2 => {
                out.push(((left << 4) | (v >> 2)) as u8);
                left = v & 0x3;
                quad = 3;
            }
            _ => {
                out.push(((left << 6) | v) as u8);
                quad = 0;
            }
        }
    }
    if quad != 0 {
        None
    } else {
        Some(out)
    }
}

fn dec(field: &str) -> Result<String, ReportError> {
    if field.is_empty() {
        return Ok(String::new());
    }
    match b64decode_strict(field) {
        Some(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        None => Err(rep_err("the policy report is damaged")),
    }
}

fn strip_host_prefix(line: &str) -> &str {
    // ^\[host:[^\]]*\]<space>
    if let Some(rest) = line.strip_prefix("[host:") {
        if let Some(i) = rest.find(']') {
            if let Some(r) = rest[i + 1..].strip_prefix(' ') {
                return r;
            }
        }
    }
    line
}

fn digits_int(t: &str) -> Option<Value> {
    // Python `str.isdigit()` then `int()`: ASCII digits only here (see KNOWN-DIFF).
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = t.trim_start_matches('0');
    let lit = if trimmed.is_empty() { "0" } else { trimmed };
    serde_json::from_str::<Value>(lit).ok()
}

/// Python `gzip` member header (`_read_gzip_header`): returns the bytes after it.
fn gzip_header(mut r: &[u8]) -> Result<&[u8], ()> {
    fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], ()> {
        if r.len() < n {
            return Err(());
        }
        let (a, b) = r.split_at(n);
        *r = b;
        Ok(a)
    }
    if take(&mut r, 2)? != [0x1f, 0x8b] {
        return Err(());
    }
    let h = take(&mut r, 8)?;
    if h[0] != 8 {
        return Err(());
    }
    let flag = h[1];
    if flag & 4 != 0 {
        let l = take(&mut r, 2)?;
        take(&mut r, u16::from_le_bytes([l[0], l[1]]) as usize)?;
    }
    for bit in [8u8, 16] {
        if flag & bit != 0 {
            // a name/comment without its terminator just ends at the end of the data
            match r.iter().position(|b| *b == 0) {
                Some(i) => r = &r[i + 1..],
                None => r = &[],
            }
        }
    }
    if flag & 2 != 0 {
        take(&mut r, 2)?;
    }
    Ok(r)
}

/// `gzip.GzipFile(...).read(limit)`: every member in turn (CRC and length checked), NUL
/// padding after members skipped, reserved flag bits and the header CRC ignored, an empty
/// stream reads as empty; anything else unreadable is an error.
fn gunzip_limited(raw: &[u8], limit: usize) -> Result<Vec<u8>, ()> {
    let mut out = vec![];
    let mut rest = raw;
    let mut first = true;
    loop {
        if !first {
            while let [0, tail @ ..] = rest {
                rest = tail;
            }
        }
        if rest.is_empty() {
            return Ok(out);
        }
        first = false;
        let body = gzip_header(rest)?;
        let start = out.len();
        let mut dec = flate2::bufread::DeflateDecoder::new(body);
        let want = (limit - out.len()) as u64;
        (&mut dec)
            .take(want)
            .read_to_end(&mut out)
            .map_err(|_| ())?;
        if out.len() >= limit {
            return Ok(out);
        }
        rest = dec.into_inner();
        if rest.len() < 8 {
            return Err(());
        }
        let (tr, after) = rest.split_at(8);
        let mut crc = flate2::Crc::new();
        crc.update(&out[start..]);
        let stored = u32::from_le_bytes([tr[0], tr[1], tr[2], tr[3]]);
        let isize = u32::from_le_bytes([tr[4], tr[5], tr[6], tr[7]]);
        if crc.sum() != stored || isize != (out.len() - start) as u32 {
            return Err(());
        }
        rest = after;
    }
}

/// The LAST complete SEYALRUN-POLICY payload in a run's output lines.
pub fn parse_report<S: AsRef<str>>(lines: &[S]) -> Result<Value, ReportError> {
    let clean: Vec<&str> = lines
        .iter()
        .map(|l| strip_host_prefix(l.as_ref()))
        .collect();
    let end = clean
        .iter()
        .rposition(|l| *l == "SEYALRUN-POLICY-END")
        .ok_or_else(|| rep_err("the run produced no policy report"))?;
    let begin = (0..=end)
        .rev()
        .find(|&i| clean[i].starts_with("SEYALRUN-POLICY-BEGIN v1"))
        .ok_or_else(|| rep_err("the run produced no policy report"))?;
    let damaged = || rep_err("the policy report is damaged");
    let joined: String = clean[begin + 1..end].concat();
    let raw = b64decode_strict(&joined).ok_or_else(damaged)?;
    let buf = gunzip_limited(&raw, MAX_REPORT + 1).map_err(|()| damaged())?;
    if buf.len() > MAX_REPORT {
        return Err(rep_err("the policy report is too large"));
    }
    let body = String::from_utf8_lossy(&buf).into_owned();
    let recs: Vec<Vec<&str>> = pystr::splitlines(&body)
        .into_iter()
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').collect())
        .collect();
    if recs.is_empty() || recs[recs.len() - 1] != ["Z", "end"] || recs[0] != ["V", "1"] {
        return Err(rep_err("the policy report is incomplete"));
    }
    let mut op = String::new();
    let mut changed = num(0);
    let (mut items, mut unmanaged, mut changes) = (vec![], vec![], vec![]);
    let mut backup = String::new();
    for r in &recs[1..recs.len() - 1] {
        match (r[0], r.len()) {
            ("O", 2) => op = r[1].to_string(),
            ("C", 2) if digits_int(r[1]).is_some() => changed = digits_int(r[1]).expect("checked"),
            ("I", 7) => {
                let mut o = Map::new();
                o.insert("section".into(), s(r[1]));
                o.insert("key".into(), s(r[2]));
                o.insert("status".into(), s(r[3]));
                o.insert("expected".into(), s(&dec(r[4])?));
                o.insert("actual".into(), s(&dec(r[5])?));
                o.insert("note".into(), s(&dec(r[6])?));
                items.push(Value::Object(o));
            }
            ("N", 3) => {
                let mut o = Map::new();
                o.insert("name".into(), s(r[1]));
                o.insert("uid".into(), digits_int(r[2]).unwrap_or(Value::Null));
                unmanaged.push(Value::Object(o));
            }
            ("X", 4) => {
                let mut o = Map::new();
                o.insert("section".into(), s(r[1]));
                o.insert("key".into(), s(r[2]));
                o.insert("detail".into(), s(&dec(r[3])?));
                changes.push(Value::Object(o));
            }
            ("B", 2) => backup = r[1].to_string(),
            _ => return Err(damaged()),
        }
    }
    let mut o = Map::new();
    o.insert("op".into(), s(&op));
    o.insert("changed".into(), changed);
    o.insert("items".into(), Value::Array(items));
    o.insert("unmanaged".into(), Value::Array(unmanaged));
    o.insert("changes".into(), Value::Array(changes));
    o.insert("backup".into(), s(&backup));
    Ok(Value::Object(o))
}

/// `parse_report` over JSON values (`str(line)` for each, as Python does).
pub fn parse_report_values(lines: &[Value]) -> Result<Value, ReportError> {
    let v: Vec<String> = lines.iter().map(py_str).collect();
    parse_report(&v)
}

/// compliant | drift | error for one host, from its items.
pub fn report_status(report: &Value) -> &'static str {
    let st: Vec<&str> = report
        .get("items")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("status").and_then(|s| s.as_str()))
        .collect();
    if st.contains(&"error") {
        "error"
    } else if st.contains(&"drift") {
        "drift"
    } else {
        "compliant"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyval::{dumps_db, loads};

    fn load(s: &str) -> Value {
        loads(s.as_bytes()).expect("vector json")
    }

    fn vectors(text: &str) -> Value {
        serde_json::from_str(text).expect("testdata")
    }

    #[test]
    fn normalize_matches_python() {
        let d = vectors(include_str!("../testdata/spol/norm.json"));
        let recs = d["norm"].as_array().unwrap();
        let (mut ok, mut policy_err, mut crash) = (0, 0, 0);
        let mut failed = vec![];
        for (i, r) in recs.iter().enumerate() {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = load(r["in_text"].as_str().unwrap());
                let res = normalize(&input);
                let ctx = format!("case {i}: {}", r["in_text"]);
                if let Some(out) = r.get("out") {
                    let v = res.unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
                    assert_eq!(dumps_db(&v), out.as_str().unwrap(), "{ctx}");
                    assert_eq!(content_hash(&v), r["hash"].as_str().unwrap(), "{ctx}");
                    let sections: Vec<&str> = r["sections"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s.as_str().unwrap())
                        .collect();
                    assert_eq!(managed_sections(&v), sections, "{ctx}");
                    let label = r["label"].as_str().unwrap();
                    assert_eq!(
                        render_spec(&input, label).unwrap(),
                        r["spec"].as_str().unwrap(),
                        "{ctx}"
                    );
                    for l in r["lock"].as_array().unwrap() {
                        let want: Vec<String> = l[2]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|s| s.as_str().unwrap().to_string())
                            .collect();
                        assert_eq!(
                            lockout_problems(&v, l[0].as_str().unwrap(), l[1].as_str().unwrap()),
                            want,
                            "{ctx}"
                        );
                    }
                    match r.get("sshd_effective").filter(|x| !x.is_null()) {
                        Some(e) => {
                            let want: Vec<(String, String)> = e
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|p| {
                                    (
                                        p[0].as_str().unwrap().to_string(),
                                        p[1].as_str().unwrap().to_string(),
                                    )
                                })
                                .collect();
                            assert_eq!(sshd_effective(&v["sshd"]), want, "{ctx}");
                        }
                        None => assert!(v["sshd"].is_null(), "{ctx}"),
                    }
                    if let Some(w) = r.get("rsud") {
                        assert_eq!(render_sudoers(&v["sudoers"], "lbl v1"), w.as_str().unwrap());
                    }
                    if let Some(w) = r.get("rsshd") {
                        assert_eq!(render_sshd(&v["sshd"], "lbl v1"), w.as_str().unwrap());
                    }
                    if let Some(ug) = r.get("ug") {
                        let got: Map<String, Value> = user_groups(&v)
                            .into_iter()
                            .map(|(n, g)| (n, g.map(|l| str_list(&l)).unwrap_or(Value::Null)))
                            .collect();
                        assert_eq!(Value::Object(got), *ug, "{ctx}");
                        let got: Map<String, Value> = group_members(&v)
                            .into_iter()
                            .map(|(n, m)| (n, str_list(&m)))
                            .collect();
                        assert_eq!(Value::Object(got), r["gm"], "{ctx}");
                    }
                    ok += 1;
                } else if let Some(e) = r.get("err") {
                    assert_eq!(
                        res,
                        Err(NormError::Policy(PolicyError(e.as_str().unwrap().into()))),
                        "{ctx}"
                    );
                    policy_err += 1;
                } else {
                    let c = r["crash"].as_str().unwrap();
                    assert_eq!(
                        res,
                        Err(NormError::Crash(
                            c.strip_prefix("TypeError: ").unwrap().into()
                        )),
                        "{ctx}"
                    );
                    crash += 1;
                }
            }));
            if outcome.is_err() {
                failed.push(i);
            }
        }
        assert!(failed.is_empty(), "failed cases {failed:?}");
        eprintln!("normalize: {ok} valid, {policy_err} PolicyError, {crash} crash");
        assert!(ok > 400 && policy_err > 1500 && crash > 10);
    }

    #[test]
    fn conflicts_match_python() {
        let d = vectors(include_str!("../testdata/spol/norm.json"));
        let recs = d["norm"].as_array().unwrap();
        let mut n = 0;
        for p in d["conflicts"].as_array().unwrap() {
            let a = load(
                recs[p["a"].as_u64().unwrap() as usize]["out"]
                    .as_str()
                    .unwrap(),
            );
            let b = load(
                recs[p["b"].as_u64().unwrap() as usize]["out"]
                    .as_str()
                    .unwrap(),
            );
            let want: Vec<String> = p["out"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect();
            assert_eq!(conflicts(&a, &b), want);
            n += 1;
        }
        assert!(n > 300);
    }

    #[test]
    fn report_parser_matches_python() {
        let d = vectors(include_str!("../testdata/spol/report.json"));
        let (mut ok, mut bad) = (0, 0);
        let mut failed = vec![];
        for (i, r) in d["report"].as_array().unwrap().iter().enumerate() {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let lines = r["lines"].as_array().unwrap();
                let res = parse_report_values(lines);
                if let Some(o) = r.get("out") {
                    let v = res.unwrap_or_else(|e| panic!("case {i}: {e:?}"));
                    assert_eq!(dumps_db(&v), o.as_str().unwrap(), "case {i}");
                    assert_eq!(report_status(&v), r["status"].as_str().unwrap());
                    ok += 1;
                } else if let Some(h) = r.get("out_sha") {
                    let v = res.unwrap_or_else(|e| panic!("case {i}: {e:?}"));
                    let got = hex::encode(Sha256::digest(dumps_db(&v).as_bytes()));
                    assert_eq!(got, h.as_str().unwrap(), "case {i}");
                    ok += 1;
                } else {
                    let e = r["err"].as_str().unwrap_or("");
                    assert_eq!(res, Err(ReportError(e.into())), "case {i}");
                    bad += 1;
                }
            }));
            if outcome.is_err() {
                failed.push(i);
            }
        }
        assert!(failed.is_empty(), "failed cases {failed:?}");
        eprintln!("report: {ok} parsed, {bad} refused");
        assert!(ok > 50 && bad > 100);
    }

    #[test]
    fn strict_base64_matches_python() {
        let d = vectors(include_str!("../testdata/spol/report.json"));
        let mut n = 0;
        for p in d["b64"].as_array().unwrap() {
            let got = b64decode_strict(p[0].as_str().unwrap()).map(hex::encode);
            assert_eq!(got.as_deref(), p[1].as_str(), "{:?}", p[0]);
            n += 1;
        }
        assert!(n > 3000);
    }

    #[test]
    fn schema_and_tables() {
        assert_eq!(SSHD_KEYS.len(), 27);
        assert_eq!(RESERVED.len(), 53);
        assert!(normalize(&load(r#"{"schema":1.0,"users":[{"name":"a"}]}"#)).is_ok());
        assert!(normalize(&load(r#"{"schema":true,"users":[{"name":"a"}]}"#)).is_ok());
    }
}
