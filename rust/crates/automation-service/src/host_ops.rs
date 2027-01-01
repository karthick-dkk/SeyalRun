//! Package, reboot and server-policy operations posture-service may ask for (3.0 M3/M4/M5).
//!
//! A port of `core/services/automation-service/app/_host_ops.py`. posture-service names
//! an operation and its arguments; it never supplies code. Everything that reaches a
//! host is a script fixed in this image plus the arguments validated here.
//!
//! The inputs are request JSON, so every function takes `serde_json::Value` and returns
//! exactly what the Python raises for odd input: `HostOpError::Refused` is the
//! module's own `HostOpError`; `Type`/`Value` are the TypeError/ValueError that leak
//! out of the Python (the internal endpoint answers both with 400 `str(exc)`); anything
//! else (AttributeError, OverflowError) is `Unhandled` (a 500 there). The executors
//! catch only `HostOpError`, so they must treat every other variant as unhandled.

// Ported wholesale: not every item has a caller in the service yet.
#![allow(dead_code)]

use crate::serverpolicy::{self, py};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use std::fmt;
use std::sync::LazyLock;

pub const PACKAGE_ACTION: &str = "package_ops";
pub const REBOOT_ACTION: &str = "host_reboot";
pub const POLICY_ACTION: &str = "server_policy";
pub const BENCHMARK_ACTION: &str = "benchmark_scan";
/// "_"-prefixed: filter_caller_params refuses it from any caller.
pub const HOST_OP_PARAM: &str = "_host_op";
pub const OP_TOKEN_PARAM: &str = "_op_token";
/// The template a rollout's hook run was created from; approving another one is refused.
pub const HOOK_TEMPLATE_PARAM: &str = "_hook_template_updated_at";
/// Set on a run by the approve endpoint only; a continuation of the same operation keeps it.
pub const APPROVED_BY_PARAM: &str = "_approved_by";
/// Runs of these are never replayed by the generic re-run button.
pub const NO_RERUN_ACTIONS: [&str; 4] = [PACKAGE_ACTION, REBOOT_ACTION, POLICY_ACTION, BENCHMARK_ACTION];

pub const READ_ONLY_OPS: [&str; 4] = ["plan", "snapshot", "policy_check", "cis_scan"];
pub const PACKAGE_OPS: [&str; 13] = [
    "plan",
    "refresh",
    "install",
    "upgrade",
    "remove",
    "purge",
    "hold",
    "unhold",
    "pin",
    "rollback",
    "repo_apply",
    "proxy_apply",
    "proxy_remove",
];
pub const REBOOT_OPS: [&str; 2] = ["snapshot", "reboot"];
pub const POLICY_OPS: [&str; 2] = ["policy_check", "policy_apply"];
pub const NEEDS_PACKAGES: [&str; 9] = [
    "plan", "install", "upgrade", "remove", "purge", "hold", "unhold", "pin", "rollback",
];
pub const NEEDS_VERSION: [&str; 2] = ["pin", "rollback"];
pub const MAX_PACKAGES: usize = 2000;
pub const MAX_ARGV_BYTES: usize = 100_000;

/// Package proxy families, in the order the worker receives them.
pub const PROXY_FAMILIES: [&str; 3] = ["apt", "dnf", "zypper"];
/// Where a vault login goes in a rendered file: replaced on the host from the job's stdin.
pub const CRED_MARK: &str = "@@SRCRED:{id}:{field}@@";

/// Removing one of these leaves a host that cannot be reached or repaired.
pub const PROTECTED: [&str; 32] = [
    "apt",
    "bash",
    "coreutils",
    "coreutils-single",
    "dbus",
    "dnf",
    "dpkg",
    "filesystem",
    "glibc",
    "grep",
    "grub2-common",
    "init",
    "kernel",
    "kernel-core",
    "kernel-default",
    "libc6",
    "libzypp",
    "login",
    "microdnf",
    "openssh",
    "openssh-server",
    "pam",
    "passwd",
    "rpm",
    "shadow",
    "shadow-utils",
    "sudo",
    "systemd",
    "systemd-sysv",
    "util-linux",
    "yum",
    "zypper",
];

/// What the Python raises; `Display` is `str(exc)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOpError {
    /// `_host_ops.HostOpError`: the operation is not one this service will run.
    Refused(String),
    /// A TypeError leaking out for odd JSON input.
    Type(String),
    /// A plain ValueError leaking out for odd JSON input.
    Value(String),
    /// Any other exception class (`kind` is its `__name__`): unhandled in Python.
    Unhandled { kind: &'static str, message: String },
}

impl HostOpError {
    /// `isinstance(exc, HostOpError)` — what the executors catch.
    pub fn is_host_op_error(&self) -> bool {
        matches!(self, HostOpError::Refused(_))
    }
    /// Caught by `create_host_op_run`'s `except (HostOpError, TypeError, ValueError)`.
    pub fn is_client_error(&self) -> bool {
        !matches!(self, HostOpError::Unhandled { .. })
    }
    /// `type(exc).__name__`.
    pub fn kind(&self) -> &'static str {
        match self {
            HostOpError::Refused(_) => "HostOpError",
            HostOpError::Type(_) => "TypeError",
            HostOpError::Value(_) => "ValueError",
            HostOpError::Unhandled { kind, .. } => kind,
        }
    }
    pub fn message(&self) -> &str {
        match self {
            HostOpError::Refused(m) | HostOpError::Type(m) | HostOpError::Value(m) => m,
            HostOpError::Unhandled { message, .. } => message,
        }
    }
}

impl fmt::Display for HostOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for HostOpError {}

type R<T> = Result<T, HostOpError>;

fn refused(msg: impl Into<String>) -> HostOpError {
    HostOpError::Refused(msg.into())
}

fn attr_err(v: &Value, attr: &str) -> HostOpError {
    HostOpError::Unhandled {
        kind: "AttributeError",
        message: format!("'{}' object has no attribute '{attr}'", py::type_name(v)),
    }
}

/// `pattern.match(v)` on a non-str.
fn match_type_err(v: &Value) -> HostOpError {
    HostOpError::Type(format!(
        "expected string or bytes-like object, got '{}'",
        py::type_name(v)
    ))
}

fn rx(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .size_limit(64 << 20)
        .build()
        .expect("host_ops regex")
}

static NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\z"));
static ARCH: LazyLock<Regex> = LazyLock::new(|| rx(r"^[a-z0-9_]{1,20}\z"));
static VERSION: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9.+:~^_-]{0,199}\z"));
static TOKEN: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9-]{7,79}\z"));
static SLUG: LazyLock<Regex> = LazyLock::new(|| rx(r"^[a-z0-9][a-z0-9-]{0,39}\z"));
static URL: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"^https?://[A-Za-z0-9.-]+(?::[{}]{{1,5}})?(?:/[A-Za-z0-9._~/%+$-]*)?\z",
        py::digit_class()
    ))
});
static SUITE: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}\z"));
static HEALTH: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"^https?://[A-Za-z0-9.-]+(?::[{}]{{1,5}})?(?:/[A-Za-z0-9._~/%+?&=-]*)?\z",
        py::digit_class()
    ))
});
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    let s = py::space_class();
    rx(&format!(
        r"^-----BEGIN PGP PUBLIC KEY BLOCK-----[A-Za-z0-9+/={s}:.,()@<>_-]+-----END PGP PUBLIC KEY BLOCK-----[{s}]*\z"
    ))
});
static PROXY_URL: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r"^(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([{}]{{1,5}}))?\z",
        py::digit_class()
    ))
});
const LABEL_RX: &str = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
static DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| rx(&format!(r"^\.?{LABEL_RX}(?:\.{LABEL_RX})*\z")));
static CRED_ID: LazyLock<Regex> = LazyLock::new(|| rx(r"^[A-Za-z0-9-]{1,36}\z"));
static DIGITS_DOTS: LazyLock<Regex> = LazyLock::new(|| rx(r"^[0-9.]+\z"));
static POLICY_LABEL: LazyLock<Regex> =
    LazyLock::new(|| rx(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,119}\z"));

static NONE: Value = Value::Null;

fn get<'a>(m: &'a Map<String, Value>, k: &str) -> &'a Value {
    m.get(k).unwrap_or(&NONE)
}

fn empty_str() -> Value {
    Value::String(String::new())
}

/// `str(v)[:n]!r`.
fn short_repr(v: &Value, n: usize) -> String {
    py::repr_str(py::take_chars(&py::str_of(v), n))
}

fn unknown_args(args: &Map<String, Value>, allowed: &[&str]) -> R<()> {
    let mut extra: Vec<&str> = args
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if extra.is_empty() {
        return Ok(());
    }
    extra.sort();
    Err(refused(format!(
        "unknown argument(s): {}",
        extra.join(", ")
    )))
}

/// `check_token`: the op token names the operation ON THE HOST.
pub fn check_token(token: &Value) -> R<String> {
    match token {
        Value::String(t) if TOKEN.is_match(t) => Ok(t.clone()),
        _ => Err(refused("invalid op token")),
    }
}

fn package_arg(op: &str, pkg: &Value) -> R<String> {
    let Value::Object(pkg) = pkg else {
        return Err(refused("each package must be an object"));
    };
    let e = empty_str();
    let name = py::or(pkg.get("name"), &e);
    let arch = py::or(pkg.get("arch"), &e);
    let version = py::or(pkg.get("version"), &e);
    let name = match name {
        Value::String(s) if NAME.is_match(s) => s.as_str(),
        _ => {
            return Err(refused(format!(
                "invalid package name {}",
                short_repr(name, 60)
            )))
        }
    };
    if py::truthy(arch) && !matches!(arch, Value::String(s) if ARCH.is_match(s)) {
        return Err(refused(format!("invalid architecture for {name}")));
    }
    if py::truthy(version) && !matches!(version, Value::String(s) if VERSION.is_match(s)) {
        return Err(refused(format!("invalid version for {name}")));
    }
    let arch = arch.as_str().unwrap_or("");
    let version = version.as_str().unwrap_or("");
    if NEEDS_VERSION.contains(&op) && version.is_empty() {
        return Err(refused(format!("{op} needs a version for {name}")));
    }
    if !NEEDS_VERSION.contains(&op)
        && !["install", "upgrade", "plan"].contains(&op)
        && !version.is_empty()
    {
        return Err(refused(format!("{op} does not take a version ({name})")));
    }
    if (op == "remove" || op == "purge") && PROTECTED.contains(&name) {
        return Err(refused(format!(
            "{name} is protected and cannot be removed"
        )));
    }
    let mut out = name.to_string();
    if !arch.is_empty() {
        out.push(':');
        out.push_str(arch);
    }
    if !version.is_empty() {
        out.push('=');
        out.push_str(version);
    }
    Ok(out)
}

/// `check_proxy_url`: (scheme, host, port) of a plain `http(s)://host[:port]` proxy URL.
pub fn check_proxy_url(url: &Value) -> R<(String, String, Option<String>)> {
    let bad = || refused("the proxy URL must be http(s)://host[:port], without a login or path");
    let Value::String(u) = url else {
        return Err(bad());
    };
    if py::len_chars(u) > 300 {
        return Err(bad());
    }
    let Some(m) = PROXY_URL.captures(u) else {
        return Err(bad());
    };
    let scheme = m[1].to_string();
    let host = m[2].to_string();
    if host.starts_with('[') && ip::v6_addr(&host[1..host.len() - 1]).is_none() {
        return Err(refused("invalid proxy address"));
    }
    let port = m.get(3).map(|p| p.as_str().to_string());
    if let Some(p) = &port {
        let n: u32 = p
            .chars()
            .map(|c| py::digit_value(c).unwrap_or(0))
            .fold(0, |a, d| a * 10 + d);
        if !(1..=65535).contains(&n) {
            return Err(refused("invalid proxy port"));
        }
    }
    Ok((scheme, host, port))
}

fn check_cred_id(cid: &Value) -> R<Option<String>> {
    match cid {
        Value::Null => Ok(None),
        Value::String(s) if CRED_ID.is_match(s) => Ok(Some(s.clone())),
        _ => Err(refused("invalid proxy credential id")),
    }
}

fn no_proxy(entry: &Value) -> R<String> {
    let bad = || refused("invalid no_proxy entry");
    let e = match entry {
        Value::String(s) if !s.is_empty() && py::len_chars(s) <= 253 => s.as_str(),
        _ => return Err(bad()),
    };
    if e.contains('/') || e.contains(':') || DIGITS_DOTS.is_match(e) {
        let r = if e.contains('/') {
            ip::network(e)
        } else {
            ip::address(e)
        };
        return r.ok_or_else(bad);
    }
    if !DOMAIN.is_match(e) {
        return Err(bad());
    }
    Ok(e.to_lowercase())
}

/// `proxy_argv`: proxy_apply `[op, host, URL, FAMILIES, NO_PROXY|-, SCOPE, CREDENTIAL_ID|-]`,
/// proxy_remove `[op, host, rollout|any]`.
fn proxy_argv(op: &str, args: &Map<String, Value>) -> R<Vec<String>> {
    if op == "proxy_remove" {
        unknown_args(args, &["only"])?;
        let dflt = Value::from("rollout");
        let only = py::or(args.get("only"), &dflt);
        return match only.as_str() {
            Some(o @ ("rollout" | "any")) => Ok(vec![op.into(), "host".into(), o.into()]),
            _ => Err(refused("only must be rollout or any")),
        };
    }
    unknown_args(args, &["proxy"])?;
    let px = match get(args, "proxy") {
        Value::Object(px)
            if px.keys().all(|k| {
                ["url", "families", "no_proxy", "credential_id", "scope"].contains(&k.as_str())
            }) =>
        {
            px
        }
        _ => {
            return Err(refused(
                "proxy_apply needs a proxy {url, families, no_proxy, credential_id, scope}",
            ))
        }
    };
    let url = get(px, "url");
    check_proxy_url(url)?;
    let fams = match get(px, "families") {
        Value::Array(f)
            if !f.is_empty()
                && f.iter()
                    .all(|x| x.as_str().is_some_and(|s| PROXY_FAMILIES.contains(&s))) =>
        {
            f
        }
        _ => return Err(refused("proxy families must list apt, dnf or zypper")),
    };
    let empty = Value::Array(vec![]);
    let nop = match py::or(px.get("no_proxy"), &empty) {
        Value::Array(n) if n.len() <= 50 => n,
        _ => return Err(refused("no_proxy must be a list of at most 50 entries")),
    };
    let keep = Value::from("keep");
    let scope = match py::or(px.get("scope"), &keep).as_str() {
        Some(s @ ("keep" | "rollout")) => s.to_string(),
        _ => return Err(refused("proxy scope must be keep or rollout")),
    };
    let cred = check_cred_id(get(px, "credential_id"))?;
    let families: Vec<&str> = PROXY_FAMILIES
        .iter()
        .copied()
        .filter(|f| fams.iter().any(|x| x.as_str() == Some(f)))
        .collect();
    let mut entries: Vec<String> = Vec::new();
    for e in nop {
        let n = no_proxy(e)?;
        if !entries.contains(&n) {
            entries.push(n);
        }
    }
    let joined = entries.join(",");
    Ok(vec![
        op.into(),
        "host".into(),
        url.as_str().unwrap_or("").into(),
        families.join(","),
        if joined.is_empty() {
            "-".into()
        } else {
            joined
        },
        scope,
        cred.unwrap_or_else(|| "-".into()),
    ])
}

/// `x.get(key)` where Python would raise AttributeError for a non-dict `x`.
fn py_get<'a>(x: &'a Value, key: &str) -> R<&'a Value> {
    match x {
        Value::Object(m) => Ok(get(m, key)),
        other => Err(attr_err(other, "get")),
    }
}

/// `credential_ids`: vault credentials this operation needs on the host (proxy logins).
pub fn credential_ids(op: &str, args: &Value) -> R<Vec<String>> {
    let empty_o = Value::Object(Map::new());
    let args = if py::truthy(args) { args } else { &empty_o };
    if op == "proxy_apply" {
        let px = py_get(args, "proxy")?;
        let px = if py::truthy(px) { px } else { &empty_o };
        let cid = check_cred_id(py_get(px, "credential_id")?)?;
        return Ok(cid.into_iter().collect());
    }
    if op == "repo_apply" {
        let repos = py_get(args, "repos")?;
        let items: Vec<Value> = match repos {
            r if !py::truthy(r) => vec![],
            Value::Array(a) => a.clone(),
            Value::String(s) => s.chars().map(|c| Value::from(c.to_string())).collect(),
            Value::Object(m) => m.keys().map(|k| Value::from(k.as_str())).collect(),
            other => {
                return Err(HostOpError::Type(format!(
                    "'{}' object is not iterable",
                    py::type_name(other)
                )));
            }
        };
        let mut out: Vec<String> = Vec::new();
        for repo in &items {
            let cid = if let Value::Object(_) = repo {
                let r = if py::truthy(repo) { repo } else { &empty_o };
                let px = py_get(r, "proxy")?;
                let px = if py::truthy(px) { px } else { &empty_o };
                check_cred_id(py_get(px, "credential_id")?)?
            } else {
                None
            };
            if let Some(c) = cid {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
        return Ok(out);
    }
    Ok(vec![])
}

fn login_ok(v: &Value, limit: usize) -> bool {
    match v {
        Value::String(s) => {
            let n = py::len_chars(s);
            n > 0
                && n <= limit
                && py::strip(s) == s
                && !s.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
        }
        _ => false,
    }
}

const QUOTE_SAFE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_')
    .remove(b'.')
    .remove(b'-')
    .remove(b'~');

/// `secrets_blob`: the job's stdin hand-over, one line per credential:
/// `id TAB b64(user) TAB b64(password) TAB pct(user) TAB pct(password)`.
/// `logins` is the Python dict's items in order: (credential id, username, password).
pub fn secrets_blob(logins: &[(String, Value, Value)]) -> R<String> {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    let mut out = String::new();
    for (cid, user, pw) in logins {
        check_cred_id(&Value::from(cid.as_str()))?;
        if !login_ok(user, 256) || !login_ok(pw, 1024) {
            return Err(refused(
                "the proxy login cannot be written to a package manager's configuration \
                 (empty, too long, or contains control characters or edge spaces)",
            ));
        }
        let (u, p) = (user.as_str().unwrap_or(""), pw.as_str().unwrap_or(""));
        out.push_str(
            &[
                cid.clone(),
                b64(u),
                b64(p),
                utf8_percent_encode(u, QUOTE_SAFE).to_string(),
                utf8_percent_encode(p, QUOTE_SAFE).to_string(),
            ]
            .join("\t"),
        );
        out.push('\n');
    }
    Ok(out)
}

fn mark(cid: &str, field: &str) -> String {
    CRED_MARK.replace("{id}", cid).replace("{field}", field)
}

type Via = (String, String, Option<String>, Option<String>);

fn repo_proxy(repo: &Map<String, Value>) -> R<Option<Via>> {
    let px = get(repo, "proxy");
    if px.is_null() {
        return Ok(None);
    }
    let px = match px {
        Value::Object(m) if m.keys().all(|k| k == "url" || k == "credential_id") => m,
        _ => {
            return Err(refused(format!(
                "invalid proxy for repo {}",
                py::str_of(get(repo, "slug"))
            )))
        }
    };
    let (scheme, host, port) = check_proxy_url(get(px, "url"))?;
    Ok(Some((
        scheme,
        host,
        port,
        check_cred_id(get(px, "credential_id"))?,
    )))
}

/// `render_repo`: `[(target, filename, content)]` for one repo definition.
pub fn render_repo(repo: &Value) -> R<Vec<(String, String, String)>> {
    let Value::Object(repo) = repo else {
        return Err(attr_err(repo, "get"));
    };
    let e = empty_str();
    let slug = py::or(repo.get("slug"), &e);
    let family = py::or(repo.get("family"), &e);
    let url = py::or(repo.get("base_url"), &e);
    let key = py::or(repo.get("gpg_key"), &e);
    let slug = match slug {
        Value::String(s) if SLUG.is_match(s) => s.as_str(),
        Value::String(_) => return Err(refused("invalid repo slug")),
        other => return Err(match_type_err(other)),
    };
    let family = match family.as_str() {
        Some(f @ ("deb" | "rpm" | "zypp")) => f,
        _ => return Err(refused("repo family must be deb, rpm or zypp")),
    };
    let url = match url {
        Value::String(s) if URL.is_match(s) => s.as_str(),
        Value::String(_) => return Err(refused(format!("invalid repo URL for {slug}"))),
        other => return Err(match_type_err(other)),
    };
    let key_bad = || {
        refused(format!(
            "repo {slug} needs an ASCII-armoured OpenPGP public key"
        ))
    };
    let key = match key {
        Value::String(s) => {
            if py::len_chars(s) > 65536 || !KEY.is_match(&format!("{}\n", py::strip(s))) {
                return Err(key_bad());
            }
            format!("{}\n", py::strip(s))
        }
        Value::Array(a) if a.len() > 65536 => return Err(key_bad()),
        Value::Object(m) if m.len() > 65536 => return Err(key_bad()),
        Value::Array(_) | Value::Object(_) => return Err(attr_err(key, "strip")),
        other => {
            return Err(HostOpError::Type(format!(
                "object of type '{}' has no len()",
                py::type_name(other)
            )));
        }
    };
    let mut out = vec![("key".to_string(), format!("seyalrun-{slug}.asc"), key)];
    let via = repo_proxy(repo)?;
    if family == "deb" {
        let suite = py::or(repo.get("suite"), &e);
        let comps = match py::or(repo.get("components"), &e) {
            Value::String(s) => py::split_ws(s),
            other => return Err(attr_err(other, "split")),
        };
        let suite = match suite {
            Value::String(s) => s.as_str(),
            other => return Err(match_type_err(other)),
        };
        if !SUITE.is_match(suite) || !comps.iter().all(|c| SUITE.is_match(c)) {
            return Err(refused(format!("invalid suite or components for {slug}")));
        }
        let flat = suite.ends_with('/');
        if !flat && comps.is_empty() {
            return Err(refused(format!("repo {slug} needs at least one component")));
        }
        let mut body = format!("Types: deb\nURIs: {url}\nSuites: {suite}\n");
        if !flat {
            body.push_str(&format!("Components: {}\n", comps.join(" ")));
        }
        body.push_str(&format!(
            "Signed-By: /etc/apt/keyrings/seyalrun-{slug}.asc\n"
        ));
        out.push(("deb".into(), format!("seyalrun-{slug}.sources"), body));
        if let Some((scheme, phost, pport, cid)) = via {
            let (mscheme, rest) = url.split_once("://").unwrap_or((url, ""));
            let mhost = rest
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            let login = cid
                .as_deref()
                .map(|c| format!("{}:{}@", mark(c, "eu"), mark(c, "ep")))
                .unwrap_or_default();
            let port = pport.map(|p| format!(":{p}")).unwrap_or_default();
            out.push((
                "aptconf".into(),
                format!("seyalrun-{slug}.conf"),
                format!(
                    "// Written by SeyalRun for the mirror {slug}\nAcquire::{mscheme}::Proxy::{mhost} \"{scheme}://{login}{phost}{port}/\";\n"
                ),
            ));
        }
    } else {
        let keydir = if family == "rpm" {
            "/etc/pki/rpm-gpg"
        } else {
            "/etc/zypp/seyalrun-keys"
        };
        let mut base = url.to_string();
        let mut extra = String::new();
        match via {
            Some((scheme, phost, pport, cid)) if family == "rpm" => {
                extra = format!(
                    "proxy={scheme}://{phost}{}\n",
                    pport.map(|p| format!(":{p}")).unwrap_or_default()
                );
                if let Some(c) = cid {
                    extra.push_str(&format!(
                        "proxy_username={}\nproxy_password={}\n",
                        mark(&c, "u"),
                        mark(&c, "p")
                    ));
                }
            }
            Some((_, phost, pport, cid)) => {
                base.push_str(&format!(
                    "?proxy={}",
                    phost.trim_matches(|c| c == '[' || c == ']')
                ));
                if let Some(p) = pport {
                    base.push_str(&format!("&proxyport={p}"));
                }
                if let Some(c) = cid {
                    base.push_str(&format!(
                        "&proxyuser={}&proxypass={}",
                        mark(&c, "eu"),
                        mark(&c, "ep")
                    ));
                }
            }
            None => {}
        }
        let body = format!(
            "[seyalrun-{slug}]\nname=SeyalRun {slug}\nbaseurl={base}\nenabled=1\ngpgcheck=1\ngpgkey=file://{keydir}/seyalrun-{slug}.asc\n{extra}"
        );
        out.push((family.to_string(), format!("seyalrun-{slug}.repo"), body));
    }
    Ok(out)
}

/// `package_argv`: validated worker arguments for package_ops.sh: op, repo mode, then items.
fn package_argv(op: &str, args: &Map<String, Value>) -> R<Vec<String>> {
    if !PACKAGE_OPS.contains(&op) {
        return Err(refused(format!(
            "unknown package operation {}",
            py::repr_str(py::take_chars(op, 40))
        )));
    }
    if op == "proxy_apply" || op == "proxy_remove" {
        return proxy_argv(op, args);
    }
    unknown_args(args, &["packages", "repo_mode", "repos"])?;
    let host = Value::from("host");
    let mode = match py::or(args.get("repo_mode"), &host).as_str() {
        Some(m @ ("host" | "managed")) => m.to_string(),
        _ => return Err(refused("repo_mode must be host or managed")),
    };
    let mut argv = vec![op.to_string(), mode];
    if op == "repo_apply" {
        let repos = match get(args, "repos") {
            Value::Array(r) if r.len() <= 40 => r,
            _ => return Err(refused("repo_apply needs a list of at most 40 repos")),
        };
        let slugs: Vec<Value> = repos
            .iter()
            .filter_map(|r| r.as_object().map(|m| get(m, "slug").clone()))
            .collect();
        if slugs.len() != repos.len() {
            return Err(refused("repo slugs must be unique"));
        }
        let uniq = py::dedupe(&slugs).map_err(HostOpError::Type)?;
        if uniq.len() != slugs.len() {
            return Err(refused("repo slugs must be unique"));
        }
        for repo in repos {
            for (target, fname, content) in render_repo(repo)? {
                argv.push(format!(
                    "{target}:{fname}:{}",
                    base64::engine::general_purpose::STANDARD.encode(content.as_bytes())
                ));
            }
        }
        if argv.iter().map(|a| py::len_chars(a) + 3).sum::<usize>() > MAX_ARGV_BYTES {
            return Err(refused(
                "the repo definitions are too large for one run: use smaller signing keys or fewer repos",
            ));
        }
        return Ok(argv);
    }
    let empty = Value::Array(vec![]);
    let pkgs = match py::or(args.get("packages"), &empty) {
        Value::Array(p) if p.len() <= MAX_PACKAGES => p,
        _ => {
            return Err(refused(format!(
                "packages must be a list of at most {MAX_PACKAGES}"
            )))
        }
    };
    if NEEDS_PACKAGES.contains(&op) && pkgs.is_empty() {
        return Err(refused(format!("{op} needs at least one package")));
    }
    let mut items: Vec<String> = Vec::new();
    for p in pkgs {
        let a = package_arg(op, p)?;
        if !items.contains(&a) {
            items.push(a);
        }
    }
    argv.extend(items);
    Ok(argv)
}

/// `reboot_argv`: `[op, --expect=N?, --retries=N?, url...]`.
fn reboot_argv(op: &str, args: &Map<String, Value>) -> R<Vec<String>> {
    if !REBOOT_OPS.contains(&op) {
        return Err(refused(format!(
            "unknown reboot operation {}",
            py::repr_str(py::take_chars(op, 40))
        )));
    }
    unknown_args(
        args,
        &[
            "health_urls",
            "wait_seconds",
            "health_status",
            "health_retries",
        ],
    )?;
    let empty = Value::Array(vec![]);
    let urls = match py::or(args.get("health_urls"), &empty) {
        Value::Array(u)
            if u.len() <= 10
                && u.iter()
                    .all(|x| matches!(x, Value::String(s) if HEALTH.is_match(s))) =>
        {
            u
        }
        _ => return Err(refused("health_urls must be at most 10 plain http(s) URLs")),
    };
    let status = get(args, "health_status");
    let retries = get(args, "health_retries");
    if (!status.is_null() || !retries.is_null()) && op != "snapshot" {
        return Err(refused(
            "health_status and health_retries apply to a snapshot only",
        ));
    }
    let mut argv = vec![op.to_string()];
    if !status.is_null() {
        match status {
            Value::Number(n) if py::number_is_int(n) && (100..=599).contains(&py::int_value(n)) => {
                argv.push(format!("--expect={}", py::int_text(n)))
            }
            _ => {
                return Err(refused(
                    "health_status must be an HTTP status from 100 to 599",
                ))
            }
        }
    }
    if !retries.is_null() {
        match retries {
            Value::Number(n) if py::number_is_int(n) && (0..=10).contains(&py::int_value(n)) => {
                argv.push(format!("--retries={}", py::int_text(n)))
            }
            _ => return Err(refused("health_retries must be from 0 to 10")),
        }
    }
    argv.extend(urls.iter().filter_map(|u| u.as_str().map(String::from)));
    Ok(argv)
}

/// `policy_argv`: `[op, base64(spec)]`, the policy validated HERE (serverpolicy).
fn policy_argv(op: &str, args: &Map<String, Value>) -> R<Vec<String>> {
    if !POLICY_OPS.contains(&op) {
        return Err(refused(format!(
            "unknown policy operation {}",
            py::repr_str(py::take_chars(op, 40))
        )));
    }
    unknown_args(args, &["content", "label"])?;
    let dflt = Value::from("server policy");
    let label = match py::or(args.get("label"), &dflt) {
        Value::String(s) if POLICY_LABEL.is_match(s) => s.as_str(),
        _ => return Err(refused("invalid policy label")),
    };
    let spec = match serverpolicy::render_spec(get(args, "content"), label) {
        Ok(s) => s,
        Err(serverpolicy::PolicyError::Invalid(m)) => {
            return Err(refused(format!("policy refused: {m}")))
        }
        Err(serverpolicy::PolicyError::Type(m)) => return Err(HostOpError::Type(m)),
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(spec.as_bytes());
    if encoded.len() > MAX_ARGV_BYTES {
        return Err(refused(
            "the policy is too large for one run: split it into smaller policies",
        ));
    }
    Ok(vec![op.to_string(), encoded])
}

/// `benchmark_argv`: `[cis_scan, 1|2]`. Which content and profile that means is decided on the host.
fn benchmark_argv(op: &str, args: &Map<String, Value>) -> R<Vec<String>> {
    if op != "cis_scan" {
        return Err(refused(format!(
            "unknown benchmark operation {}",
            py::repr_str(py::take_chars(op, 40))
        )));
    }
    unknown_args(args, &["level"])?;
    // "1.0" is a float in Python, so the number is compared as it was written.
    match args.get("level") {
        Some(Value::Number(n)) if ["1", "2"].contains(&n.to_string().as_str()) => {
            Ok(vec![op.to_string(), n.to_string()])
        }
        _ => Err(refused("level must be 1 or 2")),
    }
}

/// `argv_for(action, op, args)`. `args` is the request's `args` object (pydantic
/// guarantees a dict; anything else is refused as a TypeError here).
pub fn argv_for(action: &str, op: &str, args: &Value) -> R<Vec<String>> {
    let Value::Object(a) = args else {
        return Err(HostOpError::Type("args must be an object".into()));
    };
    match action {
        PACKAGE_ACTION => package_argv(op, a),
        REBOOT_ACTION => reboot_argv(op, a),
        POLICY_ACTION => policy_argv(op, a),
        BENCHMARK_ACTION => benchmark_argv(op, a),
        _ => Err(refused("unknown action")),
    }
}

/// `int(s)` for a str, as Python parses it (whitespace, sign, `_` separators,
/// Unicode decimal digits). Saturates far outside the range callers clamp to.
fn py_int_str(s: &str) -> R<i128> {
    let invalid = || {
        let r = py::repr_str(s);
        HostOpError::Value(format!(
            "invalid literal for int() with base 10: {}",
            py::take_chars(&r, 200)
        ))
    };
    // int() maps non-ASCII spaces to ' ' but copies ASCII as is, then skips only
    // Py_ISSPACE (" \t\n\x0b\x0c\r"): \x1c..\x1f are not stripped here.
    let int_space = |c: char| {
        if c.is_ascii() {
            " \t\n\x0b\x0c\r".contains(c)
        } else {
            py::is_space(c)
        }
    };
    let t = s.trim_matches(int_space);
    let (neg, body) = match t.chars().next() {
        Some('-') => (true, &t[1..]),
        Some('+') => (false, &t[1..]),
        _ => (false, t),
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") {
        return Err(invalid());
    }
    let mut digits = 0usize;
    let mut val: i128 = 0;
    for c in body.chars() {
        if c == '_' {
            continue;
        }
        let d = py::digit_value(c).ok_or_else(invalid)?;
        digits += 1;
        val = val.saturating_mul(10).saturating_add(d as i128);
    }
    if digits > 4300 {
        return Err(HostOpError::Value(format!(
            "Exceeds the limit (4300 digits) for integer string conversion: value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
        )));
    }
    Ok(if neg { -val } else { val })
}

/// `wait_seconds(args)`: `max(60, min(int(args.get("wait_seconds") or 900), 3000))`.
pub fn wait_seconds(args: &Value) -> R<i64> {
    let v = match args {
        Value::Object(m) => get(m, "wait_seconds"),
        other => return Err(attr_err(other, "get")),
    };
    let n: i128 = if !py::truthy(v) {
        900
    } else {
        match v {
            Value::Bool(_) => 1,
            Value::Number(n) if py::number_is_int(n) => py::int_value(n),
            Value::Number(n) => {
                let f = py::float_value(n);
                if f.is_infinite() {
                    return Err(HostOpError::Unhandled {
                        kind: "OverflowError",
                        message: "cannot convert float infinity to integer".into(),
                    });
                }
                f.trunc().clamp(-1e30, 1e30) as i128
            }
            Value::String(s) => py_int_str(s)?,
            other => {
                return Err(HostOpError::Type(format!(
                "int() argument must be a string, a bytes-like object or a real number, not '{}'",
                py::type_name(other)
            )))
            }
        }
    };
    Ok(n.clamp(60, 3000) as i64)
}

/// The parts of Python's `ipaddress` the no_proxy and proxy checks use.
mod ip {
    fn parse_octet(s: &str) -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 3 {
            return None;
        }
        if s != "0" && s.starts_with('0') {
            return None;
        }
        let v: u32 = s.parse().ok()?;
        (v <= 255).then_some(v)
    }

    fn v4_int(s: &str) -> Option<u32> {
        if s.is_empty() {
            return None;
        }
        let octets: Vec<&str> = s.split('.').collect();
        if octets.len() != 4 {
            return None;
        }
        let mut v = 0u32;
        for o in octets {
            v = (v << 8) | parse_octet(o)?;
        }
        Some(v)
    }

    fn v4_addr(s: &str) -> Option<u32> {
        if s.contains('/') {
            return None;
        }
        v4_int(s)
    }

    fn v4_str(v: u32) -> String {
        format!(
            "{}.{}.{}.{}",
            v >> 24,
            (v >> 16) & 255,
            (v >> 8) & 255,
            v & 255
        )
    }

    fn parse_hextet(s: &str) -> Option<u128> {
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) || !s.is_ascii() || s.len() > 4 || s.is_empty()
        {
            return None;
        }
        u128::from_str_radix(s, 16).ok()
    }

    fn v6_int(s: &str) -> Option<u128> {
        if s.is_empty() {
            return None;
        }
        let mut parts: Vec<String> = s.split(':').map(String::from).collect();
        if parts.len() < 3 {
            return None;
        }
        if parts.last().is_some_and(|p| p.contains('.')) {
            let v4 = v4_addr(&parts.pop()?)?;
            parts.push(format!("{:x}", (v4 >> 16) & 0xFFFF));
            parts.push(format!("{:x}", v4 & 0xFFFF));
        }
        if parts.len() > 9 {
            return None;
        }
        let mut skip: Option<usize> = None;
        for (i, p) in parts.iter().enumerate().take(parts.len() - 1).skip(1) {
            if p.is_empty() {
                if skip.is_some() {
                    return None;
                }
                skip = Some(i);
            }
        }
        let (hi, lo, skipped) = if let Some(si) = skip {
            let mut hi = si;
            let mut lo = parts.len() - si - 1;
            if parts[0].is_empty() {
                hi -= 1;
                if hi > 0 {
                    return None;
                }
            }
            if parts[parts.len() - 1].is_empty() {
                lo -= 1;
                if lo > 0 {
                    return None;
                }
            }
            let used = hi + lo;
            if used >= 8 {
                return None;
            }
            (hi, lo, 8 - used)
        } else {
            if parts.len() != 8 || parts[0].is_empty() || parts[7].is_empty() {
                return None;
            }
            (8, 0, 0)
        };
        let mut v: u128 = 0;
        for p in &parts[..hi] {
            v = (v << 16) | parse_hextet(p)?;
        }
        v = v.checked_shl(16 * skipped as u32).unwrap_or(0);
        for p in &parts[parts.len() - lo..] {
            v = (v << 16) | parse_hextet(p)?;
        }
        Some(v)
    }

    /// `IPv6Address(s)`: (address, scope id).
    pub fn v6_addr(s: &str) -> Option<(u128, Option<String>)> {
        if s.contains('/') {
            return None;
        }
        let (addr, scope) = match s.split_once('%') {
            None => (s, None),
            Some((a, sc)) => {
                if sc.is_empty() || sc.contains('%') {
                    return None;
                }
                (a, Some(sc.to_string()))
            }
        };
        Some((v6_int(addr)?, scope))
    }

    fn compress(v: u128) -> String {
        let mut hextets: Vec<String> = (0..8)
            .map(|i| format!("{:x}", (v >> (112 - 16 * i)) & 0xFFFF))
            .collect();
        let (mut best_start, mut best_len, mut start, mut len) = (-1i64, 0usize, -1i64, 0usize);
        for (i, h) in hextets.iter().enumerate() {
            if h == "0" {
                len += 1;
                if start == -1 {
                    start = i as i64;
                }
                if len > best_len {
                    best_len = len;
                    best_start = start;
                }
            } else {
                len = 0;
                start = -1;
            }
        }
        if best_len > 1 {
            let bs = best_start as usize;
            let end = bs + best_len;
            if end == hextets.len() {
                hextets.push(String::new());
            }
            hextets.splice(bs..end, [String::new()]);
            if bs == 0 {
                hextets.insert(0, String::new());
            }
        }
        hextets.join(":")
    }

    fn v6_str(v: u128, scope: Option<&str>) -> String {
        let s = if (v >> 32) == 0xFFFF {
            format!("{}:{}", compress(v >> 32), v4_str(v as u32))
        } else {
            compress(v)
        };
        match scope {
            Some(sc) => format!("{s}%{sc}"),
            None => s,
        }
    }

    /// `str(ip_address(s))`.
    pub fn address(s: &str) -> Option<String> {
        if let Some(v) = v4_addr(s) {
            return Some(v4_str(v));
        }
        let (v, scope) = v6_addr(s)?;
        Some(v6_str(v, scope.as_deref()))
    }

    fn prefix_from_string(s: &str, max: u32) -> Option<u32> {
        if s.is_empty() || s.len() > 4300 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let t = s.trim_start_matches('0');
        if t.len() > 3 {
            return None;
        }
        let p: u32 = if t.is_empty() { 0 } else { t.parse().ok()? };
        (p <= max).then_some(p)
    }

    fn prefix_from_int(v: u128, bits: u32) -> Option<u32> {
        let trailing = if v == 0 {
            bits
        } else {
            bits.min(v.trailing_zeros())
        };
        let prefix = bits - trailing;
        let leading = if trailing >= 128 { 0 } else { v >> trailing };
        let all_ones = if prefix == 0 {
            0
        } else {
            (1u128 << prefix) - 1
        };
        (leading == all_ones).then_some(prefix)
    }

    fn v4_netmask(s: &str) -> Option<u32> {
        if let Some(p) = prefix_from_string(s, 32) {
            return Some(p);
        }
        let v = v4_int(s)? as u128;
        prefix_from_int(v, 32).or_else(|| prefix_from_int(v ^ 0xFFFF_FFFF, 32))
    }

    fn mask(prefix: u32, bits: u32) -> u128 {
        if prefix == 0 {
            0
        } else {
            let all = if bits == 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            all ^ ((1u128 << (bits - prefix)) - 1)
        }
    }

    /// `str(ip_network(s, strict=False))`.
    pub fn network(s: &str) -> Option<String> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() > 2 {
            return None;
        }
        let v4 = (|| {
            let a = v4_addr(parts[0])? as u128;
            let p = match parts.get(1) {
                Some(m) => v4_netmask(m)?,
                None => 32,
            };
            Some(format!("{}/{}", v4_str((a & mask(p, 32)) as u32), p))
        })();
        if v4.is_some() {
            return v4;
        }
        let (a, scope) = v6_addr(parts[0])?;
        let p = match parts.get(1) {
            Some(m) => prefix_from_string(m, 128)?,
            None => 128,
        };
        let m = mask(p, 128);
        let shown = if a & m != a {
            v6_str(a & m, None)
        } else {
            v6_str(a, scope.as_deref())
        };
        Some(format!("{shown}/{p}"))
    }
}

#[cfg(test)]
mod tests {
    //! Differential test against `tests/host_ops_cases.jsonl`, recorded from
    //! `app/_host_ops.py` in the automation-service image. Line 1 holds the valid base
    //! operations; a case is a base plus replayable mutation ops, a generator for a
    //! large input, or the input itself.
    use super::*;
    use crate::serverpolicy::tests::{apply_ops, fixture, same_ok};
    use serde_json::{json, Value};

    fn build_args(case: &Value, head: &Value) -> Value {
        if let Some(b) = case.get("b") {
            return apply_ops(
                &head["bases"][b.as_u64().expect("b") as usize][2],
                &case["ops"],
            );
        }
        let Some(g) = case.get("gen") else {
            return case["args"].clone();
        };
        let n = |i: usize| g[i].as_u64().expect("gen arg") as usize;
        match g[0].as_str().unwrap_or("") {
            "pkgs" => {
                json!({"packages": (0..n(1)).map(|i| json!({"name": format!("p{i}")})).collect::<Vec<_>>()})
            }
            "samepkg" => json!({"packages": vec![json!({"name": "same"}); n(1)]}),
            "repeat_repo" => {
                json!({"repos": vec![head["repo_t"][g[1].as_str().unwrap_or("")].clone(); n(2)]})
            }
            "bigkey" => {
                let key = format!(
                    "-----BEGIN PGP PUBLIC KEY BLOCK-----\n{}\n-----END PGP PUBLIC KEY BLOCK-----",
                    "A".repeat(n(2))
                );
                let repos: Vec<Value> = (0..n(1))
                    .map(|i| {
                        let mut r = head["repo_t"]["rpm"].clone();
                        r["gpg_key"] = Value::from(key.clone());
                        r["slug"] = Value::from(format!("s{i}"));
                        r
                    })
                    .collect();
                json!({"repos": repos})
            }
            "bigpolicy" => {
                let users: Vec<Value> = (0..n(1))
                    .map(|i| json!({"name": format!("u{i}"), "ssh_authorized_keys": [format!("ssh-ed25519 {}", "A".repeat(n(2)))]}))
                    .collect();
                json!({"content": {"users": users}})
            }
            other => panic!("unknown generator {other}"),
        }
    }

    fn run(case: &Value, head: &Value) -> Result<Value, HostOpError> {
        match case["f"].as_str().unwrap_or("") {
            "argv" => {
                let (action, op) = match case.get("b") {
                    Some(b) => {
                        let base = &head["bases"][b.as_u64().expect("b") as usize];
                        (
                            base[0].as_str().unwrap_or("").to_string(),
                            base[1].as_str().unwrap_or("").to_string(),
                        )
                    }
                    None => (
                        case["action"].as_str().unwrap_or("").to_string(),
                        case["op"].as_str().unwrap_or("").to_string(),
                    ),
                };
                argv_for(&action, &op, &build_args(case, head)).map(Value::from)
            }
            "token" => check_token(&case["v"]).map(Value::from),
            "wait" => wait_seconds(&case["args"]).map(Value::from),
            "creds" => {
                credential_ids(case["op"].as_str().unwrap_or(""), &case["args"]).map(Value::from)
            }
            "blob" => {
                let logins: Vec<(String, Value, Value)> = case["logins"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|l| {
                        (
                            l[0].as_str().unwrap_or("").to_string(),
                            l[1].clone(),
                            l[2].clone(),
                        )
                    })
                    .collect();
                secrets_blob(&logins).map(Value::from)
            }
            "repo" => render_repo(&case["repo"]).map(|v| {
                Value::Array(
                    v.into_iter()
                        .map(|(a, b, c)| Value::from(vec![a, b, c]))
                        .collect(),
                )
            }),
            f => panic!("unknown case kind {f}"),
        }
    }

    #[test]
    fn regexes_compile() {
        for r in [
            &NAME,
            &ARCH,
            &VERSION,
            &TOKEN,
            &SLUG,
            &URL,
            &SUITE,
            &HEALTH,
            &KEY,
            &PROXY_URL,
            &DOMAIN,
            &CRED_ID,
            &DIGITS_DOTS,
            &POLICY_LABEL,
        ] {
            assert!(!r.as_str().is_empty());
        }
    }

    #[test]
    fn differential_against_python() {
        let lines = fixture("host_ops_cases.jsonl");
        let head = &lines[0];
        let (mut n, mut bad) = (0usize, Vec::new());
        for case in &lines[1..] {
            n += 1;
            let expected = &case["r"];
            let got = run(case, head);
            let ok = match (&got, expected.get("err")) {
                (Err(e), Some(x)) => {
                    x[0] == e.kind() && x[1] == e.is_host_op_error() && x[2] == e.to_string()
                }
                (Ok(v), None) => same_ok(expected, v),
                _ => false,
            };
            if !ok {
                let shown = match &got {
                    Ok(v) => crate::serverpolicy::py::json_dumps_compact(v, false),
                    Err(e) => format!("{}: {e}", e.kind()),
                };
                bad.push(format!(
                    "case {n} {}: expected {expected} got {shown}",
                    crate::serverpolicy::py::take_chars(&case.to_string(), 600)
                ));
            }
        }
        for b in bad.iter().take(25) {
            eprintln!("{}", crate::serverpolicy::py::take_chars(b, 1800));
        }
        eprintln!("host_ops: {n} cases, {} mismatches", bad.len());
        assert!(n > 5000 && bad.is_empty());
    }
}
