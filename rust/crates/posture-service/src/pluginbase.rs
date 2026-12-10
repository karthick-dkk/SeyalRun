//! The pieces of `core/libs/pluginbase` the posture service uses: the scanner
//! interfaces (`HostRef`, `ScanRecord`, `ScanParseError`) and the Integration-page plugin
//! description (`AXES`, `describe_plugins`).
//!
//! Python discovers plugins by importing every module of a package at startup; Rust
//! cannot, so the built-in scanners are compiled in (`scanners::registry()`) and
//! described through [`PluginMeta`].

use crate::pystr::split_ws;
use crate::pyval::py_strip;
use serde_json::{json, Map, Value};
use std::fmt;

/// An uploaded scanner result is malformed or not the format claimed. The message is
/// shown to the admin verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanParseError(pub String);

impl fmt::Display for ScanParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScanParseError {}

/// Everything a parser can raise, as the caller (`scanning.spool_records`) sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanFail {
    /// `ScanParseError(msg)`.
    Parse(ScanParseError),
    /// A Python exception `spool_records` converts into a `ScanParseError`
    /// (`ValueError`, `KeyError`, `TypeError`, `AttributeError`, `OSError`, `EOFError`
    /// and subclasses): `ty` is the class name, `msg` its `str()`.
    Py { ty: String, msg: String },
    /// An exception `spool_records` does not catch (`OverflowError`, `RecursionError`,
    /// `zlib.error`, ...): Python answers HTTP 500.
    Unhandled(String),
}

impl ScanFail {
    pub fn parse(msg: impl Into<String>) -> Self {
        ScanFail::Parse(ScanParseError(msg.into()))
    }

    pub fn py(ty: &str, msg: impl Into<String>) -> Self {
        ScanFail::Py {
            ty: ty.to_string(),
            msg: msg.into(),
        }
    }

    /// What `scanning.spool_records` makes of the exception: `Ok` = the
    /// `ScanParseError` it raises (message shown to the admin), `Err` = an unhandled
    /// exception (HTTP 500) described by its text.
    pub fn as_spool_error(&self, scanner: &str) -> Result<ScanParseError, String> {
        match self {
            ScanFail::Parse(e) => Ok(e.clone()),
            ScanFail::Py { ty, msg } => {
                let m: String = msg.chars().take(200).collect();
                Ok(ScanParseError(format!(
                    "could not parse the file as {scanner} results ({ty}: {m})"
                )))
            }
            ScanFail::Unhandled(s) => Err(s.clone()),
        }
    }
}

impl From<ScanParseError> for ScanFail {
    fn from(e: ScanParseError) -> Self {
        ScanFail::Parse(e)
    }
}

/// How a scanner names the host a finding is on. Any field may be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRef {
    pub host_id: String,
    pub hostname: String,
    pub fqdn: String,
    pub ip: String,
}

impl HostRef {
    /// `HostRef.key()`: (host_id, hostname.lower(), fqdn.lower(), ip).
    pub fn key(&self) -> (String, String, String, String) {
        (
            self.host_id.clone(),
            self.hostname.to_lowercase(),
            self.fqdn.to_lowercase(),
            self.ip.clone(),
        )
    }

    /// `dataclasses.asdict` order.
    pub fn to_json(&self) -> Value {
        json!({"host_id": self.host_id, "hostname": self.hostname, "fqdn": self.fqdn, "ip": self.ip})
    }
}

/// One normalised (host, vulnerability, package) observation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanRecord {
    pub host: HostRef,
    pub cve_id: String,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    /// Free text as the scanner said it; normalised later.
    pub severity: String,
    pub cvss: Option<f64>,
    pub summary: Option<String>,
    pub references: Vec<String>,
}

impl ScanRecord {
    /// `asdict(rec)` with Python's key order (the JSONL spool line, before dumping).
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("host".into(), self.host.to_json());
        m.insert("cve_id".into(), json!(self.cve_id));
        m.insert("package".into(), json!(self.package));
        m.insert("installed_version".into(), json!(self.installed_version));
        m.insert("fixed_version".into(), json!(self.fixed_version));
        m.insert("severity".into(), json!(self.severity));
        m.insert(
            "cvss".into(),
            self.cvss.map_or(Value::Null, |c| json!(c)),
        );
        m.insert("summary".into(), json!(self.summary));
        m.insert("references".into(), json!(self.references));
        Value::Object(m)
    }
}

/// `AXES`: (axis, label, togglable, why-not if not togglable), in catalog order.
pub const AXES: [(&str, &str, bool, &str); 8] = [
    ("idp", "Identity providers", true, ""),
    ("executors", "Automation executors", true, ""),
    ("triggers", "Trigger sources", true, ""),
    ("brokers", "Session brokers", true, ""),
    ("command_filters", "Command-filter matchers", true, ""),
    ("scanners", "Vulnerability scanners", true, ""),
    (
        "credentials",
        "Credential kinds",
        false,
        "Disabling a credential kind would orphan every stored credential of that kind.",
    ),
    (
        "kms",
        "Key providers",
        false,
        "The key provider unwraps the vault key \u{2014} disabling it makes every stored credential unreadable.",
    ),
];

/// `AXES.get(axis, (axis, True, ""))` -> (label, togglable, locked_reason).
pub fn axis_info(axis: &str) -> (String, bool, String) {
    AXES.iter()
        .find(|a| a.0 == axis)
        .map(|a| (a.1.to_string(), a.2, a.3.to_string()))
        .unwrap_or_else(|| (axis.to_string(), true, String::new()))
}

/// What `describe_plugins` reads off a discovered plugin instance.
#[derive(Debug, Clone)]
pub struct PluginMeta {
    /// The plugin's `name` attribute (registry key).
    pub name: &'static str,
    /// `type(instance).__module__`.
    pub module: &'static str,
    /// `type(instance).__name__`.
    pub class: &'static str,
    /// The class docstring exactly as written (`inspect.getdoc` input).
    pub doc: &'static str,
}

/// `_summary`: first non-empty line of the (cleaned) class docstring, stripped.
pub fn summary_of_doc(doc: &str) -> String {
    for line in doc.lines() {
        let t = py_strip(line);
        if !t.is_empty() {
            return t.to_string();
        }
    }
    String::new()
}

/// `describe_plugins(axis, registry, service)`: one JSON object per plugin, sorted by
/// name, with the exact key order of the Python dicts.
pub fn describe_plugins(axis: &str, registry: &[PluginMeta], service: &str) -> Vec<Value> {
    let (label, togglable, locked_reason) = axis_info(axis);
    let mut items: Vec<&PluginMeta> = registry.iter().collect();
    items.sort_by(|a, b| a.name.cmp(b.name));
    items
        .into_iter()
        .map(|p| {
            json!({
                "axis": axis,
                "axis_label": label,
                "name": p.name,
                "service": service,
                "module": p.module,
                "class": p.class,
                "summary": summary_of_doc(p.doc),
                "togglable": togglable,
                "locked_reason": locked_reason,
            })
        })
        .collect()
}

/// Whitespace-split helper re-exported for the scanner modules (kept here so every
/// scanner file imports the same Python-semantics helpers).
pub fn words(s: &str) -> Vec<&str> {
    split_ws(s)
}
