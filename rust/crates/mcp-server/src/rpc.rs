//! MCP protocol + tool registry: port of core/services/mcp-server/app/rpc.py.
//!
//! Every tool is a thin wrapper over a SeyalRun REST endpoint. The agent's PAT is
//! forwarded to the api-gateway on every call, so this layer authorizes NOTHING itself
//! (scope, role, authorization and audit are the gateway's). The one thing decided here
//! is the admin's MCP switches (`GET /api/v1/mcp/policy`, read with the caller's own PAT,
//! cached POLICY_CACHE_SECONDS): disabled -> every request refused with -32003;
//! read-only -> tools that change things are neither listed nor callable.
//!
//! Where Python would raise (a malformed request shape) the functions return `Internal`,
//! which the HTTP layer answers with 500, as uvicorn does.

use crate::pyfmt::{dumps, py_str};
use serde_json::{json, Map, Value};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const MCP_TOOL_HEADER: &str = "X-MCP-Tool";
const POLICY_CACHE_SECONDS: f64 = 5.0;

// JSON-RPC server-defined error codes (-32000..-32099).
pub const ERR_AUTH: i64 = -32001;
const ERR_RESOURCE: i64 = -32002;
const ERR_POLICY: i64 = -32003;

const DISABLED_MESSAGE: &str = "MCP connections are turned off by a SeyalRun administrator. \
Personal access tokens still work for the REST API.";
const NO_TOKEN: &str = "no API token \u{2014} send Authorization: Bearer sr_...";

/// A situation where Python raises an unhandled exception: the caller answers 500.
#[derive(Debug)]
pub struct Internal;
type R<T> = Result<T, Internal>;

pub struct Tool {
    pub name: &'static str,
    /// The scope the gateway requires (shown in the description; checked against the agent catalog in tests).
    #[allow(dead_code)]
    pub scope: Option<&'static str>,
    pub method: &'static str,
    pub path: &'static str,
    write: bool,
    query: Vec<&'static str>,
    rename: Vec<(&'static str, &'static str)>,
    clamp: Vec<(&'static str, i64, i64, i64)>,
    also: Vec<(&'static str, &'static str)>,
    schema: Value,
    pub description: String,
}

#[allow(clippy::too_many_arguments)]
fn tool(
    name: &'static str,
    scope: Option<&'static str>,
    method: &'static str,
    path: &'static str,
    description: &str,
    properties: Option<Value>,
    required: &[&str],
    query: &[&'static str],
    rename: &[(&'static str, &'static str)],
    clamp: &[(&'static str, i64, i64, i64)],
    also: &[(&'static str, &'static str)],
) -> Tool {
    let tail = match scope {
        None => "always available".to_string(),
        Some(s) => format!("requires scope: {s}"),
    };
    Tool {
        name,
        scope,
        method,
        path,
        // Anything that is not a GET changes something.
        write: method != "GET",
        query: query.to_vec(),
        rename: rename.to_vec(),
        clamp: clamp.to_vec(),
        also: also.to_vec(),
        schema: json!({
            "type": "object",
            "properties": properties.unwrap_or_else(|| json!({})),
            "required": required,
        }),
        description: format!("{description}  ({tail})"),
    }
}

pub struct Resource {
    pub uri: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// The agent scope that backs the gateway route (enforced there; checked in tests).
    #[allow(dead_code)]
    pub scope: &'static str,
    pub path: &'static str,
}

pub const RESOURCES: [Resource; 5] = [
    Resource {
        uri: "seyalrun://inventory/hosts",
        name: "Hosts",
        description: "All hosts SeyalRun can broker sessions to.",
        scope: "inventory:read",
        path: "/api/v1/hosts",
    },
    Resource {
        uri: "seyalrun://inventory/zones",
        name: "Zones",
        description: "Network zones and gateway topology.",
        scope: "inventory:read",
        path: "/api/v1/zones",
    },
    Resource {
        uri: "seyalrun://automation/templates",
        name: "Automation templates",
        description: "Available automation job-templates.",
        scope: "automation:read",
        path: "/api/v1/job-templates",
    },
    Resource {
        uri: "seyalrun://audit/recent",
        name: "Recent audit log",
        description: "The tamper-evident audit log (most recent entries).",
        scope: "audit:read",
        path: "/api/v1/audit/logs",
    },
    Resource {
        uri: "seyalrun://metrics/dashboard",
        name: "Metrics",
        description: "Platform metrics dashboard.",
        scope: "metrics:read",
        path: "/api/v1/metrics/dashboard",
    },
];

pub fn tools() -> Vec<Tool> {
    vec![
        tool(
            "whoami",
            None,
            "GET",
            "/api/v1/auth/session",
            "Who am I: this token's identity, role, and the exact scopes it holds. Call \
this first to learn which other tools you are allowed to use \u{2014} each tool \
lists the scope it needs.",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_hosts",
            Some("inventory:read"),
            "GET",
            "/api/v1/hosts",
            "List the hosts SeyalRun can broker sessions to.",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "get_host",
            Some("inventory:read"),
            "GET",
            "/api/v1/hosts/{host_id}",
            "Get one host by id.",
            Some(json!({"host_id": {"type": "string"}})),
            &["host_id"],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_zones",
            Some("inventory:read"),
            "GET",
            "/api/v1/zones",
            "List network zones (gateway / ProxyJump topology).",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "create_host",
            Some("inventory:write"),
            "POST",
            "/api/v1/hosts",
            "Register a new host. Requires at least one asset group.",
            Some(json!({
                "name": {"type": "string"}, "ip": {"type": "string"},
                "port": {"type": "integer", "default": 22},
                "group_ids": {"type": "array", "items": {"type": "string"}},
                "zone_id": {"type": "string"}})),
            &["name", "ip", "group_ids"],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_automation_templates",
            Some("automation:read"),
            "GET",
            "/api/v1/job-templates",
            "List automation job-templates (Ansible playbooks / scripts).",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_job_runs",
            Some("automation:read"),
            "GET",
            "/api/v1/job-runs",
            "List recent automation job runs and their status.",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "run_automation",
            Some("automation:run"),
            "POST",
            "/api/v1/job-templates/{template_id}/run",
            "Run an enabled automation job-template against hosts. An admin can limit which \
templates agents may run (MCP settings); params are filtered against the \
template's own allowlist server-side, and runs that need approval wait for it.",
            Some(json!({
                "template_id": {"type": "string"},
                "host_ids": {"type": "array", "items": {"type": "string"}},
                "extra_vars": {"type": "object"}})),
            &["template_id"],
            &[],
            &[("host_ids", "target_host_ids"), ("extra_vars", "params")],
            &[],
            &[],
        ),
        tool(
            "query_audit",
            Some("audit:read"),
            "GET",
            "/api/v1/audit/logs",
            "Query the tamper-evident audit log (who did what, when).",
            Some(json!({"limit": {"type": "integer", "default": 50}})),
            &[],
            &["limit"],
            &[],
            &[],
            &[],
        ),
        tool(
            "get_metrics",
            Some("metrics:read"),
            "GET",
            "/api/v1/metrics/dashboard",
            "Platform metrics dashboard (sessions, jobs, host health).",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_sessions",
            Some("sessions:read"),
            "GET",
            "/api/v1/recordings",
            "List recorded SSH sessions.",
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
        ),
        tool(
            "list_notifications",
            Some("notifications:read"),
            "GET",
            "/api/v1/notifications",
            "List notifications / alerts.",
            Some(json!({"limit": {"type": "integer", "default": 50}})),
            &[],
            &["limit"],
            &[],
            &[],
            &[],
        ),
        tool(
            "ack_notification",
            Some("notifications:ack"),
            "POST",
            "/api/v1/notifications/{notification_id}/read",
            "Acknowledge a notification.",
            Some(json!({"notification_id": {"type": "string"}})),
            &["notification_id"],
            &[],
            &[],
            &[],
            &[],
        ),
        // posture (3.0)
        tool(
            "get_posture_summary",
            Some("posture:read"),
            "GET",
            "/api/v1/posture/summary",
            "Security posture at a glance: hosts reporting, reboots and security updates \
pending, active vulnerability-feed version and age, plus open findings by \
severity, known-exploited (KEV) count and hosts affected. Only hosts the \
token's owner may see are counted.",
            None,
            &[],
            &[],
            &[],
            &[],
            &[("findings", "/api/v1/posture/findings/summary")],
        ),
        tool(
            "list_findings",
            Some("posture:read"),
            "GET",
            "/api/v1/posture/findings",
            "List vulnerability findings (CVE, package, installed/fixed version, severity, \
CVSS, EPSS, KEV, risk score, status). Filter by host, severity, KEV or status; \
at most 100 per call.",
            Some(json!({
                "host": {"type": "string", "description": "host id"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "unknown"]},
                "kev": {"type": "boolean", "description": "only known-exploited (CISA KEV) findings"},
                "status": {"type": "string", "enum": ["open", "fixed", "accepted"]},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 100}})),
            &[],
            &["host", "severity", "kev", "status", "limit"],
            &[("host", "host_id")],
            &[("limit", 1, 100, 50)],
            &[],
        ),
        // Read-only on purpose: creating and approving a rollout stay with people.
        tool(
            "list_patch_rollouts",
            Some("posture:read"),
            "GET",
            "/api/v1/posture/patches",
            "List patch rollouts: status, why one is waiting or halted, waves, host counts, \
who requested and approved it.",
            Some(json!({
                "status": {"type": "string", "enum": ["pending_approval", "rejected", "approved", "running",
                                                       "paused", "halted", "completed", "cancelled"]},
                "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 100}})),
            &[],
            &["status", "limit"],
            &[],
            &[("limit", 1, 100, 20)],
            &[],
        ),
        tool(
            "get_patch_rollout",
            Some("posture:read"),
            "GET",
            "/api/v1/posture/patches/{rollout_id}",
            "One patch rollout: per-host status, step, package changes, pre/post checks, \
errors, and the event history.",
            Some(json!({"rollout_id": {"type": "string"}})),
            &["rollout_id"],
            &[],
            &[],
            &[],
            &[],
        ),
    ]
}

// ---- Python semantics helpers ---------------------------------------------

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => crate::pyfmt::num_f64(n) != 0.0,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `(x or {}).get(...)` shape: a falsy value is an empty dict, a truthy non-dict raises.
fn dict_or_empty(v: Option<&Value>) -> R<Map<String, Value>> {
    match v {
        None => Ok(Map::new()),
        Some(x) if !truthy(x) => Ok(Map::new()),
        Some(Value::Object(m)) => Ok(m.clone()),
        Some(_) => Err(Internal),
    }
}

/// Python's `dict.get(key)` with a JSON value as the key: unhashable raises.
fn str_key(v: Option<&Value>) -> R<Option<&str>> {
    match v {
        Some(Value::Array(_)) | Some(Value::Object(_)) => Err(Internal),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        _ => Ok(None),
    }
}

fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `int(val)` for what `_clamp` can meet. `Ok(None)` = TypeError/ValueError (caught,
/// default used); `Err` = an uncaught exception (OverflowError on infinity).
/// First code point of each run of ten Unicode decimal digits (Nd), from Python's unicodedata
/// (rust/crates/sr-elevation/src/unidigits.rs): `int()` accepts all of them.
const DECIMAL_ZEROS: &[u32] = &[
    0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66,
    0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
    0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650,
    0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x16a60, 0x16ac0, 0x16b50,
    0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e950, 0x1fbf0,
];

fn decimal_digit(c: char) -> Option<u32> {
    let cp = c as u32;
    let i = DECIMAL_ZEROS.partition_point(|&z| z <= cp);
    (i > 0 && cp - DECIMAL_ZEROS[i - 1] <= 9).then(|| cp - DECIMAL_ZEROS[i - 1])
}

fn py_int(v: &Value) -> R<Option<i128>> {
    match v {
        Value::Bool(b) => Ok(Some(*b as i128)),
        Value::Number(n) => {
            let lit = n.to_string();
            if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                return Ok(Some(lit.parse::<i128>().unwrap_or(
                    if lit.starts_with('-') {
                        i128::MIN
                    } else {
                        i128::MAX
                    },
                )));
            }
            match Some(crate::pyfmt::num_f64(n)) {
                Some(f) if f.is_nan() => Ok(None),
                Some(f) if f.is_infinite() => Err(Internal),
                Some(f) => Ok(Some(f.trunc() as i128)),
                None => Ok(None),
            }
        }
        Value::String(s) => {
            let t: String = s.trim_matches(is_py_space).to_string();
            let (neg, digits) = match t.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, t.strip_prefix('+').unwrap_or(&t)),
            };
            let ok = !digits.is_empty()
                && !digits.starts_with('_')
                && !digits.ends_with('_')
                && !digits.contains("__");
            if !ok {
                return Ok(None);
            }
            let mut n: i128 = 0;
            for c in digits.chars().filter(|c| *c != '_') {
                let Some(d) = decimal_digit(c) else {
                    return Ok(None);
                };
                n = n.saturating_mul(10).saturating_add(d as i128);
            }
            Ok(Some(if neg { -n } else { n }))
        }
        _ => Ok(None),
    }
}

fn clamp(val: &Value, lo: i64, hi: i64, default: i64) -> R<i64> {
    Ok(match py_int(val)? {
        None => default,
        Some(n) => n.clamp(lo as i128, hi as i128) as i64,
    })
}

// ---- request building (pure, no network) -----------------------------------

pub struct Built {
    pub method: &'static str,
    pub path: String,
    pub params: Map<String, Value>,
    pub body: Map<String, Value>,
}

/// Substitute a `{placeholder}` in the path, route declared query args to params, everything
/// else to the body, renaming per the tool's map and clamping bounded query args.
pub fn build_request(tool: &Tool, args: &Map<String, Value>) -> R<Built> {
    let mut path = tool.path.to_string();
    let mut body = Map::new();
    let mut params = Map::new();
    let target_of = |k: &str| {
        tool.rename
            .iter()
            .find(|(a, _)| *a == k)
            .map_or(k.to_string(), |(_, b)| b.to_string())
    };
    for (key, val) in args {
        let placeholder = format!("{{{key}}}");
        let target = target_of(key);
        if path.contains(&placeholder) {
            path = path.replace(&placeholder, &py_str(val));
        } else if tool.query.contains(&key.as_str()) {
            if val.is_null() {
                continue;
            }
            let v = match tool.clamp.iter().find(|(c, ..)| c == key) {
                Some((_, lo, hi, d)) => json!(clamp(val, *lo, *hi, *d)?),
                None => val.clone(),
            };
            // httpx would send True as "True"; FastAPI's bool parser wants true/false.
            let v = match v {
                Value::Bool(b) => Value::String(if b { "true" } else { "false" }.into()),
                other => other,
            };
            params.insert(target, v);
        } else {
            body.insert(target, val.clone());
        }
    }
    for (key, _lo, _hi, default) in &tool.clamp {
        let t = target_of(key);
        params.entry(t).or_insert_with(|| json!(default));
    }
    Ok(Built {
        method: tool.method,
        path,
        params,
        body,
    })
}

/// httpx's string form of a query value (`primitive_value_to_str`).
fn param_str(v: &Value) -> String {
    match v {
        Value::Bool(true) => "true".into(),
        Value::Bool(false) => "false".into(),
        Value::Null => String::new(),
        other => py_str(other),
    }
}

/// `urllib.parse.quote_plus` (what httpx's query encoding uses).
fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query_string(params: &Map<String, Value>) -> String {
    let mut pairs: Vec<String> = Vec::new();
    for (k, v) in params {
        let items: Vec<String> = match v {
            Value::Array(a) => a.iter().map(param_str).collect(),
            other => vec![param_str(other)],
        };
        for i in items {
            pairs.push(format!("{}={}", quote_plus(k), quote_plus(&i)));
        }
    }
    pairs.join("&")
}

/// The request path the way httpx writes it: control characters are refused (InvalidURL),
/// `#fragment` and `?query` of the value are dropped (the query comes from the params), space,
/// quotes, angle brackets, backtick, braces and non-ASCII are percent-encoded, and `.`/`..`
/// segments are resolved. Two hardenings over httpx: a backslash is encoded (URL parsers
/// differ on treating it as a slash) and a percent-encoded dot segment is kept literal, so
/// no value can make the target climb out of its directory.
pub fn request_path(path: &str) -> R<String> {
    if path.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return Err(Internal);
    }
    let path = path.split('#').next().unwrap_or("");
    let path = path.split('?').next().unwrap_or("");
    let mut enc = String::new();
    for c in path.chars() {
        match c {
            ' ' | '"' | '<' | '>' | '`' | '{' | '}' | '\\' => {
                enc.push_str(&format!("%{:02X}", c as u32))
            }
            c if !c.is_ascii() => {
                let mut b = [0u8; 4];
                for x in c.encode_utf8(&mut b).bytes() {
                    enc.push_str(&format!("%{x:02X}"));
                }
            }
            c => enc.push(c),
        }
    }
    // httpx.normalize_path
    let normalized = if enc.contains('.') {
        let mut out: Vec<&str> = Vec::new();
        for comp in enc.split('/') {
            match comp {
                "." => {}
                ".." => {
                    if !out.is_empty() && out != [""] {
                        out.pop();
                    }
                }
                c => out.push(c),
            }
        }
        out.join("/")
    } else {
        enc
    };
    let hardened: Vec<String> = normalized
        .split('/')
        .map(|seg| {
            let l = seg.to_ascii_lowercase();
            if matches!(l.as_str(), "%2e" | "%2e%2e" | ".%2e" | "%2e.") {
                seg.replace('%', "%25")
            } else {
                seg.to_string()
            }
        })
        .collect();
    let p = hardened.join("/");
    Ok(if p.is_empty() { "/".into() } else { p })
}

// ---- gateway client ----------------------------------------------------------

pub struct Gateway {
    base: String,
    client: reqwest::Client,
}

pub struct GwResponse {
    pub status: u16,
    pub bytes: Vec<u8>,
    /// `charset=` of the Content-Type, lower-cased.
    pub charset: Option<String>,
}

fn charset_of(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("charset"))
            .then(|| v.trim().trim_matches('"').to_ascii_lowercase())
    })
}

impl GwResponse {
    /// `httpx.Response.text`: the declared charset when it is one we know, else UTF-8; bad bytes
    /// become U+FFFD. (utf-8, ascii and latin-1 are decoded; any other declared charset reads as UTF-8.)
    pub fn text(&self) -> String {
        match self.charset.as_deref() {
            Some("latin-1" | "latin1" | "iso-8859-1" | "iso8859-1" | "l1" | "iso_8859_1") => {
                self.bytes.iter().map(|b| *b as char).collect()
            }
            Some("ascii" | "us-ascii") => self
                .bytes
                .iter()
                .map(|b| if b.is_ascii() { *b as char } else { '\u{fffd}' })
                .collect(),
            _ => String::from_utf8_lossy(&self.bytes).into_owned(),
        }
    }
    fn json_or_text(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or_else(|_| Value::String(self.text()))
    }
}

/// What can go wrong talking to the gateway.
pub enum GwError {
    /// A transport failure: surfaced to the agent as "gateway unreachable: ...".
    Unreachable(String),
    /// Python raises something that is not an `httpx.HTTPError`: 500.
    Internal,
}

fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

impl Gateway {
    pub fn new(base: &str) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(30))
            .user_agent("seyalrun-mcp-server")
            .no_proxy()
            .build()
            .unwrap_or_else(|e| {
                // Never fall back to a default client: it would follow redirects.
                eprintln!("cannot build the HTTP client: {e}");
                std::process::exit(1)
            });
        Self {
            base: base.trim_end_matches('/').to_string(),
            client,
        }
    }

    /// `Authorization: Bearer <pat>`. httpx encodes header text as ASCII (anything else raises
    /// UnicodeEncodeError = not an HTTPError); h11 refuses control characters (a transport error).
    fn auth(pat: &str) -> Result<reqwest::header::HeaderValue, GwError> {
        let v = format!("Bearer {pat}");
        if !v.is_ascii() {
            return Err(GwError::Internal);
        }
        reqwest::header::HeaderValue::from_str(&v)
            .map_err(|_| GwError::Unreachable("Illegal header value".into()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        method: &str,
        path: &str,
        params: &Map<String, Value>,
        pat: &str,
        tool_tag: Option<&str>,
        body: Option<String>,
        timeout: Duration,
    ) -> Result<GwResponse, GwError> {
        let mut url = format!(
            "{}{}",
            self.base,
            request_path(path).map_err(|_| GwError::Internal)?
        );
        let q = query_string(params);
        if !q.is_empty() {
            url.push('?');
            url.push_str(&q);
        }
        let m = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| GwError::Internal)?;
        let mut rb = self
            .client
            .request(m, &url)
            .timeout(timeout)
            .header(reqwest::header::AUTHORIZATION, Self::auth(pat)?)
            .header(reqwest::header::ACCEPT, "*/*");
        if let Some(t) = tool_tag {
            rb = rb.header(MCP_TOOL_HEADER, t);
        }
        if let Some(b) = body {
            rb = rb
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(b);
        }
        let resp = rb.send().await.map_err(unreachable)?;
        let status = resp.status().as_u16();
        let charset = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(charset_of);
        let bytes = resp.bytes().await.map_err(unreachable)?.to_vec();
        Ok(GwResponse {
            status,
            bytes,
            charset,
        })
    }
}

fn unreachable(e: reqwest::Error) -> GwError {
    // The innermost cause, without the URL.
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(&e);
    while let Some(s) = src {
        msg = s.to_string();
        src = s.source();
    }
    GwError::Unreachable(msg)
}

// ---- the service -------------------------------------------------------------

struct PolicyCache {
    policy: Option<Value>,
    at: Option<Instant>,
}

pub struct Rpc {
    gw: Gateway,
    tools: Vec<Tool>,
    policy: Mutex<PolicyCache>,
}

fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

impl Rpc {
    pub fn new(gateway_url: &str) -> Self {
        Self {
            gw: Gateway::new(gateway_url),
            tools: tools(),
            policy: Mutex::new(PolicyCache {
                policy: None,
                at: None,
            }),
        }
    }

    pub fn tool_count(&self) -> usize {
        self.tools.len()
    }

    /// GET the gateway's MCP policy with the caller's PAT; None on any failure.
    async fn fetch_policy(&self, pat: &str) -> Option<Value> {
        let r = self
            .gw
            .send(
                "GET",
                "/api/v1/mcp/policy",
                &Map::new(),
                pat,
                None,
                None,
                Duration::from_secs(3),
            )
            .await
            .ok()?;
        if r.status != 200 {
            return None;
        }
        let v: Value = serde_json::from_slice(&r.bytes).ok()?;
        Some(sr_mcpsettings::public_policy(&v))
    }

    /// Current switches: cached a few seconds; a failed read keeps the last known value; with
    /// none yet, the defaults (= behaviour before the switches existed).
    async fn get_policy(&self, pat: Option<&str>) -> Value {
        let pat = pat.filter(|p| !p.is_empty());
        let fetch = {
            let mut g = self.policy.lock().unwrap_or_else(|e| e.into_inner());
            let stale =
                g.at.is_none_or(|t| t.elapsed().as_secs_f64() >= POLICY_CACHE_SECONDS);
            if stale && pat.is_some() {
                g.at = Some(Instant::now()); // before the await, so concurrent calls don't stampede
                true
            } else {
                false
            }
        };
        if let (true, Some(p)) = (fetch, pat) {
            if let Some(v) = self.fetch_policy(p).await {
                self.policy.lock().unwrap_or_else(|e| e.into_inner()).policy = Some(v);
            }
        }
        let g = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        g.policy
            .clone()
            .unwrap_or_else(|| sr_mcpsettings::public_policy(&json!({})))
    }

    #[cfg(test)]
    pub fn reset_policy_cache(&self) {
        let mut g = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        g.policy = None;
        g.at = None;
    }

    fn module_of(t: &Tool) -> Option<&'static str> {
        sr_modules::module_for(t.path.strip_prefix("/api/v1/").unwrap_or(t.path))
    }

    /// Tools the switches leave visible. The policy document the gateway serves carries no
    /// `disabled_modules` (public_policy drops it), so as in Python the module filter only
    /// bites if a policy ever carries that key.
    pub fn visible_tools(&self, policy: &Value) -> Vec<&Tool> {
        let off: Vec<&str> = match policy.get("disabled_modules") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let allow_write = policy.get("allow_write_tools").is_none_or(truthy);
        self.tools
            .iter()
            .filter(|t| {
                (allow_write || !t.write) && !Self::module_of(t).is_some_and(|m| off.contains(&m))
            })
            .collect()
    }

    fn public_tool(t: &Tool) -> Value {
        json!({"name": t.name, "description": t.description, "inputSchema": t.schema})
    }

    fn public_resource(r: &Resource) -> Value {
        json!({"uri": r.uri, "name": r.name, "description": r.description, "mimeType": "application/json"})
    }

    async fn read_resource(&self, res: &Resource, pat: Option<&str>) -> R<Result<Value, String>> {
        let Some(pat) = pat.filter(|p| !p.is_empty()) else {
            return Ok(Err(NO_TOKEN.into()));
        };
        match self
            .gw
            .send(
                "GET",
                res.path,
                &Map::new(),
                pat,
                Some("read_resource"),
                None,
                Duration::from_secs(30),
            )
            .await
        {
            Err(GwError::Unreachable(m)) => Ok(Err(format!("gateway unreachable: {m}"))),
            Err(GwError::Internal) => Err(Internal),
            Ok(r) if r.status >= 400 => Ok(Err(format!(
                "gateway {}: {}",
                r.status,
                first_chars(&r.text(), 200)
            ))),
            Ok(r) => Ok(Ok(json!({"contents": [
                {"uri": res.uri, "mimeType": "application/json", "text": r.text()}]}))),
        }
    }

    async fn call_tool(
        &self,
        tool: &Tool,
        args: &Map<String, Value>,
        pat: Option<&str>,
    ) -> R<Value> {
        let Some(pat) = pat.filter(|p| !p.is_empty()) else {
            return Ok(text_result(NO_TOKEN.into(), true));
        };
        let b = build_request(tool, args)?;
        let body = if b.method != "GET" {
            Some(dumps(&Value::Object(b.body.clone()), false, false, false).map_err(|_| Internal)?)
        } else {
            None
        };
        let t30 = Duration::from_secs(30);
        // Only the primary request carries X-MCP-Tool: one tool call = one MCP rate-limit hit
        // and one audit row, even for a composite read.
        let first = match self
            .gw
            .send(
                b.method,
                &b.path,
                &b.params,
                pat,
                Some(tool.name),
                body,
                t30,
            )
            .await
        {
            Ok(r) => r,
            Err(GwError::Unreachable(m)) => {
                return Ok(text_result(format!("gateway unreachable: {m}"), true))
            }
            Err(GwError::Internal) => return Err(Internal),
        };
        let mut extra: Vec<(&str, GwResponse)> = Vec::new();
        if !tool.also.is_empty() && first.status < 400 {
            for (key, p) in &tool.also {
                match self
                    .gw
                    .send("GET", p, &Map::new(), pat, None, None, t30)
                    .await
                {
                    Ok(r) => extra.push((key, r)),
                    Err(GwError::Unreachable(m)) => {
                        return Ok(text_result(format!("gateway unreachable: {m}"), true))
                    }
                    Err(GwError::Internal) => return Err(Internal),
                }
            }
        }
        if tool.also.is_empty() || first.status >= 400 {
            return Ok(text_result(first.text(), first.status >= 400));
        }
        // A composite read: {"<first path's last segment>": ..., "<key>": ...}. Any failed
        // part makes the whole call an error (the parts that worked are kept).
        let first_key = tool
            .path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        let mut out = Map::new();
        out.insert(first_key.to_string(), first.json_or_text());
        let mut failed = false;
        for (key, r) in extra {
            if r.status >= 400 {
                failed = true;
                out.insert(
                    key.to_string(),
                    json!({"error": format!("gateway {}", r.status), "detail": first_chars(&r.text(), 300)}),
                );
            } else {
                out.insert(key.to_string(), r.json_or_text());
            }
        }
        let text = dumps(&Value::Object(out), true, true, true).map_err(|_| Internal)?;
        Ok(text_result(text, failed))
    }

    /// One JSON-RPC message -> response, or None for a notification.
    pub async fn handle(&self, msg: &Value, pat: Option<&str>) -> R<Option<Value>> {
        let Value::Object(msg) = msg else {
            return Err(Internal);
        };
        let method_v = msg.get("method");
        let method = method_v.and_then(Value::as_str);
        let null = Value::Null;
        let id = msg.get("id").unwrap_or(&null);
        if matches!(
            method,
            Some("notifications/initialized" | "notifications/cancelled")
        ) {
            return Ok(None);
        }
        let policy = self.get_policy(pat).await;
        if !policy.get("enabled").is_none_or(truthy) {
            // Every request, initialize included: the agent learns why at once.
            return Ok(Some(error(id, ERR_POLICY, DISABLED_MESSAGE)));
        }
        match method {
            Some("initialize") => Ok(Some(result(
                id,
                json!({"protocolVersion": PROTOCOL_VERSION,
                       "capabilities": {"tools": {}, "resources": {}},
                       "serverInfo": {"name": "seyalrun", "version": "3.0"}}),
            ))),
            Some("ping") => Ok(Some(result(id, json!({})))),
            Some("tools/list") => {
                let list: Vec<Value> = self
                    .visible_tools(&policy)
                    .into_iter()
                    .map(Self::public_tool)
                    .collect();
                Ok(Some(result(id, json!({ "tools": list }))))
            }
            Some("resources/list") => {
                let list: Vec<Value> = RESOURCES.iter().map(Self::public_resource).collect();
                Ok(Some(result(id, json!({ "resources": list }))))
            }
            Some("resources/read") => {
                let params = dict_or_empty(msg.get("params"))?;
                let uri = params.get("uri");
                let res = str_key(uri)?.and_then(|u| RESOURCES.iter().find(|r| r.uri == u));
                let Some(res) = res else {
                    let shown = uri.map_or("None".to_string(), py_str);
                    return Ok(Some(error(
                        id,
                        -32602,
                        &format!("unknown resource: {shown}"),
                    )));
                };
                Ok(Some(match self.read_resource(res, pat).await? {
                    Ok(v) => result(id, v),
                    Err(m) => error(id, ERR_RESOURCE, &m),
                }))
            }
            Some("tools/call") => {
                let params = dict_or_empty(msg.get("params"))?;
                let name = params.get("name");
                let tool = str_key(name)?.and_then(|n| self.tools.iter().find(|t| t.name == n));
                let Some(tool) = tool else {
                    let shown = name.map_or("None".to_string(), py_str);
                    return Ok(Some(error(id, -32602, &format!("unknown tool: {shown}"))));
                };
                if tool.write && !policy.get("allow_write_tools").is_none_or(truthy) {
                    return Ok(Some(error(
                        id,
                        ERR_POLICY,
                        &format!(
                            "MCP is read-only: a SeyalRun administrator has turned off tools \
that change things, so {} is not available.",
                            tool.name
                        ),
                    )));
                }
                let args = dict_or_empty(params.get("arguments"))?;
                Ok(Some(result(id, self.call_tool(tool, &args, pat).await?)))
            }
            _ => {
                let shown = method_v.map_or("None".to_string(), py_str);
                Ok(Some(error(
                    id,
                    -32601,
                    &format!("method not found: {shown}"),
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::{Request, State},
        http::StatusCode,
        routing::any,
        Router,
    };
    use std::sync::Arc;

    type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>, String)>>>;
    type Routes = Arc<Mutex<std::collections::HashMap<String, (u16, String)>>>;

    /// A gateway stand-in: records every request, answers from a route table.
    async fn mock() -> (String, Seen, Routes) {
        let seen: Seen = Arc::default();
        let routes: Routes = Arc::default();
        routes.lock().unwrap().insert(
            "/api/v1/mcp/policy".into(),
            (
                200,
                r#"{"enabled":true,"allow_write_tools":true,"calls_per_minute":60}"#.into(),
            ),
        );
        async fn h(
            State((seen, routes)): State<(Seen, Routes)>,
            req: Request,
        ) -> (StatusCode, String) {
            let path = req.uri().path().to_string();
            let q = req.uri().query().unwrap_or("").to_string();
            let hs: Vec<(String, String)> = req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_string()))
                .collect();
            let method = req.method().to_string();
            let body = axum::body::to_bytes(req.into_body(), 1 << 20)
                .await
                .unwrap();
            seen.lock().unwrap().push((
                format!("{method} {path}?{q}"),
                String::from_utf8_lossy(&body).into_owned(),
                hs,
                path.clone(),
            ));
            let (st, b) = routes
                .lock()
                .unwrap()
                .get(&path)
                .cloned()
                .unwrap_or((200, "{}".into()));
            (StatusCode::from_u16(st).unwrap(), b)
        }
        let app = Router::new()
            .fallback(any(h))
            .with_state((seen.clone(), routes.clone()));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), seen, routes)
    }

    fn call_msg(name: &str, args: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    }

    #[allow(clippy::type_complexity)]
    fn tool_reqs(seen: &Seen) -> Vec<(String, String, Vec<(String, String)>)> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|r| r.3 != "/api/v1/mcp/policy")
            .map(|r| (r.0.clone(), r.1.clone(), r.2.clone()))
            .collect()
    }

    fn hdr<'a>(h: &'a [(String, String)], k: &str) -> Option<&'a str> {
        h.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn seventeen_tools_all_inside_the_agent_catalog() {
        let ts = tools();
        assert_eq!(ts.len(), 17);
        let names: std::collections::HashSet<_> = ts.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 17);
        for t in &ts {
            if let Some(s) = t.scope {
                assert!(
                    sr_apiscopes::AGENT_GRANTABLE.contains(&s),
                    "tool {} needs {s}, which is not agent-grantable",
                    t.name
                );
            }
        }
        assert!(ts.iter().all(|t| !(t.path.contains("posture") && t.write)));
        let w = ts.iter().find(|t| t.name == "whoami").unwrap();
        assert!(
            w.scope.is_none()
                && w.path == "/api/v1/auth/session"
                && w.description.contains("always available")
        );
    }

    #[test]
    fn module_switches_hide_the_tools_of_a_switched_off_module() {
        // The gateway's /mcp/policy carries `disabled_modules`, but public_policy (applied on read,
        // as in Python) drops it, so on the wire the filter never fires; the filter itself works.
        let rpc = Rpc::new("http://127.0.0.1:1");
        let names = |p: Value| -> Vec<&'static str> {
            rpc.visible_tools(&p).iter().map(|t| t.name).collect()
        };
        assert_eq!(names(json!({})).len(), 17);
        let patching = names(json!({"disabled_modules": ["patching"]}));
        assert!(
            !patching.contains(&"list_patch_rollouts") && !patching.contains(&"get_patch_rollout")
        );
        assert!(patching.contains(&"list_findings") && patching.len() == 15);
        let posture = names(json!({"disabled_modules": ["posture"]}));
        assert!(
            !posture.contains(&"list_findings")
                && posture.contains(&"get_posture_summary")
                && posture.len() == 16
        );
        // read-only and a switched-off module combine
        assert_eq!(
            names(json!({"allow_write_tools": false, "disabled_modules": ["posture"]})).len(),
            13
        );
        assert_eq!(
            sr_mcpsettings::public_policy(&json!({"disabled_modules": ["patching"]}))
                .get("disabled_modules"),
            None
        );
    }

    #[test]
    fn every_resource_is_backed_by_an_agent_grantable_read_scope() {
        for r in &RESOURCES {
            assert!(sr_apiscopes::AGENT_GRANTABLE.contains(&r.scope) && r.scope.ends_with(":read"));
            assert!(r.uri.starts_with("seyalrun://"));
        }
    }

    #[tokio::test]
    async fn protocol_basics() {
        let (url, _, _) = mock().await;
        let rpc = Rpc::new(&url);
        let r = rpc
            .handle(
                &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
                Some("sr_x"),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"]["serverInfo"]["name"], "seyalrun");
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        let r = rpc
            .handle(
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                None,
            )
            .await
            .unwrap();
        assert!(r.is_none());
        let r = rpc
            .handle(&json!({"id":2,"method":"bogus/method"}), Some("sr_x"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r["error"],
            json!({"code": -32601, "message": "method not found: bogus/method"})
        );
        // non-string method: the message shows Python's str()
        let r = rpc
            .handle(&json!({"id":2,"method":["a",1,null]}), Some("sr_x"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["error"]["message"], "method not found: ['a', 1, None]");
        let r = rpc
            .handle(&json!({"id":2}), Some("sr_x"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["error"]["message"], "method not found: None");
        // a message that is not an object is a server error (500 on the wire), never a success
        assert!(rpc.handle(&json!([1]), Some("sr_x")).await.is_err());
        assert!(rpc.handle(&json!("x"), Some("sr_x")).await.is_err());
        // tools/list: schema shape, every tool declares its scope
        let r = rpc
            .handle(&json!({"id":3,"method":"tools/list"}), Some("sr_x"))
            .await
            .unwrap()
            .unwrap();
        let ts = r["result"]["tools"].as_array().unwrap();
        assert_eq!(ts.len(), 17);
        for t in ts {
            assert_eq!(t["inputSchema"]["type"], "object");
            let d = t["description"].as_str().unwrap();
            assert!(d.contains("requires scope:") || d.contains("always available"));
        }
    }

    #[tokio::test]
    async fn resources_and_missing_token() {
        let (url, seen, _) = mock().await;
        let rpc = Rpc::new(&url);
        let r = rpc
            .handle(&json!({"id":9,"method":"resources/list"}), None)
            .await
            .unwrap()
            .unwrap();
        let res = r["result"]["resources"].as_array().unwrap();
        assert_eq!(res.len(), 5);
        assert!(res.iter().all(|x| x["mimeType"] == "application/json"));
        let r = rpc
            .handle(
                &json!({"id":10,"method":"resources/read","params":{"uri":"seyalrun://nope"}}),
                Some("sr_x"),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["error"]["code"], -32602);
        let r = rpc.handle(&json!({"id":11,"method":"resources/read","params":{"uri":"seyalrun://inventory/hosts"}}), None).await.unwrap().unwrap();
        assert_eq!(r["error"]["code"], -32002);
        assert!(r["error"]["message"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("token"));
        let r = rpc
            .handle(&call_msg("list_hosts", json!({})), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"]["isError"], true);
        // unhashable tool name or uri: Python's dict lookup raises
        assert!(rpc
            .handle(&call_msg("x", json!({})), Some("a"))
            .await
            .is_ok());
        assert!(rpc
            .handle(
                &json!({"id":1,"method":"tools/call","params":{"name":["a"]}}),
                Some("a")
            )
            .await
            .is_err());
        assert!(rpc
            .handle(
                &json!({"id":1,"method":"tools/call","params":[1]}),
                Some("a")
            )
            .await
            .is_err());
        assert!(tool_reqs(&seen).is_empty());
    }

    #[tokio::test]
    async fn tool_requests_on_the_wire() {
        let (url, seen, routes) = mock().await;
        let rpc = Rpc::new(&url);
        // posture summary: two GETs, one tag
        routes.lock().unwrap().insert(
            "/api/v1/posture/summary".into(),
            (200, r#"{"hosts_total":4}"#.into()),
        );
        routes.lock().unwrap().insert(
            "/api/v1/posture/findings/summary".into(),
            (200, r#"{"open_total":9}"#.into()),
        );
        let r = rpc
            .handle(&call_msg("get_posture_summary", json!({})), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"]["isError"], false);
        assert_eq!(
            r["result"]["content"][0]["text"],
            r#"{"summary": {"hosts_total": 4}, "findings": {"open_total": 9}}"#
        );
        let reqs = tool_reqs(&seen);
        assert_eq!(reqs.len(), 2);
        assert_eq!(hdr(&reqs[0].2, "x-mcp-tool"), Some("get_posture_summary"));
        assert_eq!(hdr(&reqs[1].2, "x-mcp-tool"), None);
        assert!(reqs
            .iter()
            .all(|r| hdr(&r.2, "authorization") == Some("Bearer sr_t")));
        seen.lock().unwrap().clear();

        // failed part keeps the rest, flags isError
        routes.lock().unwrap().insert(
            "/api/v1/posture/findings/summary".into(),
            (403, r#"{"detail":"forbidden"}"#.into()),
        );
        let r = rpc
            .handle(&call_msg("get_posture_summary", json!({})), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"]["isError"], true);
        let d: Value =
            serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(d["findings"]["error"], "gateway 403");
        // first call failing stops there
        routes.lock().unwrap().insert(
            "/api/v1/posture/summary".into(),
            (403, r#"{"detail":"scope"}"#.into()),
        );
        seen.lock().unwrap().clear();
        let r = rpc
            .handle(&call_msg("get_posture_summary", json!({})), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(tool_reqs(&seen).len(), 1);
        seen.lock().unwrap().clear();

        // list_findings: rename, clamp, bool
        let _ = rpc.handle(&call_msg("list_findings", json!({"host":"h-1","severity":"critical","kev":true,"status":"open","limit":500})), Some("sr_t")).await.unwrap();
        let reqs = tool_reqs(&seen);
        assert_eq!(reqs[0].0, "GET /api/v1/posture/findings?host_id=h-1&severity=critical&kev=true&status=open&limit=100");
        seen.lock().unwrap().clear();
        let _ = rpc
            .handle(&call_msg("list_findings", json!({})), Some("sr_t"))
            .await
            .unwrap();
        let _ = rpc
            .handle(
                &call_msg(
                    "list_findings",
                    json!({"limit":"lots","kev":false,"severity":null}),
                ),
                Some("sr_t"),
            )
            .await
            .unwrap();
        let reqs = tool_reqs(&seen);
        assert_eq!(reqs[0].0, "GET /api/v1/posture/findings?limit=50");
        assert_eq!(reqs[1].0, "GET /api/v1/posture/findings?limit=50&kev=false");
        seen.lock().unwrap().clear();

        // run_automation: RunPayload names, JSON body
        let _ = rpc
            .handle(
                &call_msg(
                    "run_automation",
                    json!({"template_id":"T1","host_ids":["h1"],"extra_vars":{"svc":"nginx"}}),
                ),
                Some("sr_t"),
            )
            .await
            .unwrap();
        let reqs = tool_reqs(&seen);
        assert_eq!(reqs[0].0, "POST /api/v1/job-templates/T1/run?");
        assert_eq!(
            reqs[0].1,
            r#"{"target_host_ids":["h1"],"params":{"svc":"nginx"}}"#
        );
        assert_eq!(hdr(&reqs[0].2, "content-type"), Some("application/json"));
        assert_eq!(hdr(&reqs[0].2, "x-mcp-tool"), Some("run_automation"));
        seen.lock().unwrap().clear();

        // resources carry the read_resource tag
        let _ = rpc.handle(&json!({"id":2,"method":"resources/read","params":{"uri":"seyalrun://inventory/hosts"}}), Some("sr_t")).await.unwrap();
        let reqs = tool_reqs(&seen);
        assert_eq!(hdr(&reqs[0].2, "x-mcp-tool"), Some("read_resource"));
    }

    #[tokio::test]
    async fn policy_switches() {
        let (url, seen, routes) = mock().await;
        let rpc = Rpc::new(&url);
        // read-only: write tools neither listed nor callable
        routes.lock().unwrap().insert(
            "/api/v1/mcp/policy".into(),
            (200, r#"{"enabled":true,"allow_write_tools":false}"#.into()),
        );
        let r = rpc
            .handle(&json!({"id":1,"method":"tools/list"}), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        let names: Vec<&str> = r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 14);
        assert!(
            !names.contains(&"create_host")
                && !names.contains(&"run_automation")
                && !names.contains(&"ack_notification")
        );
        let r = rpc
            .handle(&call_msg("create_host", json!({})), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["error"]["code"], -32003);
        assert!(r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("create_host is not available"));
        assert!(tool_reqs(&seen).is_empty());
        // disabled: everything is refused, initialize included; the policy was read with the caller's PAT
        rpc.reset_policy_cache();
        routes.lock().unwrap().insert(
            "/api/v1/mcp/policy".into(),
            (200, r#"{"enabled":false}"#.into()),
        );
        let r = rpc
            .handle(&json!({"id":1,"method":"initialize"}), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["error"]["code"], -32003);
        let pol: Vec<_> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.3 == "/api/v1/mcp/policy")
            .cloned()
            .collect();
        assert_eq!(hdr(&pol[0].2, "authorization"), Some("Bearer sr_t"));
        // a failed read keeps the last known value (still disabled), a garbage document means defaults
        rpc.reset_policy_cache();
        routes
            .lock()
            .unwrap()
            .insert("/api/v1/mcp/policy".into(), (500, "x".into()));
        let r = rpc
            .handle(&json!({"id":1,"method":"ping"}), Some("sr_t"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["result"], json!({}), "no policy yet: defaults");
    }

    #[test]
    fn request_building_is_pure_and_matches_python() {
        let ts = tools();
        let by = |n: &str| ts.iter().find(|t| t.name == n).unwrap();
        let args = |v: Value| v.as_object().unwrap().clone();
        let b = build_request(
            by("run_automation"),
            &args(json!({"template_id":"T1","host_ids":["h1"]})),
        )
        .unwrap();
        assert_eq!(
            (b.method, b.path.as_str()),
            ("POST", "/api/v1/job-templates/T1/run")
        );
        assert_eq!(Value::Object(b.body), json!({"target_host_ids":["h1"]}));
        assert!(b.params.is_empty());
        let b = build_request(by("query_audit"), &args(json!({"limit":10}))).unwrap();
        assert_eq!(b.path, "/api/v1/audit/logs");
        assert_eq!(Value::Object(b.params), json!({"limit":10}));
        assert!(b.body.is_empty());
        // clamp: strings, floats, bools, junk
        let l = |v: Value| {
            let b = build_request(by("list_findings"), &args(json!({"limit": v}))).unwrap();
            b.params["limit"].clone()
        };
        assert_eq!(l(json!("7")), json!(7));
        assert_eq!(l(json!(" 1_0 ")), json!(10));
        assert_eq!(l(json!(0)), json!(1));
        assert_eq!(l(json!(-5)), json!(1));
        assert_eq!(l(json!(3.9)), json!(3));
        assert_eq!(l(json!(true)), json!(1));
        assert_eq!(l(json!([1])), json!(50));
        assert_eq!(l(json!("1__0")), json!(50));
        assert_eq!(l(json!("")), json!(50));
        assert_eq!(l(json!(1e30)), json!(100));
        // a placeholder is replaced by str(val), even for non-strings
        let b = build_request(by("get_host"), &args(json!({"host_id": null}))).unwrap();
        assert_eq!(b.path, "/api/v1/hosts/None");
        let b = build_request(by("get_host"), &args(json!({"host_id": 1.0, "x": 1}))).unwrap();
        assert_eq!(b.path, "/api/v1/hosts/1.0");
        assert_eq!(Value::Object(b.body), json!({"x": 1}));
        // an infinite number cannot be turned into an int: Python raises OverflowError
        let inf: Value = serde_json::from_str("1e999").unwrap();
        assert!(build_request(by("list_findings"), &args(json!({"limit": inf}))).is_err());
    }

    #[test]
    fn request_path_follows_httpx_and_cannot_climb() {
        let p = |s: &str| request_path(s).unwrap();
        assert_eq!(p("/api/v1/hosts/a b"), "/api/v1/hosts/a%20b");
        assert_eq!(p("/api/v1/hosts/\u{e9}"), "/api/v1/hosts/%C3%A9");
        assert_eq!(p("/api/v1/hosts/a?b=c#d"), "/api/v1/hosts/a");
        assert_eq!(p("/api/v1/hosts/../x"), "/api/v1/x");
        assert_eq!(p("/api/v1/hosts/a/.."), "/api/v1/hosts");
        assert_eq!(p("/api/v1/hosts/./"), "/api/v1/hosts/");
        assert_eq!(p("/api/v1/hosts/a/../../../.."), "/");
        assert_eq!(p("/api/v1/hosts/{x}"), "/api/v1/hosts/%7Bx%7D");
        assert_eq!(p("/api/v1/hosts/a\\b"), "/api/v1/hosts/a%5Cb");
        assert_eq!(p("/api/v1/hosts/%2e%2e/x"), "/api/v1/hosts/%252e%252e/x");
        assert!(request_path("/api/v1/hosts/a\nb").is_err());
        assert!(request_path("/api/v1/hosts/a\u{7f}").is_err());
    }

    #[test]
    fn query_encoding_is_quote_plus() {
        let m = json!({"a": "x y", "b": "~*'()!", "c": [1, "b", null, true], "d": {"k": 1}, "e": 1.5, "\u{e9}": "&=+;"});
        assert_eq!(
            query_string(m.as_object().unwrap()),
            "a=x+y&b=~%2A%27%28%29%21&c=1&c=b&c=&c=true&d=%7B%27k%27%3A+1%7D&e=1.5&%C3%A9=%26%3D%2B%3B"
        );
    }
}
