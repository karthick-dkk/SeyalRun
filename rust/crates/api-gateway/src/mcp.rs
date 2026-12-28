//! Gateway-side MCP enforcement and attribution (mcp_gate.py): the MCP switches,
//! the per-token rate limit, the playbook allowlist for every PAT, and the audit
//! row per MCP tool call. Decisions are returned, not raised.

use crate::state::Identity;
use crate::util::py_strip;
use axum::http::HeaderMap;
use serde_json::{json, Value};
use sr_mcpsettings as ms;

pub const RATE_WINDOW_SECONDS: i64 = 60;
pub const AUDIT_ACTION: &str = "mcp.tool_call";

pub type Decision = Option<(u16, String)>;

pub fn unavailable() -> Decision {
    Some((
        503,
        "MCP settings are temporarily unavailable; try again shortly".into(),
    ))
}

/// `[a-z][a-z0-9_]{0,35}` fullmatch.
fn tool_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 36
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The MCP tool a request is tagged with; None when untagged. A malformed value
/// is still MCP traffic: "unknown".
pub fn tool_from_headers(h: &HeaderMap) -> Option<String> {
    let raw = h.get("x-mcp-tool")?;
    let s: String = raw.as_bytes().iter().map(|b| *b as char).collect();
    let t = py_strip(&s);
    Some(if tool_ok(t) {
        t.to_string()
    } else {
        "unknown".to_string()
    })
}

pub fn rate_key(id: &Identity) -> String {
    let who = if !id.token_id.is_empty() {
        id.token_id.as_str()
    } else if !id.user_id.is_empty() {
        id.user_id.as_str()
    } else {
        "anon"
    };
    format!("mcp:{who}")
}

fn is_read(method: &str) -> bool {
    matches!(method.to_uppercase().as_str(), "GET" | "HEAD")
}

/// `job-runs/<x>/(rerun|approve)` or `triggers/manual`, optional trailing `/`.
fn run_action(p: &str) -> bool {
    let p = p.strip_suffix('/').unwrap_or(p);
    if p == "triggers/manual" {
        return true;
    }
    let Some(rest) = p.strip_prefix("job-runs/") else {
        return false;
    };
    match rest.rsplit_once('/') {
        Some((id, act)) => {
            !id.is_empty() && !id.contains('/') && (act == "rerun" || act == "approve")
        }
        None => false,
    }
}

/// `(schedules|trigger-bindings)(/[^/]+)?/?`
fn deferred(p: &str) -> bool {
    let p = p.strip_suffix('/').unwrap_or(p);
    for base in ["schedules", "trigger-bindings"] {
        if p == base {
            return true;
        }
        if let Some(rest) = p.strip_prefix(base).and_then(|r| r.strip_prefix('/')) {
            if !rest.is_empty() && !rest.contains('/') {
                return true;
            }
        }
    }
    false
}

/// Could (method, path) start a playbook run, now or later?
pub fn starts_run(method: &str, path: &str) -> bool {
    let m = method.to_uppercase();
    let p = crate::util::strip_slashes(path);
    if ms::run_template_id(&m, p).is_some() {
        return true;
    }
    if m == "POST" && run_action(p) {
        return true;
    }
    matches!(m.as_str(), "POST" | "PUT" | "PATCH") && deferred(p)
}

/// Any PAT starting a playbook run: refused unless the template is on the agent
/// list. settings None = fail closed.
pub fn check_run_allowlist(
    id: &Identity,
    method: &str,
    path: &str,
    settings: Option<&Value>,
) -> Decision {
    if !id.is_pat || !starts_run(method, path) {
        return None;
    }
    let Some(settings) = settings else {
        return unavailable();
    };
    if let Some(tid) = ms::run_template_id(method, path) {
        if ms::template_allowed(settings, &tid) {
            return None;
        }
        return Some((
            403,
            "this playbook is not on the list agents may run (MCP settings)".into(),
        ));
    }
    if ms::normalize(settings).get("agent_template_ids") == Some(&Value::Null) {
        return None;
    }
    Some((403, "agent tokens cannot re-run, approve, trigger or schedule playbooks while a playbook list is set (MCP settings)".into()))
}

/// The switch checks of `check_mcp_call` (everything except the rate limit,
/// which needs Redis): Err is the refusal.
pub fn check_switches(method: &str, settings: Option<&Value>) -> Result<Value, (u16, String)> {
    let Some(settings) = settings else {
        return Err((
            503,
            "MCP settings are temporarily unavailable; try again shortly".into(),
        ));
    };
    let s = ms::normalize(settings);
    if s["enabled"] != Value::Bool(true) {
        return Err((
            403,
            "MCP connections are turned off by an administrator".into(),
        ));
    }
    if !is_read(method) && s["allow_write_tools"] != Value::Bool(true) {
        return Err((
            403,
            "MCP is read-only: tools that change things are turned off by an administrator".into(),
        ));
    }
    Ok(s)
}

pub fn audit_entry(
    id: &Identity,
    tool: &str,
    method: &str,
    path: &str,
    status: u16,
    reason: Option<&str>,
    ip: &str,
) -> Value {
    let mut details = json!({
        "tool": tool,
        "token_id": id.token_id,
        "token_name": id.token_name,
        "method": method.to_uppercase(),
        "path": path,
        "status": status,
    });
    if let Some(r) = reason.filter(|r| !r.is_empty()) {
        details["reason"] = json!(r.chars().take(300).collect::<String>());
    }
    json!({
        "user_id": id.user_id,
        "username": id.username,
        "action": AUDIT_ACTION,
        "resource_type": "mcp_tool",
        "resource_id": tool.chars().take(36).collect::<String>(),
        "details": details,
        "ip_address": ip,
        "result": if status < 400 { "success" } else { "failure" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names() {
        assert!(tool_ok("whoami"));
        assert!(!tool_ok("Who"));
        assert!(!tool_ok(&"a".repeat(37)));
        assert!(tool_ok(&"a".repeat(36)));
        assert!(!tool_ok(""));
    }
    #[test]
    fn run_detection() {
        assert!(starts_run("POST", "job-templates/abc/run"));
        assert!(starts_run("POST", "job-runs/x/rerun/"));
        assert!(starts_run("post", "triggers/manual"));
        assert!(starts_run("PUT", "schedules/1"));
        assert!(starts_run("POST", "trigger-bindings"));
        assert!(!starts_run("GET", "schedules"));
        assert!(!starts_run("POST", "schedules/a/b"));
        assert!(!starts_run("POST", "job-runs/x/other"));
    }
    #[test]
    fn switches_fail_closed() {
        assert_eq!(check_switches("GET", None).unwrap_err().0, 503);
        let off = json!({"enabled": false});
        assert_eq!(check_switches("GET", Some(&off)).unwrap_err().0, 403);
        let ro = json!({"allow_write_tools": false});
        assert_eq!(check_switches("POST", Some(&ro)).unwrap_err().0, 403);
        assert!(check_switches("GET", Some(&ro)).is_ok());
    }
}
