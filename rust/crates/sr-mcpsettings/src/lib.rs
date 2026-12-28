//! Port of `core/libs/mcpsettings/__init__.py`. Settings documents are `serde_json::Value`
//! (key order kept, as a Python dict keeps it).
#![forbid(unsafe_code)]

use serde_json::{json, Map, Value};

pub const CALLS_PER_MINUTE_CHOICES: [i64; 3] = [30, 60, 120];
const MAX_TEMPLATE_IDS: usize = 500;

/// Python `str.strip()` whitespace: `str.isspace` also counts U+001C..U+001F.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// `[A-Za-z0-9_-]{1,64}` fullmatch.
fn is_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn defaults() -> Value {
    json!({
        "enabled": true,
        "allow_write_tools": true,
        "calls_per_minute": 60,
        "agent_template_ids": null,
    })
}

/// Coerce a stored/fetched settings document into a complete, valid one.
pub fn normalize(raw: &Value) -> Value {
    let mut out = defaults();
    let Some(raw) = raw.as_object() else {
        return out;
    };
    let o: &mut Map<String, Value> = out.as_object_mut().expect("object");
    for key in ["enabled", "allow_write_tools"] {
        if let Some(Value::Bool(b)) = raw.get(key) {
            o.insert(key.into(), Value::Bool(*b));
        }
    }
    // Python: int and not bool and in (30, 60, 120); a float such as 60.0 is not an int.
    if let Some(n) = raw.get("calls_per_minute") {
        if let Some(i) = n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
        {
            if CALLS_PER_MINUTE_CHOICES.contains(&i) {
                o.insert("calls_per_minute".into(), json!(i));
            }
        }
    }
    if let Some(Value::Array(ids)) = raw.get("agent_template_ids") {
        o.insert("agent_template_ids".into(), json!(clean_template_ids(ids)));
    }
    out
}

/// Dedupe, keep order, drop anything that is not a plausible id.
pub fn clean_template_ids(ids: &[Value]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for i in ids {
        if let Value::String(s) = i {
            let t = py_strip(s);
            if is_id(t) && !seen.iter().any(|x| x == t) {
                seen.push(t.to_string());
            }
        }
        if seen.len() >= MAX_TEMPLATE_IDS {
            break;
        }
    }
    seen
}

/// The switches mcp-server enforces; the template allowlist is not disclosed.
pub fn public_policy(settings: &Value) -> Value {
    let s = normalize(settings);
    json!({
        "enabled": s["enabled"],
        "allow_write_tools": s["allow_write_tools"],
        "calls_per_minute": s["calls_per_minute"],
    })
}

/// Template id when (method, path) starts a playbook run, else None.
pub fn run_template_id(method: &str, path: &str) -> Option<String> {
    if method.to_uppercase() != "POST" {
        return None;
    }
    // `job-templates/<id>/run/?` fullmatch on the path stripped of "/" (so the trailing slash never remains).
    let p = path.trim_matches('/');
    let rest = p.strip_prefix("job-templates/")?;
    let id = rest
        .strip_suffix("/run")
        .or_else(|| rest.strip_suffix("/run/"))?;
    is_id(id).then(|| id.to_string())
}

pub fn template_allowed(settings: &Value, template_id: &str) -> bool {
    match normalize(settings).get("agent_template_ids") {
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(template_id)),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_garbage() {
        assert_eq!(normalize(&json!(null)), defaults());
        assert_eq!(normalize(&json!([1])), defaults());
        let n = normalize(
            &json!({"enabled": false, "calls_per_minute": 120, "agent_template_ids": [" a ", "a", "b c", 3, "x"]}),
        );
        assert_eq!(
            n,
            json!({"enabled": false, "allow_write_tools": true, "calls_per_minute": 120, "agent_template_ids": ["a", "x"]})
        );
        assert_eq!(
            normalize(&json!({"calls_per_minute": 60.0, "enabled": 1}))["calls_per_minute"],
            60
        );
        assert_eq!(
            normalize(&json!({"calls_per_minute": 45}))["calls_per_minute"],
            60
        );
        assert_eq!(
            normalize(&json!({"calls_per_minute": 30}))["calls_per_minute"],
            30
        );
    }

    #[test]
    fn cap_at_500() {
        let ids: Vec<Value> = (0..600).map(|i| json!(format!("t{i}"))).collect();
        assert_eq!(clean_template_ids(&ids).len(), 500);
    }

    #[test]
    fn run_path() {
        assert_eq!(
            run_template_id("post", "/job-templates/abc/run/").as_deref(),
            Some("abc")
        );
        assert_eq!(
            run_template_id("POST", "job-templates/abc/run").as_deref(),
            Some("abc")
        );
        assert_eq!(run_template_id("GET", "job-templates/abc/run"), None);
        assert_eq!(run_template_id("POST", "job-templates/a/b/run"), None);
        assert_eq!(run_template_id("POST", "job-templates//run"), None);
        assert_eq!(run_template_id("POST", "x/job-templates/a/run"), None);
    }

    #[test]
    fn allowlist() {
        assert!(template_allowed(&json!({}), "x"));
        assert!(!template_allowed(&json!({"agent_template_ids": []}), "x"));
        assert!(template_allowed(&json!({"agent_template_ids": ["x"]}), "x"));
        assert_eq!(
            public_policy(&json!({"agent_template_ids": ["x"]})),
            json!({"enabled": true, "allow_write_tools": true, "calls_per_minute": 60})
        );
    }
}
