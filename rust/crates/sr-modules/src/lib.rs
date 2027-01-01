//! Port of `core/libs/modules/__init__.py` (the pure part; `client.py` is async HTTP and stays Python).
//! State documents are `serde_json::Value`; dict order is kept, as Python keeps it.
#![forbid(unsafe_code)]

use serde_json::{json, Map, Value};

pub struct Module {
    pub key: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub kind: &'static str,
}

pub const MODULES: [Module; 9] = [
    Module { key: "patching", label: "Patching", kind: "module",
        description: "Patch rollouts in waves, maintenance windows, baselines, package mirrors and proxies, reboots with pre- and post-checks." },
    Module { key: "posture", label: "Security posture", kind: "module",
        description: "Vulnerability findings from scanners and feeds, risk per host, exceptions." },
    Module { key: "compliance", label: "Compliance", kind: "module",
        description: "CIS benchmark results, and where the hosts stand against PCI DSS, ISO 27001 and SOC 2." },
    Module { key: "changes", label: "Change management", kind: "module",
        description: "Change requests with approval policies, approval by mailed link, and their own audit trail." },
    Module { key: "server_policy", label: "Server policy", kind: "module",
        description: "Policies for local accounts, sudoers, sshd, password and lockout rules and file permissions, with drift checks and Fix." },
    Module { key: "zabbix", label: "Zabbix integration", kind: "module",
        description: "Host import from Zabbix, the Zabbix frontend module and Terminal links, alert webhooks, maintenance during patching." },
    Module { key: "mcp", label: "MCP server", kind: "integration",
        description: "Lets AI agents use SeyalRun with a personal access token." },
    Module { key: "log_shipping", label: "Log shipping", kind: "integration",
        description: "Sends logs and recordings to Elasticsearch or S3." },
    Module { key: "jumpserver", label: "JumpServer sign-in", kind: "integration",
        description: "Lets users sign in with a JumpServer access token." },
];

pub fn by_key(key: &str) -> Option<&'static Module> {
    MODULES.iter().find(|m| m.key == key)
}

const POSTURE_OWNER: [(&str, &str); 14] = [
    ("patches", "patching"),
    ("patch-baselines", "patching"),
    ("patch-repos", "patching"),
    ("patch-windows", "patching"),
    ("patch-proxies", "patching"),
    ("package-ops", "patching"),
    ("policies", "server_policy"),
    ("policy-requests", "server_policy"),
    ("compliance", "compliance"),
    ("feeds", "posture"),
    ("findings", "posture"),
    ("scanners", "posture"),
    ("scans", "posture"),
    ("unmatched", "posture"),
];
const POSTURE_HOST_ACTION: [(&str, &str); 4] = [
    ("patch-history", "patching"),
    ("packages", "patching"),
    ("reboot", "patching"),
    ("policies", "server_policy"),
];
const SEGMENT_OWNER: [(&str, &str); 3] = [
    ("changes", "changes"),
    ("trigger-bindings", "zabbix"),
    ("triggers", "zabbix"),
];
const EXACT_OWNER: [(&str, &str); 4] = [
    ("hosts/sync-from-zabbix", "zabbix"),
    ("users/sync-from-zabbix", "zabbix"),
    ("auth/sso-exchange", "zabbix"),
    ("auth/zbx-sso-init", "zabbix"),
];

fn lookup(table: &[(&'static str, &'static str)], k: &str) -> Option<&'static str> {
    table.iter().find(|(a, _)| *a == k).map(|(_, v)| *v)
}

/// The module that owns an API path (the part after /api/v1/), or None.
pub fn module_for(path: &str) -> Option<&'static str> {
    let p = path.split('?').next().unwrap_or("").trim_matches('/');
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    if let Some(o) = lookup(&EXACT_OWNER, &parts.join("/")) {
        return Some(o);
    }
    if let Some(o) = lookup(&SEGMENT_OWNER, parts[0]) {
        return Some(o);
    }
    if parts[0] == "posture" && parts.len() > 1 {
        if parts[1] == "hosts" && parts.len() > 3 {
            return lookup(&POSTURE_HOST_ACTION, parts[3]);
        }
        return lookup(&POSTURE_OWNER, parts[1]);
    }
    None
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `(state or {}).get(k)`: `Err` where Python raises (a truthy non-dict state has no `.get`).
fn get<'a>(state: &'a Value, k: &str) -> Result<&'a Value, String> {
    static NULL: Value = Value::Null;
    match state {
        Value::Object(o) => Ok(o.get(k).unwrap_or(&NULL)),
        v if !truthy(v) => Ok(&NULL),
        v => Err(no_attr(v, "get")),
    }
}

fn no_attr(v: &Value, name: &str) -> String {
    format!(
        "AttributeError: '{}' object has no attribute '{}'",
        py_type_name(v),
        name
    )
}

/// Keys switched off, in stored order. Unknown keys are ignored.
pub fn disabled_keys(state: &Value) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |k: &str| {
        if by_key(k).is_some() && !out.iter().any(|x| x == k) {
            out.push(k.to_string());
        }
    };
    match get(state, "disabled")? {
        Value::Object(o) => o.keys().for_each(|k| push(k)),
        Value::Array(a) => a.iter().filter_map(Value::as_str).for_each(push),
        _ => {}
    }
    Ok(out)
}

pub fn is_enabled(state: &Value, key: &str) -> Result<bool, String> {
    Ok(!disabled_keys(state)?.iter().any(|k| k == key))
}

/// The 404 body for a call into a module that is off, or None when it may pass.
pub fn refusal(state: &Value, path: &str) -> Result<Option<Value>, String> {
    let Some(key) = module_for(path) else {
        return Ok(None);
    };
    if is_enabled(state, key)? {
        return Ok(None);
    }
    let Some(m) = by_key(key) else {
        return Ok(None);
    };
    Ok(Some(
        json!({"detail": format!("{} is switched off.", m.label), "code": "module_disabled", "module": key}),
    ))
}

/// `module.<key>: bool` for every module, in display order.
pub fn nav_flags(state: &Value) -> Result<Value, String> {
    let off = disabled_keys(state)?;
    let mut m = Map::new();
    for md in &MODULES {
        m.insert(
            format!("module.{}", md.key),
            Value::Bool(!off.iter().any(|k| k == md.key)),
        );
    }
    Ok(Value::Object(m))
}

fn py_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `{k: dict(v) for k, v in (state.get(name) or {}).items() if k in BY_KEY and isinstance(v, dict)}`
fn known_dicts(state: &Value, name: &str) -> Result<Map<String, Value>, String> {
    let v = get(state, name)?;
    let mut out = Map::new();
    if !truthy(v) {
        return Ok(out);
    }
    let Value::Object(o) = v else {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            py_type_name(v)
        ));
    };
    for (k, v) in o {
        if by_key(k).is_some() && v.is_object() {
            out.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}

fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut r = String::new();
    r.push(q);
    for c in s.chars() {
        match c {
            '\\' => r.push_str("\\\\"),
            '\n' => r.push_str("\\n"),
            '\r' => r.push_str("\\r"),
            '\t' => r.push_str("\\t"),
            c if c == q => {
                r.push('\\');
                r.push(c)
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                r.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => r.push(c),
        }
    }
    r.push(q);
    r
}

/// The new state after one switch. `Err` where Python raises (`KeyError` for an unknown key).
pub fn set_enabled(
    state: &Value,
    key: &str,
    enabled: bool,
    by: &Value,
    at: &Value,
    reason: &Value,
) -> Result<Value, String> {
    if by_key(key).is_none() {
        return Err(format!("KeyError: {}", py_repr(key)));
    }
    let mut disabled = known_dicts(state, "disabled")?;
    let mut last = known_dicts(state, "last_change")?;
    let change = json!({"by": by, "at": at, "reason": reason, "enabled": enabled});
    if enabled {
        disabled.shift_remove(key);
    } else {
        disabled.insert(
            key.to_string(),
            json!({"by": by, "at": at, "reason": reason}),
        );
    }
    last.insert(key.to_string(), change);
    Ok(json!({"disabled": Value::Object(disabled), "last_change": Value::Object(last)}))
}

/// Every module with its state, in display order, for the admin page.
pub fn describe(state: &Value) -> Result<Vec<Value>, String> {
    let off = get(state, "disabled")?;
    let last = get(state, "last_change")?;
    let off_keys = disabled_keys(state)?;
    let empty = Value::Object(Map::new());
    let mut out = Vec::new();
    for m in &MODULES {
        // `off.get(key) if isinstance(off, dict) else None`
        let info = match off {
            Value::Object(o) => o.get(m.key).unwrap_or(&Value::Null),
            _ => &Value::Null,
        };
        // `(info or last.get(key) or {})`; `last` is `... or {}`, so a truthy non-dict has no `.get`
        let who = if truthy(info) {
            info
        } else {
            let l = match last {
                Value::Object(o) => o.get(m.key).unwrap_or(&Value::Null),
                v if !truthy(v) => &Value::Null,
                v => return Err(no_attr(v, "get")),
            };
            if truthy(l) {
                l
            } else {
                &empty
            }
        };
        let field = |v: &Value, k: &str| -> Result<Value, String> {
            match v {
                Value::Object(o) => Ok(o.get(k).cloned().unwrap_or_else(|| json!(""))),
                v => Err(no_attr(v, "get")),
            }
        };
        let info_d = if truthy(info) { info } else { &empty };
        out.push(json!({
            "key": m.key, "label": m.label, "description": m.description, "kind": m.kind,
            "enabled": !off_keys.iter().any(|k| k == m.key),
            "changed_by": field(who, "by")?,
            "changed_at": field(who, "at")?,
            "reason": field(info_d, "reason")?,
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners() {
        assert_eq!(module_for("posture/patches/1"), Some("patching"));
        assert_eq!(module_for("/posture/hosts/h1/reboot?x=1"), Some("patching"));
        assert_eq!(module_for("posture/hosts/h1"), None);
        assert_eq!(module_for("posture/hosts/h1/other"), None);
        assert_eq!(module_for("posture/summary"), None);
        assert_eq!(module_for("hosts/sync-from-zabbix"), Some("zabbix"));
        assert_eq!(module_for("changes/5/approve"), Some("changes"));
        assert_eq!(module_for(""), None);
        assert_eq!(module_for("hosts"), None);
        assert_eq!(module_for("//posture//feeds//"), Some("posture"));
    }

    #[test]
    fn switch_cycle() {
        let s = set_enabled(
            &Value::Null,
            "patching",
            false,
            &json!("a"),
            &json!("t"),
            &json!("r"),
        )
        .unwrap();
        assert!(!is_enabled(&s, "patching").unwrap());
        assert_eq!(
            refusal(&s, "posture/patches").unwrap().unwrap()["detail"],
            "Patching is switched off."
        );
        assert!(refusal(&s, "posture/findings").unwrap().is_none());
        let s2 = set_enabled(&s, "patching", true, &json!("b"), &json!("t2"), &json!("")).unwrap();
        assert!(is_enabled(&s2, "patching").unwrap());
        assert_eq!(s2["last_change"]["patching"]["enabled"], true);
        assert_eq!(
            set_enabled(&s, "nope", true, &json!(""), &json!(""), &json!("")).unwrap_err(),
            "KeyError: 'nope'"
        );
        assert_eq!(nav_flags(&s).unwrap()["module.patching"], false);
        assert_eq!(describe(&s).unwrap()[0]["changed_by"], "a");
        assert_eq!(describe(&json!({})).unwrap()[0]["reason"], "");
    }

    #[test]
    fn disabled_forms() {
        assert_eq!(
            disabled_keys(&json!({"disabled": ["mcp", "x", 3]})).unwrap(),
            vec!["mcp"]
        );
        assert!(disabled_keys(&json!({"disabled": 5})).unwrap().is_empty());
        assert_eq!(
            disabled_keys(&json!("x")).unwrap_err(),
            "AttributeError: 'str' object has no attribute 'get'"
        );
        assert!(disabled_keys(&json!("")).unwrap().is_empty());
        assert!(describe(&json!({"last_change": [1]})).is_err());
    }
}
