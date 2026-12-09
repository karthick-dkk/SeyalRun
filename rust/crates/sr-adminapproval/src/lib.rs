//! Port of `core/libs/adminapproval/__init__.py`: an admin's own request never waits for a second admin.
#![forbid(unsafe_code)]

use serde_json::{json, Value};

pub const NOT_REQUIRED: &str = "not required (requested by an admin)";

pub fn is_admin_role(role: Option<&str>) -> bool {
    matches!(role.unwrap_or(""), "superadmin" | "admin")
}

/// `{"approval": NOT_REQUIRED, "skipped": <names, first occurrence kept, order kept>}`
pub fn waiver(skipped: &[String]) -> Value {
    let mut seen: Vec<&String> = Vec::new();
    for s in skipped {
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    json!({"approval": NOT_REQUIRED, "skipped": seen})
}

/// `waiver(list(dict.fromkeys(skipped)))` for any JSON value Python could iterate: a list
/// (items by equality), a string (its characters) or an object (its keys); else TypeError.
pub fn waiver_value(skipped: &Value) -> Result<Value, String> {
    let items: Vec<Value> = match skipped {
        Value::Array(a) => a.clone(),
        Value::String(s) => s.chars().map(|c| Value::String(c.to_string())).collect(),
        Value::Object(m) => m.keys().map(|k| Value::String(k.clone())).collect(),
        Value::Null => return Err("TypeError: 'NoneType' object is not iterable".into()),
        Value::Bool(_) => return Err("TypeError: 'bool' object is not iterable".into()),
        Value::Number(_) => return Err("TypeError: object is not iterable".into()),
    };
    let mut seen: Vec<Value> = Vec::new();
    for it in items {
        if matches!(it, Value::Array(_) | Value::Object(_)) {
            return Err("TypeError: unhashable type".into());
        }
        if !seen.contains(&it) {
            seen.push(it);
        }
    }
    Ok(json!({"approval": NOT_REQUIRED, "skipped": seen}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roles() {
        assert!(is_admin_role(Some("admin")) && is_admin_role(Some("superadmin")));
        assert!(!is_admin_role(Some("Admin")) && !is_admin_role(None) && !is_admin_role(Some("")));
    }
    #[test]
    fn waiver_dedups_in_order() {
        let w = waiver(&["b".into(), "a".into(), "b".into()]);
        assert_eq!(w["skipped"], json!(["b", "a"]));
    }
}
