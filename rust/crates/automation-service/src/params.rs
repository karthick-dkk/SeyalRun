//! app/_params.py: caller-param allowlisting for job runs.

use crate::models::Template;
use crate::pyval::truthy;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub const RESERVED_PARAM_KEYS: [&str; 2] = ["script_content", "playbook_path"];

#[derive(Debug)]
pub struct ParamNotAllowed(pub String);

fn survey_field_names(survey: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Value::Object(m) = survey {
        for container in ["fields", "spec", "questions"] {
            if let Some(Value::Array(items)) = m.get(container) {
                for item in items {
                    if let Value::Object(i) = item {
                        // `item.get("name") or item.get("variable")`
                        let key = match i.get("name").filter(|v| truthy(v)) {
                            Some(v) => Some(v),
                            None => i.get("variable"),
                        };
                        if let Some(Value::String(k)) = key {
                            if !k.is_empty() {
                                names.insert(k.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    names
}

/// The set of param keys a caller may supply for this template.
pub fn allowed_param_keys_for(t: &Template) -> BTreeSet<String> {
    let mut allowed: BTreeSet<String> = BTreeSet::new();
    if let Value::Array(a) = &t.allowed_param_keys {
        for k in a {
            if let Value::String(s) = k {
                allowed.insert(s.clone());
            }
        }
    }
    if let Value::Object(m) = &t.default_params {
        allowed.extend(m.keys().cloned());
    }
    allowed.extend(survey_field_names(&t.survey_schema));
    if t.action_type == "rotate_secret" {
        allowed.insert("subject_credential_id".into());
    }
    for k in RESERVED_PARAM_KEYS {
        allowed.remove(k);
    }
    allowed
}

/// `filter_caller_params`: reserved, internal and non-allowlisted keys are refused.
pub fn filter_caller_params(
    t: &Template,
    supplied: &Map<String, Value>,
) -> Result<Map<String, Value>, ParamNotAllowed> {
    let mut reserved: Vec<&String> = supplied
        .keys()
        .filter(|k| RESERVED_PARAM_KEYS.contains(&k.as_str()))
        .collect();
    reserved.sort();
    if !reserved.is_empty() {
        return Err(ParamNotAllowed(format!(
            "params may not set template-controlled key(s): {}",
            reserved.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        )));
    }
    let mut control: Vec<&String> = supplied.keys().filter(|k| k.starts_with('_')).collect();
    control.sort();
    if !control.is_empty() {
        return Err(ParamNotAllowed(format!(
            "params may not set internal control key(s): {}",
            control.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        )));
    }
    let allowed = allowed_param_keys_for(t);
    let mut unknown: Vec<&String> = supplied.keys().filter(|k| !allowed.contains(k.as_str())).collect();
    unknown.sort();
    if !unknown.is_empty() {
        return Err(ParamNotAllowed(format!(
            "params not in template allowlist: {}",
            unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        )));
    }
    Ok(supplied.clone())
}

/// `template_code_params`: the template-controlled execution params (always template-sourced).
pub fn template_code_params(t: &Template) -> Map<String, Value> {
    let mut code = Map::new();
    if !t.script_content.is_empty() {
        code.insert("script_content".into(), Value::String(t.script_content.clone()));
    }
    if !t.playbook_path.is_empty() {
        code.insert("playbook_path".into(), Value::String(t.playbook_path.clone()));
    }
    code
}
