//! app/_params.py: caller-param allowlisting for job runs.

use crate::models::Template;
use crate::pyval::truthy;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Template-controlled keys a caller may never set: the code that runs and, for bash_script,
/// where it runs (`run_local` = inside this service's container) and its fallback body.
pub const RESERVED_PARAM_KEYS: [&str; 4] = ["script_content", "playbook_path", "run_local", "inline_script"];

/// What Jinja2 starts an expression, a statement or a comment with. Ansible templates extra
/// vars on the controller, so a caller-supplied "{{ ... }}" is code.
pub const TEMPLATE_MARKERS: [&str; 3] = ["{{", "{%", "{#"];
pub const MARKUP_REFUSED: &str = "template markup ({{, {% or {#) is not allowed in: ";

fn str_has_markup(s: &str) -> bool {
    TEMPLATE_MARKERS.iter().any(|m| s.contains(m))
}

fn has_markup(v: &Value) -> bool {
    match v {
        Value::String(s) => str_has_markup(s),
        Value::Object(m) => m.iter().any(|(k, v)| str_has_markup(k) || has_markup(v)),
        Value::Array(a) => a.iter().any(has_markup),
        _ => false,
    }
}

/// `markup_keys`: top-level names whose key or value (at any depth, dict keys included) holds
/// template markup; sorted, at most five, each cut to 40 characters.
pub fn markup_keys(params: &Map<String, Value>) -> Vec<String> {
    let mut bad: Vec<&String> = params
        .iter()
        .filter(|(k, v)| str_has_markup(k) || has_markup(v))
        .map(|(k, _)| k)
        .collect();
    bad.sort();
    bad.into_iter().take(5).map(|k| k.chars().take(40).collect()).collect()
}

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
    // Extra vars are data; the executor refuses them again (it also sees stored and scheduled
    // params). Refusing here tells the caller before a run exists.
    if t.action_type == "ansible_playbook" {
        let markup = markup_keys(supplied);
        if !markup.is_empty() {
            return Err(ParamNotAllowed(format!("params: {MARKUP_REFUSED}{}", markup.join(", "))));
        }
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
    // Always present for a bash_script template, so merging this over stored or replayed
    // params replaces whatever those carried.
    if t.action_type == "bash_script" {
        let defaults = match &t.default_params {
            Value::Object(m) if !m.is_empty() => Some(m),
            _ => None,
        };
        code.insert(
            "run_local".into(),
            defaults.and_then(|m| m.get("run_local")).cloned().unwrap_or(Value::Bool(false)),
        );
        code.insert(
            "inline_script".into(),
            defaults.and_then(|m| m.get("inline_script")).cloned().unwrap_or_else(|| Value::String(String::new())),
        );
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn markup_is_found_in_keys_and_values_at_any_depth() {
        let p = json!({
            "plain": "a { b } c", "n": 3, "b": true, "z": null,
            "expr": "x {{ lookup('pipe', 'id') }}", "stmt": ["ok", {"k": "{% raw %}"}],
            "comment": {"deep": [[{"x": "{# c #}"}]]}, "{{key}}": 1, "nestedkey": {"{%k": 1},
        });
        let got = markup_keys(p.as_object().unwrap());
        assert_eq!(got, vec!["comment", "expr", "nestedkey", "stmt", "{{key}}"]);
        assert!(markup_keys(json!({"a": "{ {", "b": ["%}", "}}"]}).as_object().unwrap()).is_empty());
    }

    #[test]
    fn markup_list_is_sorted_capped_and_cut() {
        let mut m = Map::new();
        for i in (0..9).rev() {
            m.insert(format!("k{i}{}", "é".repeat(60)), json!("{{x}}"));
        }
        let got = markup_keys(&m);
        assert_eq!(got.len(), 5);
        assert!(got[0].starts_with("k0") && got[4].starts_with("k4"));
        assert!(got.iter().all(|k| k.chars().count() == 40));
    }
}
