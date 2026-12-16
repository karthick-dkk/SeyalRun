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

/// Ansible reads every variable named ansible_* as its own (ansible_connection=local runs the
/// play on the SeyalRun server, ansible_host points it elsewhere, ansible_*_interpreter and
/// ansible_ssh_*_args choose what is started). The whole prefix is reserved: only a superadmin
/// (real role) sets such a name, wherever it comes from; runner.rs checks again before launch.
pub const RESERVED_VAR_PREFIX: &str = "ansible_";
pub const RESERVED_VARS_REFUSED: &str = "only a superadmin may set Ansible connection variables (ansible_*): ";
/// Set by runner.rs on the request it hands to the executor (never stored, never a caller's).
pub const RESERVED_OK_PARAM: &str = "_reserved_vars_ok";

/// `reserved_vars`: the ansible_* names among these params, sorted.
pub fn reserved_vars(params: &Map<String, Value>) -> Vec<String> {
    let mut v: Vec<String> = params.keys().filter(|k| k.starts_with(RESERVED_VAR_PREFIX)).cloned().collect();
    v.sort();
    v
}

/// `caller_reserved_vars`: the ansible_* names that are NOT the template's own default.
pub fn caller_reserved_vars(params: &Map<String, Value>, template_defaults: &Value) -> Vec<String> {
    let defaults = template_defaults.as_object();
    reserved_vars(params)
        .into_iter()
        .filter(|k| defaults.and_then(|d| d.get(k)).is_none_or(|d| d != &params[k]))
        .collect()
}

/// `template_reserved_vars`: the ansible_* names a template sets or lets a caller set.
pub fn template_reserved_vars(default_params: &Value, allowed_param_keys: &Value, survey_schema: &Value) -> Vec<String> {
    let mut names: BTreeSet<String> = default_params.as_object().map(reserved_vars).unwrap_or_default().into_iter().collect();
    if let Value::Array(a) = allowed_param_keys {
        names.extend(a.iter().filter_map(Value::as_str).filter(|k| k.starts_with(RESERVED_VAR_PREFIX)).map(str::to_string));
    }
    names.extend(survey_field_names(survey_schema).into_iter().filter(|k| k.starts_with(RESERVED_VAR_PREFIX)));
    names.into_iter().collect()
}

/// `reserved_refusal`: at most five names, each cut to 40 characters.
pub fn reserved_refusal(names: &[String]) -> String {
    let cut: Vec<String> = names.iter().take(5).map(|k| k.chars().take(40).collect()).collect();
    format!("{RESERVED_VARS_REFUSED}{}", cut.join(", "))
}

/// `unapproved_reserved_vars`: the ansible_* extra vars runner.rs did not pass.
pub fn unapproved_reserved_vars(extra_vars: &Map<String, Value>, approved: Option<&Value>) -> Vec<String> {
    let ok: Vec<&str> = match approved {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    reserved_vars(extra_vars).into_iter().filter(|k| !ok.contains(&k.as_str())).collect()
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

    /// The same table as core/services/automation-service/tests/test_security_review_round2_automation.py.
    #[test]
    fn reserved_vars_table_matches_python() {
        let cases: Value = serde_json::from_str(include_str!("../tests/reserved_vars_cases.json")).unwrap();
        let strs = |v: &Value| -> Vec<String> { v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect() };
        let mut n = 0;
        for c in cases["reserved"].as_array().unwrap() {
            assert_eq!(reserved_vars(c["params"].as_object().unwrap()), strs(&c["want"]), "{c}");
            n += 1;
        }
        for c in cases["caller"].as_array().unwrap() {
            assert_eq!(caller_reserved_vars(c["params"].as_object().unwrap(), &c["defaults"]), strs(&c["want"]), "{c}");
            n += 1;
        }
        for c in cases["template"].as_array().unwrap() {
            let got = template_reserved_vars(&c["default_params"], &c["allowed_param_keys"], &c["survey_schema"]);
            assert_eq!(got, strs(&c["want"]), "{c}");
            n += 1;
        }
        for c in cases["unapproved"].as_array().unwrap() {
            let got = unapproved_reserved_vars(c["extra_vars"].as_object().unwrap(), c.get("approved"));
            assert_eq!(got, strs(&c["want"]), "{c}");
            n += 1;
        }
        for c in cases["refusal"].as_array().unwrap() {
            assert_eq!(reserved_refusal(&strs(&c["names"])), c["want"].as_str().unwrap(), "{c}");
            n += 1;
        }
        for c in cases["decision"].as_array().unwrap() {
            let roles: Vec<(String, Option<Vec<String>>)> = c["roles"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_array().map(|_| strs(v))))
                .collect();
            let got = crate::runner::reserved_vars_decision(
                c["params"].as_object().unwrap(),
                &c["defaults"],
                &strs(&c["authors"]),
                &strs(&c["people"]),
                &roles,
            );
            assert_eq!(got.as_deref(), c["want"].as_str(), "{c}");
            n += 1;
        }
        assert!(n >= 40, "{n}");
    }

    /// Wiring: saved, sent, replayed, scheduled and triggered values are refused where they
    /// enter, the runner decides again at launch, and the executor takes only what it passed.
    #[test]
    fn reserved_vars_are_checked_at_every_entry_and_at_launch() {
        let t = include_str!("api/templates.rs");
        assert_eq!(t.matches("check_reserved_vars(").count(), 3, "definition, create, update");
        assert!(t.contains("return http(400, reserved_refusal(&chosen));"));
        assert!(include_str!("api/runs.rs").contains("http(400, crate::params::reserved_refusal(&chosen))"));
        assert!(include_str!("api/internal.rs").contains("http(400, crate::params::reserved_refusal(&chosen))"));
        assert!(include_str!("api/schedules.rs").contains("http(403, crate::params::reserved_refusal(&names))"));
        let r = include_str!("runner.rs");
        let gate = r.find("reserved_vars_refusal(s, run_id, request).await").expect("launch gate");
        assert!(gate < r.find("SET status = 'running'").unwrap(), "decided before the run starts");
        assert!(r.contains("request.params.remove(crate::params::RESERVED_OK_PARAM)"));
        let a = include_str!("exec/ansible.rs");
        let check = a.find("unapproved_reserved_vars(&extra_vars").expect("executor check");
        assert!(check < a.rfind("run_inner(&hosts, &playbook").unwrap());
    }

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
