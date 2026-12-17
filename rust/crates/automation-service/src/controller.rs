//! app/_controller.py: does a template run code on the SeyalRun server itself, and may this
//! person save it? (4.2 security review H-3)
//!
//! `default_params.run_local` truthy (bash_script runs the script right here), or an Ansible
//! playbook whose text names the controller (`hosts: localhost`, `connection: local`,
//! `delegate_to: localhost`, `local_action`). Only a caller whose REAL role is superadmin may
//! create or update such a template; one saved before this rule keeps running and each run logs
//! a warning when its authors are not all superadmins (runner.rs).
//!
//! The playbook is read as YAML and judged on its structure (`local_play`): any `hosts` or
//! `delegate_to` naming localhost / 127.0.0.1 / ::1 (a string, a pattern list, a YAML list; a
//! subscript such as `localhost[0]` or `127.0.0.1[0:1]` is read without it), any `connection` /
//! `ansible_connection` whose last dotted part is `local` (`local`, `ansible.builtin.local`),
//! any `local_action`, at any depth. A Jinja
//! value counts as local. A playbook that does not parse as one YAML document cannot be judged
//! and counts as running on the server. The older text match still applies as well.
//! Stricter than Python where the parsers differ (serde_yaml vs PyYAML): any tagged value, a
//! duplicate key, a non-scalar key or nesting past serde_yaml's limit is "cannot be judged".
//! A speed bump, not a boundary.

use crate::pyval::truthy;
use serde_json::Value;
use std::sync::OnceLock;

pub const SUPERADMIN_ONLY: &str =
    "only a superadmin may save a template that runs on the SeyalRun server (run_local, or an Ansible play on localhost)";

fn local_play() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| {
        regex::Regex::new(concat!(
            r#"(?i)\b(?:hosts\s*:\s*['"]?(?:localhost|127\.0\.0\.1)\b"#,
            r#"|(?:ansible_connection|connection)\s*[:=]\s*['"]?local\b"#,
            r#"|delegate_to\s*:\s*['"]?(?:localhost|127\.0\.0\.1)\b"#,
            r#"|local_action\b)"#,
        ))
        .expect("regex")
    })
}

fn templated(v: &str) -> bool {
    v.contains("{{") || v.contains("{%")
}

fn names_localhost(v: &serde_yaml::Value) -> bool {
    static SEP: OnceLock<regex::Regex> = OnceLock::new();
    static SUBSCRIPT: OnceLock<regex::Regex> = OnceLock::new();
    match v {
        serde_yaml::Value::String(t) => {
            if templated(t) {
                return true;
            }
            let text = t.trim().to_lowercase();
            // Read as written and with every [subscript] taken off: "127.0.0.1[0:1]" must not
            // hide behind the ":" inside its own subscript.
            let bare = SUBSCRIPT
                .get_or_init(|| regex::Regex::new(r"\[[^\[\]]*\]").expect("regex"))
                .replace_all(&text, "")
                .into_owned();
            let sep = SEP.get_or_init(|| regex::Regex::new(r"[,:;\s]+").expect("regex"));
            text == "::1"
                || [text.as_str(), bare.as_str()].into_iter().any(|form| {
                    sep.split(form).any(|part| matches!(part.trim_start_matches('&'), "localhost" | "127.0.0.1"))
                })
        }
        serde_yaml::Value::Sequence(a) => a.iter().any(names_localhost),
        _ => false,
    }
}

fn is_local_connection(v: &serde_yaml::Value) -> bool {
    // The plugin's short name or any collection-qualified one: ansible.builtin.local.
    v.as_str().is_some_and(|t| {
        templated(t) || t.trim().to_lowercase().rsplit('.').next().is_some_and(|last| last.trim() == "local")
    })
}

/// Any mapping, at any depth, with a key that puts work on the controller. A node that cannot
/// be judged (tagged, or a mapping keyed by a collection) counts.
fn walk_local(node: &serde_yaml::Value) -> bool {
    match node {
        serde_yaml::Value::Tagged(_) => true,
        serde_yaml::Value::Sequence(a) => a.iter().any(walk_local),
        serde_yaml::Value::Mapping(m) => m.iter().any(|(k, v)| match k {
            serde_yaml::Value::String(key) => {
                key == "local_action"
                    || (matches!(key.as_str(), "hosts" | "delegate_to") && names_localhost(v))
                    || (matches!(key.as_str(), "connection" | "ansible_connection") && is_local_connection(v))
                    || walk_local(v)
            }
            serde_yaml::Value::Sequence(_) | serde_yaml::Value::Mapping(_) | serde_yaml::Value::Tagged(_) => true,
            _ => walk_local(v),
        }),
        _ => false,
    }
}

/// `local_play`: the structural test. True as well for text that is not one readable YAML
/// document: what cannot be judged is not let through.
pub fn local_play_yaml(script_content: &str) -> bool {
    match serde_yaml::from_str::<serde_yaml::Value>(script_content) {
        Ok(doc) => walk_local(&doc),
        Err(_) => true,
    }
}

pub fn runs_on_controller(action_type: &str, default_params: &Value, script_content: Option<&str>) -> bool {
    if default_params.as_object().and_then(|m| m.get("run_local")).is_some_and(truthy) {
        return true;
    }
    action_type == "ansible_playbook"
        && script_content.is_some_and(|s| !s.is_empty() && (local_play().is_match(s) || local_play_yaml(s)))
}

/// false = refuse with 403 SUPERADMIN_ONLY.
pub fn may_save(real_role: Option<&str>, action_type: &str, default_params: &Value, script_content: Option<&str>) -> bool {
    real_role == Some("superadmin") || !runs_on_controller(action_type, default_params, script_content)
}

/// Everyone who wrote or edited the template: creator first, each id once.
pub fn authors(created_by: Option<&str>, editor_ids: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let editors = editor_ids.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str));
    for id in created_by.into_iter().chain(editors.into_iter().flatten()) {
        if !id.is_empty() && !out.iter().any(|o| o == id) {
            out.push(id.to_string());
        }
    }
    out
}

/// True when the warning is due: nobody is on record, or somebody on record is not (shown to
/// be) a superadmin. `roles` is approval::fetch_roles' answer.
pub fn not_all_superadmin(author_ids: &[String], roles: &[(String, Option<Vec<String>>)]) -> bool {
    author_ids.is_empty()
        || author_ids.iter().any(|a| {
            !roles
                .iter()
                .find(|(u, _)| u == a)
                .and_then(|(_, r)| r.as_ref())
                .is_some_and(|r| r.iter().any(|x| x == "superadmin"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The same table as core/services/automation-service/tests/test_security_review_h2_h3.py.
    #[test]
    fn controller_table_matches_python() {
        let cases: Value = serde_json::from_str(include_str!("../tests/controller_cases.json")).unwrap();
        let mut n = 0;
        for c in cases["runs_on_controller"].as_array().unwrap() {
            let got = runs_on_controller(c["action_type"].as_str().unwrap(), &c["default_params"], c["script_content"].as_str());
            assert_eq!(got, c["want"].as_bool().unwrap(), "{c}");
            // and only a real superadmin may save what runs there
            for role in ["superadmin", "admin", "support", "user"] {
                let ok = may_save(Some(role), c["action_type"].as_str().unwrap(), &c["default_params"], c["script_content"].as_str());
                assert_eq!(ok, role == "superadmin" || !got, "{role} {c}");
            }
            assert_eq!(may_save(None, c["action_type"].as_str().unwrap(), &c["default_params"], c["script_content"].as_str()), !got);
            n += 1;
        }
        for c in cases["authors"].as_array().unwrap() {
            let got = authors(c["created_by"].as_str(), c.get("editor_ids"));
            let want: Vec<String> = c["want"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
            assert_eq!(got, want, "{c}");
            let roles: Vec<(String, Option<Vec<String>>)> = c["roles"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())))
                .collect();
            assert_eq!(not_all_superadmin(&got, &roles), c["warn"].as_bool().unwrap(), "{c}");
            n += 1;
        }
        assert!(n >= 65, "{n}");
        let _ = json!(null);
    }

    /// Wiring: create and update judge the template with the REAL role; every run passes the check.
    #[test]
    fn create_update_and_runner_are_wired() {
        let t = include_str!("api/templates.rs");
        assert_eq!(t.matches("controller::may_save(").count(), 2);
        assert_eq!(t.matches("http(403, controller::SUPERADMIN_ONLY)").count(), 2);
        let r = include_str!("runner.rs");
        let r = &r[..r.find("#[cfg(test)]").unwrap_or(r.len())];
        assert!(r.contains("warn_controller_run(s, run_id, request, &opts.template_name).await;"));
    }
}
