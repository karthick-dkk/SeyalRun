//! app/_attribution.py: who a job run is attributed to, from its `triggered_by` marker.

use serde_json::Value;

/// `actor_user_id`: the user id for an audit row's `user_id`, None for a machine trigger.
pub fn actor_user_id(triggered_by: Option<&str>) -> Option<String> {
    let tb = triggered_by.filter(|t| !t.is_empty())?;
    let Some((kind, rest)) = tb.split_once(':') else {
        return Some(tb.to_string());
    };
    match kind {
        "user" => Some(rest.to_string()).filter(|r| !r.is_empty()),
        "manual_trigger" => {
            let user = rest.split_once(':').map(|(_, u)| u).unwrap_or("");
            Some(user.to_string()).filter(|u| !u.is_empty())
        }
        _ => None,
    }
}

/// Run param carrying the people who configured a machine trigger.
pub const ACCOUNTABLE_PARAM: &str = "_accountable_user_ids";

/// `accountable_ids`: de-duplicated, non-empty ids, in order.
pub fn accountable_ids<'a>(ids: impl IntoIterator<Item = Option<&'a str>>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for u in ids.into_iter().flatten() {
        if !u.is_empty() && !out.iter().any(|x| x == u) {
            out.push(u.to_string());
        }
    }
    out
}

/// `with_editor`: the editors so far plus this user, once; never removes anyone.
pub fn with_editor(editor_ids: Option<&Value>, user_id: &str) -> Vec<Value> {
    let mut ids: Vec<Value> = match editor_ids {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    if !user_id.is_empty() && !ids.iter().any(|v| v.as_str() == Some(user_id)) {
        ids.push(Value::String(user_id.to_string()));
    }
    ids
}

/// `is_requester`: fails closed (no caller identity = the requester).
pub fn is_requester(triggered_by: Option<&str>, user_id: Option<&str>, accountable: &[String]) -> bool {
    let Some(u) = user_id.filter(|u| !u.is_empty()) else {
        return true;
    };
    if accountable.iter().any(|a| a == u) {
        return true;
    }
    actor_user_id(triggered_by).as_deref() == Some(u)
}
