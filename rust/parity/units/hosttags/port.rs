//! Wrapper over rust/crates/sr-hosttags (bridge stub signatures).
#![forbid(unsafe_code)]

use serde_json::{json, Map, Value};
use sr_hosttags as ht;
use std::collections::{BTreeMap, HashMap};

fn te(e: ht::TagError) -> String {
    format!("hosttags.TagError: {e}")
}

fn str_map(v: &Value, what: &str) -> Result<BTreeMap<String, String>, String> {
    let Value::Object(o) = v else { return Err(format!("TypeError: {what} is not a mapping")) };
    o.iter()
        .map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string())).ok_or_else(|| format!("TypeError: {what} value is not a str")))
        .collect()
}

fn to_obj(m: BTreeMap<String, String>) -> Value {
    Value::Object(m.into_iter().map(|(k, v)| (k, Value::String(v))).collect())
}

pub fn check_pair(key: String, value: String) -> Result<Value, String> {
    ht::check_pair(&key, &value).map_err(te)?;
    Ok(json!({"$tuple": [key, value]}))
}

pub fn validate_tags(tags: Option<Value>) -> Result<Value, String> {
    let Some(tags) = tags else { return Ok(json!({})) };
    if tags.is_null() {
        return Ok(json!({}));
    }
    let Value::Object(o) = &tags else {
        return Err(te(ht::TagError("tags must be an object of key: value".into())));
    };
    // A non-str value is refused by check_pair exactly like an invalid one ("\n" is never valid).
    let pairs: Vec<(String, String)> = o
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("\n").to_string()))
        .collect();
    Ok(to_obj(ht::validate_tags(&pairs).map_err(te)?))
}

pub fn parse_selector(text: String) -> Result<Value, String> {
    Ok(to_obj(ht::parse_selector(&text).map_err(te)?))
}

pub fn format_selector(sel: Value) -> Result<String, String> {
    Ok(ht::format_selector(&str_map(&sel, "selector")?))
}

pub fn canonical_selector(text: String) -> Result<String, String> {
    ht::canonical_selector(&text).map_err(te)
}

pub fn canonical_selectors(items: Option<Vec<String>>) -> Result<Vec<String>, String> {
    ht::canonical_selectors(&items.unwrap_or_default()).map_err(te)
}

pub fn matches(selector: Value, tags: Value) -> Result<bool, String> {
    if let (Ok(s), Ok(t)) = (str_map(&selector, "selector"), str_map(&tags, "tags")) {
        return Ok(ht::matches(&s, &t));
    }
    match (&selector, &tags) {
        (Value::Object(s), Value::Object(t)) => Ok(!s.is_empty() && s.iter().all(|(k, v)| t.get(k) == Some(v))),
        _ => Err("TypeError: not a mapping".into()),
    }
}

fn parents(v: &Value) -> Result<HashMap<String, Option<String>>, String> {
    let Value::Object(o) = v else { return Err("TypeError: parent_of is not a mapping".into()) };
    Ok(o.iter().map(|(k, p)| (k.clone(), p.as_str().map(str::to_string))).collect())
}

pub fn group_distances(parent_of: Value, direct_groups: Vec<String>) -> Result<Value, String> {
    let d = ht::group_distances(&parents(&parent_of)?, &direct_groups);
    Ok(Value::Object(d.into_iter().map(|(g, n)| (g, json!(n))).collect::<Map<_, _>>()))
}

pub fn effective_tags(
    own: Value,
    direct_groups: Vec<String>,
    parent_of: Value,
    group_tags: Value,
    group_names: Option<Value>,
) -> Result<Value, String> {
    let own = str_map(&own, "own")?;
    let Value::Object(gt) = &group_tags else { return Err("TypeError: group_tags is not a mapping".into()) };
    let mut gtags = HashMap::new();
    for (g, t) in gt {
        // `group_tags.get(gid) or {}`: None and {} both mean "no tags".
        let m = if t.is_null() { BTreeMap::new() } else { str_map(t, "group tags")? };
        gtags.insert(g.clone(), m);
    }
    let names: HashMap<String, String> = match group_names {
        Some(Value::Object(o)) => o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect(),
        _ => HashMap::new(),
    };
    let (tags, source) = ht::effective_tags(&own, &direct_groups, &parents(&parent_of)?, &gtags, &names);
    let source: Map<String, Value> = source.into_iter().map(|(k, v)| (k, v.map_or(Value::Null, Value::String))).collect();
    Ok(json!({"$tuple": [to_obj(tags), Value::Object(source)]}))
}
