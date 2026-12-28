//! Wrapper over rust/crates/sr-modules (the pure part of libs/modules; `ModuleState` stays Python).
#![forbid(unsafe_code)]

use serde_json::{json, Value};

fn st(state: Option<Value>) -> Value {
    state.unwrap_or(Value::Null)
}

pub fn module_for(path: String) -> Result<Option<String>, String> {
    Ok(sr_modules::module_for(&path).map(str::to_string))
}

pub fn disabled_keys(state: Option<Value>) -> Result<Value, String> {
    // Python returns a frozenset; the tool encodes it as {"$set": [...]} in sorted order.
    let mut keys = sr_modules::disabled_keys(&st(state))?;
    keys.sort();
    Ok(json!({"$set": keys}))
}

pub fn is_enabled(state: Option<Value>, key: String) -> Result<bool, String> {
    sr_modules::is_enabled(&st(state), &key)
}

pub fn refusal(state: Option<Value>, path: String) -> Result<Option<Value>, String> {
    sr_modules::refusal(&st(state), &path)
}

pub fn nav_flags(state: Option<Value>) -> Result<Value, String> {
    sr_modules::nav_flags(&st(state))
}

pub fn set_enabled(state: Option<Value>, key: String, enabled: bool, by: String, at: String, reason: String) -> Result<Value, String> {
    sr_modules::set_enabled(&st(state), &key, enabled, &json!(by), &json!(at), &json!(reason))
}

pub fn describe(state: Option<Value>) -> Result<Vec<Value>, String> {
    sr_modules::describe(&st(state))
}
