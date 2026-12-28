//! Wrapper over rust/crates/sr-mcpsettings.
#![forbid(unsafe_code)]

use serde_json::Value;

pub fn defaults() -> Result<Value, String> {
    Ok(sr_mcpsettings::defaults())
}

pub fn normalize(raw: Value) -> Result<Value, String> {
    Ok(sr_mcpsettings::normalize(&raw))
}

pub fn clean_template_ids(ids: Vec<Value>) -> Result<Vec<String>, String> {
    Ok(sr_mcpsettings::clean_template_ids(&ids))
}

pub fn public_policy(settings: Value) -> Result<Value, String> {
    Ok(sr_mcpsettings::public_policy(&settings))
}

pub fn run_template_id(method: String, path: String) -> Result<Option<String>, String> {
    Ok(sr_mcpsettings::run_template_id(&method, &path))
}

pub fn template_allowed(settings: Value, template_id: String) -> Result<bool, String> {
    Ok(sr_mcpsettings::template_allowed(&settings, &template_id))
}
