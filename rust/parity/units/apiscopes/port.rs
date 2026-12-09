//! Wrapper over rust/crates/sr-apiscopes.
#![forbid(unsafe_code)]

pub fn required_scope(segment: String, method: String, path: String) -> Result<Option<String>, String> {
    Ok(sr_apiscopes::required_scope(&segment, &method, &path).map(str::to_string))
}

pub fn scope_allows(scopes: Vec<String>, segment: String, method: String, path: String) -> Result<bool, String> {
    Ok(sr_apiscopes::scope_allows(&scopes, &segment, &method, &path))
}

pub fn validate_agent_scopes(scopes: Vec<String>) -> Result<Vec<String>, String> {
    Ok(sr_apiscopes::validate_agent_scopes(&scopes))
}

pub fn has_legacy_scopes(scopes: Option<Vec<String>>) -> Result<bool, String> {
    Ok(sr_apiscopes::has_legacy_scopes(scopes.as_deref()))
}
