//! Wrapper over rust/crates/sr-adminapproval.
#![forbid(unsafe_code)]

use serde_json::Value;

pub fn is_admin_role(role: Option<String>) -> Result<bool, String> {
    Ok(sr_adminapproval::is_admin_role(role.as_deref()))
}

pub fn waiver(skipped: Value) -> Result<Value, String> {
    sr_adminapproval::waiver_value(&skipped)
}
