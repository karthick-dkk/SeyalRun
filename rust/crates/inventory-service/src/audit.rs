//! app/audit.py: forwards audit entries to identity-service's hash-chained log.

use crate::state::AppState;
use serde_json::{json, Value};
use std::time::Duration;

/// `AuditWriteError`: the entry could not be recorded and the caller asked for that to be fatal.
#[derive(Debug)]
pub struct AuditWriteError;

#[derive(Default)]
pub struct Entry<'a> {
    pub user_id: Option<&'a str>,
    pub username: &'a str,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub details: Option<Value>,
    pub ip_address: &'a str,
    pub session_id: Option<&'a str>,
    pub result: Option<&'a str>,
    pub critical: bool,
}

pub async fn log_action(s: &AppState, e: Entry<'_>) -> Result<(), AuditWriteError> {
    let payload = json!({
        "user_id": e.user_id,
        "username": e.username,
        "action": e.action,
        "resource_type": e.resource_type,
        "resource_id": e.resource_id,
        "details": e.details.unwrap_or_else(|| json!({})),
        "ip_address": e.ip_address,
        "session_id": e.session_id,
        "result": e.result,
    });
    let sent = s
        .http
        .post(format!("{}/api/v1/internal/audit", s.cfg.identity_service_url))
        .header("X-Service-Token", s.token("identity-service"))
        .timeout(Duration::from_secs(3))
        .json(&payload)
        .send()
        .await;
    let failed = match sent {
        Ok(r) => r.error_for_status().err().map(|e| e.to_string()),
        Err(e) => Some(e.without_url().to_string()),
    };
    if let Some(err) = failed {
        tracing::error!(target: "app.audit", action = e.action, resource_id = e.resource_id, error = %err, "audit: failed to forward entry to identity-service");
        if e.critical {
            return Err(AuditWriteError);
        }
    }
    Ok(())
}
