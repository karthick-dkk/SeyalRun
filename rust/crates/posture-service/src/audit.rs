//! Forwards audit entries to identity-service's shared audit table (app/audit.py).

use crate::pyval;
use crate::state::AppState;
use serde_json::{json, Value};
use std::time::Duration;

pub struct AuditWriteError;

#[allow(clippy::too_many_arguments)]
pub async fn log_action(
    s: &AppState,
    user_id: Option<&str>,
    username: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: Value,
    ip_address: &str,
    result: Option<&str>,
    critical: bool,
) -> Result<(), AuditWriteError> {
    let token = s.mint("identity-service", None);
    let payload = json!({
        "user_id": user_id.filter(|u| !u.is_empty()),
        "username": username,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details,
        "ip_address": ip_address,
        "session_id": Value::Null,
        "result": result,
    });
    let r = s
        .http
        .post(format!("{}/api/v1/internal/audit", s.cfg.identity_service_url))
        .timeout(Duration::from_secs(3))
        .header("X-Service-Token", token)
        .header("content-type", "application/json")
        .body(pyval::dumps_response(&payload))
        .send()
        .await;
    let ok = matches!(&r, Ok(resp) if resp.status().is_success());
    if !ok {
        let why = match &r {
            Ok(_) => "HTTPStatusError",
            Err(e) => crate::err_name(e),
        };
        tracing::error!(target: "app.audit", "audit: failed to forward entry to identity-service: {} ({})", action, why);
        if critical {
            return Err(AuditWriteError);
        }
    }
    Ok(())
}
