//! app/_alerts.py: best-effort security alerts through automation-service.

use crate::S;
use serde_json::json;
use std::time::Duration;

pub async fn fire_security_alert(
    s: &S,
    severity: &str,
    title: &str,
    message: &str,
    source_type: &str,
    source_id: Option<&str>,
) {
    let Ok(tok) = sr_servicetoken::mint(
        crate::SERVICE,
        "automation-service",
        &s.cfg.service_jwt_secret,
        sr_servicetoken::DEFAULT_TTL_SECONDS,
        None,
    ) else {
        return;
    };
    let mut rb = s
        .http
        .post(format!(
            "{}/api/v1/internal/notifications",
            s.cfg.automation_service_url
        ))
        .timeout(Duration::from_secs(5))
        .header("X-Service-Token", tok)
        .json(&json!({"severity": severity, "title": title, "message": message,
                      "source_type": source_type, "source_id": source_id}));
    if let Ok(Some((k, v))) = sr_servicetoken::signed::caller_header(
        crate::SERVICE,
        sr_servicetoken::signed::AUTOMATION_INTERNAL_AUDIENCE,
        &s.cfg.identity_signing_key,
        None,
    ) {
        rb = rb.header(k, v);
    }
    if rb.send().await.is_err() {
        tracing::warn!("security alert dispatch failed: {title}");
    }
}
