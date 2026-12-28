//! Calls to identity-service, inventory-service and recording-service, as the Python
//! service makes them (same paths, same query strings, same tokens), plus the audit forwarder.

use crate::fapi::Fail;
use crate::pyval;
use crate::S;
use serde_json::{json, Map, Value};
use std::time::Duration;

/// An upstream call that did not produce JSON the caller can use.
#[derive(Debug)]
pub enum UpErr {
    /// HTTP status >= 400. Python raised `HTTPException(status, detail=resp.text)`.
    Status(u16, String),
    /// httpx raised (connect, timeout, bad JSON ...).
    Transport(String),
}

impl UpErr {
    /// The route-level view: a status passes through as `HTTPException`, a transport failure is
    /// an unhandled exception (Python: plain-text 500).
    pub fn into_fail(self) -> Fail {
        match self {
            UpErr::Status(s, t) => Fail::Http(s, t),
            UpErr::Transport(e) => {
                tracing::error!("upstream call failed: {e}");
                Fail::Unhandled
            }
        }
    }
}

pub fn service_token(s: &S, audience: &str, subject: Option<&str>) -> String {
    let sub = subject.filter(|x| !x.is_empty());
    sr_servicetoken::mint("terminal-service", audience, &s.cfg.service_jwt_secret, 60, sub)
        .unwrap_or_default()
}

/// What is safe to put into an upstream URL path: ids, not paths. A value with `/`, `?`, `#`,
/// `%`, control characters or dot segments would change WHICH upstream route gets called.
pub fn safe_path_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 256
        && v != "."
        && v != ".."
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@' | '~'))
}

fn query_string(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        ser.append_pair(k, v);
    }
    format!("?{}", ser.finish())
}

async fn finish(resp: reqwest::Response) -> Result<Value, UpErr> {
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| UpErr::Transport(e.to_string()))?;
    if status >= 400 {
        return Err(UpErr::Status(status, text));
    }
    pyval::loads(text.as_bytes()).map_err(|_| UpErr::Transport("upstream sent invalid JSON".into()))
}

/// `GET {identity}/api/v1{path}`; service token audience identity-service.
pub async fn identity_get(s: &S, path: &str, params: &[(&str, &str)]) -> Result<Value, UpErr> {
    let url = format!(
        "{}/api/v1{}{}",
        s.cfg.identity_url,
        path,
        query_string(params)
    );
    let resp = s
        .http
        .get(url)
        .timeout(Duration::from_secs(5))
        .header("X-Service-Token", service_token(s, "identity-service", None))
        .send()
        .await
        .map_err(|e| UpErr::Transport(e.to_string()))?;
    finish(resp).await
}

/// `GET {inventory}/api/v1{path}`. `subject` is the end user, signed into the token. Host reads
/// also carry terminal-service's own Ed25519 read proof, credential secret reads the credential
/// proof (exactly the headers libs/servicetoken adds).
pub async fn inventory_get(s: &S, path: &str, subject: Option<&str>) -> Result<Value, UpErr> {
    let url = format!("{}/api/v1{}", s.cfg.inventory_url, path);
    let mut req = s
        .http
        .get(url)
        .timeout(Duration::from_secs(5))
        .header(
            "X-Service-Token",
            service_token(s, "inventory-service", subject),
        );
    let key = &s.cfg.terminal_signing_key;
    let sub = subject.filter(|x| !x.is_empty());
    if !key.is_empty() {
        if path.starts_with("/internal/credentials/") && path.ends_with("/secret") {
            if let Ok(t) = sr_servicetoken::signed::mint_signed(
                "terminal-service",
                sr_servicetoken::signed::CREDENTIAL_AUDIENCE,
                key,
                sub,
                &[],
            ) {
                req = req.header(sr_servicetoken::signed::HEADER, t);
            }
        }
        if path.starts_with("/hosts") {
            if let Ok(Some((h, t))) = sr_servicetoken::reader::read_header(
                "terminal-service",
                "inventory-service",
                key,
                sub,
            ) {
                req = req.header(h, t);
            }
        }
    }
    let resp = req
        .send()
        .await
        .map_err(|e| UpErr::Transport(e.to_string()))?;
    finish(resp).await
}

/// Terminal's own audit failure.
#[derive(Debug)]
pub struct AuditWriteError(pub String);

/// `audit.log_action`: forward one entry to identity-service's hash-chained audit log.
/// `critical` makes a failure an error instead of a log line.
#[allow(clippy::too_many_arguments)]
pub async fn log_action(
    s: &S,
    user_id: Option<&str>,
    username: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: Value,
    ip_address: &str,
    session_id: Option<&str>,
    result: Option<&str>,
    critical: bool,
) -> Result<(), AuditWriteError> {
    let details = match details {
        Value::Null => Value::Object(Map::new()),
        v => v,
    };
    let payload = json!({
        "user_id": user_id, "username": username, "action": action,
        "resource_type": resource_type, "resource_id": resource_id,
        "details": details, "ip_address": ip_address, "session_id": session_id, "result": result,
    });
    let sent = async {
        let resp = s
            .http
            .post(format!("{}/api/v1/internal/audit", s.cfg.identity_url))
            .timeout(Duration::from_secs(3))
            .header("X-Service-Token", service_token(s, "identity-service", None))
            .json(&payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        resp.error_for_status().map(|_| ()).map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = sent {
        tracing::error!(action = action, resource_id = resource_id, error = %e,
            "audit: failed to forward entry to identity-service");
        if critical {
            return Err(AuditWriteError(format!(
                "could not record audit entry for '{action}'; refusing to proceed"
            )));
        }
    }
    Ok(())
}

/// Convenience for the common non-critical call.
#[allow(clippy::too_many_arguments)]
pub async fn audit(
    s: &S,
    user_id: &str,
    username: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    details: Value,
    ip: &str,
    session_id: Option<&str>,
    result: &str,
) {
    let _ = log_action(
        s,
        Some(user_id),
        username,
        action,
        resource_type,
        resource_id,
        details,
        ip,
        session_id,
        Some(result),
        false,
    )
    .await;
}
