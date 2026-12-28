//! Agentless self-monitoring endpoint for the Zabbix HTTP-agent template
//! (app/api/monitor.py + app/monitorlib.py). Auth: `X-Monitor-Token` must equal
//! ZABBIX_WEBHOOK_HMAC_SECRET (constant-time); the token is this endpoint's ONLY authentication.

use crate::fapi::{header_str, http, json_response, Fail, Res};
use crate::pyval::{self, is_py_space, py_str, truthy};
use crate::state::S;
use crate::webhook::digest_eq;
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::time::Duration;

const METRIC_NAMES: [&str; 3] = ["requests_total", "errors_total", "uptime_seconds"];

/// "ok" | "degraded" | "down" (or whatever the endpoint reports): `classify_health`.
pub fn classify_health(status: Option<u16>, body: &str) -> String {
    if status != Some(200) {
        return "down".into();
    }
    if let Ok(Value::Object(doc)) = pyval::loads(body.as_bytes()) {
        if let Some(st) = doc.get("status") {
            if truthy(st) {
                return py_str(st);
            }
        }
    }
    let squashed: String = body.chars().filter(|c| !is_py_space(*c)).collect();
    let t = squashed.trim_matches('"');
    if t.is_empty() {
        "down".into()
    } else {
        t.to_string()
    }
}

/// `parse_seyalrun_metrics`: a clean zero for anything missing, non-numeric or unparsable.
pub fn parse_metrics(body: &str) -> Map<String, Value> {
    let mut out: Vec<(&str, f64)> = METRIC_NAMES.iter().map(|n| (*n, 0.0)).collect();
    if let Ok(Value::Object(doc)) = pyval::loads(body.as_bytes()) {
        for (name, slot) in out.iter_mut() {
            if let Some(Value::Number(n)) = doc.get(*name) {
                slot.clone_from(&n.as_f64().unwrap_or(0.0));
            }
        }
    }
    out.into_iter()
        .map(|(k, v)| (k.to_string(), float_value(v)))
        .collect()
}

/// A float as Python prints it ("5.0", "1e+16").
pub fn float_value(f: f64) -> Value {
    serde_json::from_str::<Value>(&sr_pyjson::py_float(f)).unwrap_or(Value::Null)
}

async fn probe(s: S, svc: Value) -> Res<Value> {
    let name = svc.get("name").cloned().ok_or(Fail::Unhandled)?;
    let health_url = svc
        .get("health_url")
        .and_then(|v| v.as_str())
        .ok_or(Fail::Unhandled)?
        .to_string();
    let metrics_url = svc.get("metrics_url").cloned().unwrap_or(Value::Null);
    let has_metrics = !metrics_url.is_null();
    let mut health = "down".to_string();
    if let Ok(resp) = s
        .http
        .get(&health_url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        let code = resp.status().as_u16();
        if let Ok(b) = resp.bytes().await {
            health = classify_health(Some(code), &String::from_utf8_lossy(&b));
        }
    }
    let mut entry = Map::new();
    entry.insert("name".into(), name);
    entry.insert("health".into(), json!(health));
    entry.insert("has_metrics".into(), json!(has_metrics));
    if has_metrics {
        let mut body = String::new();
        if let Some(u) = metrics_url.as_str() {
            if let Ok(resp) = s.http.get(u).timeout(Duration::from_secs(5)).send().await {
                if resp.status() == 200 {
                    if let Ok(b) = resp.bytes().await {
                        body = String::from_utf8_lossy(&b).into_owned();
                    }
                }
            }
        }
        entry.insert("metrics".into(), Value::Object(parse_metrics(&body)));
    }
    Ok(Value::Object(entry))
}

async fn services(s: &S) -> Res<&Vec<Value>> {
    s.registry
        .get_or_try_init(|| async {
            let text = tokio::fs::read(&s.cfg.services_json).await.map_err(|e| {
                tracing::error!(target: "app.api.monitor", "service registry unreadable: {e}");
                Fail::Unhandled
            })?;
            match pyval::loads(&text) {
                Ok(Value::Object(m)) => match m.get("services") {
                    Some(Value::Array(a)) => Ok(a.clone()),
                    _ => Err(Fail::Unhandled),
                },
                _ => Err(Fail::Unhandled),
            }
        })
        .await
}

pub async fn zabbix_monitor(c: &Ctx) -> Res<Response> {
    let secret = &c.s.cfg.zabbix_webhook_hmac_secret;
    let token = header_str(&c.headers, "x-monitor-token").unwrap_or_default();
    if secret.is_empty() || !digest_eq(&token, secret)? {
        return http(401, "invalid monitor token");
    }
    let svcs = services(&c.s).await?.clone();
    let handles: Vec<_> = svcs
        .into_iter()
        .map(|svc| tokio::spawn(probe(c.s.clone(), svc)))
        .collect();
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.map_err(|_| Fail::Unhandled)??);
    }
    Ok(json_response(200, &json!({ "services": out })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_classification_like_monitorlib() {
        assert_eq!(
            classify_health(Some(200), r#"{"status": "ok", "db": true}"#),
            "ok"
        );
        assert_eq!(
            classify_health(Some(200), r#"{"status": "degraded"}"#),
            "degraded"
        );
        assert_eq!(classify_health(Some(500), r#"{"status": "ok"}"#), "down");
        assert_eq!(classify_health(None, ""), "down");
        assert_eq!(classify_health(Some(200), "ok\n"), "ok");
        assert_eq!(classify_health(Some(200), " \"ok\" \n"), "ok");
        assert_eq!(
            classify_health(Some(200), r#"{"db": true}"#),
            r#"{"db":true}"#
        );
        assert_eq!(classify_health(Some(200), ""), "down");
        assert_eq!(classify_health(Some(200), "[1, 2]"), "[1,2]");
    }

    #[test]
    fn metrics_parsing_like_monitorlib() {
        let m = |b: &str| pyval::dumps_response(&Value::Object(parse_metrics(b)));
        assert_eq!(
            m(r#"{"requests_total": 1234, "errors_total": 5, "uptime_seconds": 987.5}"#),
            r#"{"requests_total":1234.0,"errors_total":5.0,"uptime_seconds":987.5}"#
        );
        assert_eq!(
            m(r#"{"requests_total": 7}"#),
            r#"{"requests_total":7.0,"errors_total":0.0,"uptime_seconds":0.0}"#
        );
        for b in ["", "seyalrun_requests_total 7\n", "[1,2]", "null"] {
            assert_eq!(
                m(b),
                r#"{"requests_total":0.0,"errors_total":0.0,"uptime_seconds":0.0}"#
            );
        }
        assert_eq!(
            m(r#"{"requests_total": "many", "errors_total": true, "uptime_seconds": null}"#),
            r#"{"requests_total":0.0,"errors_total":0.0,"uptime_seconds":0.0}"#
        );
    }
}
