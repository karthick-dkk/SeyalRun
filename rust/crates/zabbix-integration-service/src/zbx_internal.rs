//! Zabbix API calls posture-service needs around a patch rollout
//! (app/api/zabbix_internal.py). Internal only (service token). Maintenance is opened "with
//! data collection" so items keep flowing; only alerting is suppressed. SeyalRun ends only
//! maintenances it created itself.

use crate::deps::Deps;
use crate::fapi::{
    check_bounds, check_int_query, check_str_len, http, json_response, missing_query,
    model_input_error, read_body, Body_, Fail, Fields, Res, VErr,
};
use crate::pyval::{py_int, py_str, truthy};
use crate::state::{err_name, S};
use crate::{seg, Ctx};
use axum::response::Response;
use serde_json::{json, Value};
use std::time::Duration;

const NAME_PREFIX: &str = "SeyalRun patch ";

/// One Zabbix JSON-RPC call with the console's (or .env's) credentials.
async fn rpc(s: &S, method: &str, params: Value) -> Res<Value> {
    let (url, token) = s.zabbix_creds().await?;
    if url.is_empty() || token.is_empty() {
        return http(424, "Zabbix API is not configured");
    }
    let mut base = url.trim_end_matches('/').to_string();
    if !base.ends_with("/api_jsonrpc.php") {
        base.push_str("/api_jsonrpc.php");
    }
    let body = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": 1});
    let failed =
        |name: &str| -> Res<Value> { http(502, format!("Zabbix API call failed ({name})")) };
    let resp = match s
        .http
        .post(&base)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(crate::pyval::dumps_db(&body))
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return failed(err_name(&e)),
    };
    if !resp.status().is_success() {
        return failed("HTTPStatusError");
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return failed(err_name(&e)),
    };
    let Ok(data) = crate::pyval::loads(&bytes) else {
        return failed("JSONDecodeError");
    };
    let Value::Object(data) = data else {
        return Err(Fail::Unhandled);
    };
    if let Some(err) = data.get("error") {
        let err = if truthy(err) { err.clone() } else { json!({}) };
        let Value::Object(err) = err else {
            return Err(Fail::Unhandled);
        };
        let pick = match err.get("data").filter(|v| truthy(v)) {
            Some(d) => d.clone(),
            None => err.get("message").cloned().unwrap_or(Value::Null),
        };
        let text: String = py_str(&pick).chars().take(200).collect();
        return http(502, format!("Zabbix {method}: {text}"));
    }
    Ok(data.get("result").cloned().unwrap_or(Value::Null))
}

async fn zabbix_hostid(s: &S, host_id: &str) -> Res<String> {
    let resp = s
        .http
        .get(format!(
            "{}/api/v1/internal/hosts/{}",
            s.cfg.inventory_service_url,
            seg(host_id)
        ))
        .header("X-Service-Token", s.token("inventory-service"))
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    let lookup_failed = || -> Res<String> { http(502, "inventory lookup failed") };
    let Ok(resp) = resp else {
        return lookup_failed();
    };
    if !resp.status().is_success() {
        return lookup_failed();
    }
    let Ok(bytes) = resp.bytes().await else {
        return lookup_failed();
    };
    let Ok(doc) = crate::pyval::loads(&bytes) else {
        return lookup_failed();
    };
    let Value::Object(doc) = doc else {
        return Err(Fail::Unhandled);
    };
    match doc.get("zabbix_hostid") {
        Some(h) if truthy(h) => Ok(py_str(h)),
        _ => http(424, "host is not linked to a Zabbix host"),
    }
}

fn first(found: &Value) -> Res<&Value> {
    match found {
        Value::Array(a) if !a.is_empty() => Ok(&a[0]),
        _ => Err(Fail::Unhandled), // found[0] on a dict / str / number
    }
}

fn field<'a>(v: &'a Value, k: &str) -> Res<&'a Value> {
    v.as_object().and_then(|m| m.get(k)).ok_or(Fail::Unhandled)
}

pub async fn create_maintenance(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    // MaintenanceCreate
    let mut parsed = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let host_id = f.req_str("host_id", Some(1), Some(36));
        let reference = f.req_str("reference", Some(1), Some(80));
        let reference = reference.and_then(|r| {
            if r.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
                Some(r)
            } else {
                f.errs.push(
                    VErr::new(
                        "string_pattern_mismatch",
                        crate::fapi::body_loc("reference"),
                        "String should match pattern '^[A-Za-z0-9-]+$'",
                        json!(r),
                    )
                    .with_ctx(json!({"pattern": "^[A-Za-z0-9-]+$"})),
                );
                None
            }
        });
        let minutes = f.req_int_bounded("minutes", 5, 1440);
        let description = f.def_str("description", "", Some(500));
        if f.errs.is_empty() {
            parsed = Some((
                host_id.unwrap_or_default(),
                reference.unwrap_or_default(),
                minutes.unwrap_or(0),
                description.unwrap_or_default(),
            ));
        } else {
            d.errs.extend(f.errs);
        }
    }
    d.finish()?;
    let Some((host_id, reference, minutes, description)) = parsed else {
        return Err(Fail::Unhandled);
    };

    let s = &c.s;
    let hostid = zabbix_hostid(s, &host_id).await?;
    let name = format!("{NAME_PREFIX}{reference}");
    let found = rpc(
        s,
        "maintenance.get",
        json!({"output": ["maintenanceid"], "filter": {"name": [name]}}),
    )
    .await?;
    let now = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64)
        / 60
        * 60; // Zabbix rounds to minutes
    let secs = (minutes as i64) * 60;
    if truthy(&found) {
        let mid = field(first(&found)?, "maintenanceid")?.clone();
        rpc(
            s,
            "maintenance.update",
            json!({
                "maintenanceid": mid, "active_since": now, "active_till": now + secs,
                "timeperiods": [{"timeperiod_type": 0, "start_date": now, "period": secs}]}),
        )
        .await?;
        return Ok(json_response(
            201,
            &json!({"maintenance_id": mid, "reused": true}),
        ));
    }
    let desc = if description.is_empty() {
        "Opened by a SeyalRun patch rollout".to_string()
    } else {
        description
    };
    let res = rpc(
        s,
        "maintenance.create",
        json!({
            "name": name, "active_since": now, "active_till": now + secs, "maintenance_type": 0,
            "description": desc,
            "hosts": [{"hostid": hostid}],
            "timeperiods": [{"timeperiod_type": 0, "start_date": now, "period": secs}],
        }),
    )
    .await?;
    let ids = field(&res, "maintenanceids")?;
    let mid = first(ids)?.clone();
    Ok(json_response(
        201,
        &json!({"maintenance_id": mid, "reused": false}),
    ))
}

pub async fn end_maintenance(c: &Ctx, maintenance_id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.finish()?;
    if maintenance_id.is_empty() || !maintenance_id.chars().all(|ch| ch.is_ascii_digit()) {
        return http(400, "invalid maintenance id");
    }
    let s = &c.s;
    let found = rpc(
        s,
        "maintenance.get",
        json!({"output": ["maintenanceid", "name"], "maintenanceids": [maintenance_id]}),
    )
    .await?;
    if !truthy(&found) {
        return Ok(json_response(
            200,
            &json!({"ended": false, "reason": "no longer exists"}),
        ));
    }
    let name = field(first(&found)?, "name")?;
    let Value::String(name) = name else {
        return Err(Fail::Unhandled);
    };
    if !name.starts_with(NAME_PREFIX) {
        return http(403, "not a SeyalRun maintenance");
    }
    rpc(s, "maintenance.delete", json!([maintenance_id])).await?;
    Ok(json_response(200, &json!({"ended": true})))
}

pub async fn open_problems(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    // host_id: str = Query(min_length=1, max_length=36); min_severity: int = Query(3, ge=0, le=5)
    let host_id = c.query_last("host_id");
    match &host_id {
        None => d.errs.push(missing_query("host_id")),
        Some(h) => {
            if let Err(e) =
                check_str_len(h, vec![json!("query"), json!("host_id")], Some(1), Some(36))
            {
                d.errs.push(e);
            }
        }
    }
    let mut min_sev = 3i128;
    if let Some(raw) = c.query_last("min_severity") {
        match check_int_query(&raw, "min_severity").and_then(|n| {
            check_bounds(
                n,
                Some(0),
                Some(5),
                vec![json!("query"), json!("min_severity")],
                json!(raw),
            )
            .map(|_| n)
        }) {
            Ok(n) => min_sev = n,
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    let host_id = host_id.unwrap_or_default();
    let s = &c.s;
    let hostid = zabbix_hostid(s, &host_id).await?;
    let sev: Vec<i128> = (min_sev..6).collect();
    let rows = rpc(
        s,
        "problem.get",
        json!({"output": ["eventid", "objectid", "name", "severity", "clock"], "hostids": [hostid],
               "severities": sev, "recent": false}),
    )
    .await?;
    let mut problems = vec![];
    match &rows {
        v if !truthy(v) => {}
        Value::Array(a) => {
            for p in a {
                let severity = py_int(field(p, "severity")?).map_err(|_| Fail::Unhandled)?;
                problems.push(json!({
                    "event_id": field(p, "eventid")?, "trigger_id": field(p, "objectid")?,
                    "name": field(p, "name")?, "severity": severity as i64}));
            }
        }
        _ => return Err(Fail::Unhandled),
    }
    Ok(json_response(200, &json!({ "problems": problems })))
}
