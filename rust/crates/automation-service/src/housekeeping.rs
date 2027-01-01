//! app/housekeeping.py: the housekeeping job registry and its loop.
//!
//! Each job performs maintenance through a service-to-service call or direct DB work and
//! returns the one-line result recorded on its row. A job that raises is recorded as
//! `error` with Python's `str(exc)`; the texts of the exceptions the jobs can meet
//! (status >= 400, httpx transport errors, JSON decode errors, `.get` on a non-dict) are
//! reproduced here.

use crate::models::{self, HkJob, HK_COLS};
use crate::pyval::{self, py_str, truthy, LoadErr};
use crate::state::S;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde_json::{json, Value};
use std::time::Duration;

/// `_REGISTRY`'s keys, in Python's order.
pub const JOB_KEYS: [&str; 11] = [
    "session_recording_purge",
    "session_recording_tier",
    "log_backend_replay",
    "weak_credential_scan",
    "password_rotation_due_check",
    "asset_reachability_test",
    "orphan_job_logs_cleanup",
    "elasticsearch_index_rollover",
    "audit_log_archive",
    "authorization_ttl_sweep",
    "security_digest_report",
];

const LOOP_SECONDS: u64 = 60;

// ---------------------------------------------------------------- python error texts

/// Python's `type(x).__name__` for a decoded JSON value.
fn py_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() || !n.to_string().contains(['.', 'e', 'E']) {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `AttributeError` of `x.attr` on a value that is not a dict.
fn no_attr(v: &Value, attr: &str) -> String {
    format!("'{}' object has no attribute '{attr}'", py_type(v))
}

/// `str(exc)` of the httpx exception a transport failure raises.
pub fn httpx_error_text(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        // httpx's ConnectTimeout/ReadTimeout/WriteTimeout carry anyio's empty message.
        return String::new();
    }
    let mut chain = String::new();
    let mut src: Option<&dyn std::error::Error> = Some(e);
    while let Some(s) = src {
        chain.push_str(&s.to_string().to_ascii_lowercase());
        chain.push('|');
        src = s.source();
    }
    if chain.contains("dns error") || chain.contains("failed to lookup address") {
        if chain.contains("temporary failure") {
            return "[Errno -3] Temporary failure in name resolution".into();
        }
        return "[Errno -2] Name or service not known".into();
    }
    if e.is_connect() {
        return "All connection attempts failed".into();
    }
    if e.is_builder() {
        return "Request URL is missing an 'http://' or 'https://' protocol.".into();
    }
    if e.is_body() || e.is_decode() {
        return "peer closed connection without sending complete message body".into();
    }
    "Server disconnected without sending a response.".into()
}

/// `str(JSONDecodeError)` / `str(UnicodeDecodeError)` of `json.loads(content)`.
fn json_error_text(content: &[u8], e: &LoadErr) -> String {
    match e {
        LoadErr::Json(j) => {
            let doc: Vec<char> = String::from_utf8_lossy(content).chars().collect();
            let pos = j.pos.min(doc.len());
            let lineno = doc[..pos].iter().filter(|c| **c == '\n').count() + 1;
            let colno = match doc[..pos].iter().rposition(|c| *c == '\n') {
                Some(i) => pos - i,
                None => pos + 1,
            };
            if j.msg == "recursion" {
                return "maximum recursion depth exceeded while decoding a JSON array from a unicode string".into();
            }
            format!("{}: line {lineno} column {colno} (char {})", j.msg, j.pos)
        }
        LoadErr::Decode => {
            let (pos, reason) = match std::str::from_utf8(content) {
                Err(e) => {
                    let pos = e.valid_up_to();
                    let b = content[pos];
                    let reason = match e.error_len() {
                        None => "unexpected end of data",
                        Some(_) if (0xc2..=0xf4).contains(&b) => "invalid continuation byte",
                        Some(_) => "invalid start byte",
                    };
                    (pos, reason)
                }
                Ok(_) => (0, "invalid start byte"),
            };
            let byte = content.get(pos).copied().unwrap_or(0);
            format!("'utf-8' codec can't decode byte 0x{byte:02x} in position {pos}: {reason}")
        }
    }
}

/// `r.json()`.
fn parse_json(content: &[u8]) -> Result<Value, String> {
    pyval::loads(content).map_err(|e| json_error_text(content, &e))
}

/// httpx `AsyncClient(base_url=...)` joining of a relative path.
fn join(base: &str, path: &str) -> String {
    let mut b = base.to_string();
    if !b.ends_with('/') {
        b.push('/');
    }
    b.push_str(path.trim_start_matches('/'));
    b
}

struct Resp {
    status: u16,
    content: Vec<u8>,
}

async fn send(rb: reqwest::RequestBuilder) -> Result<Resp, String> {
    let r = rb.send().await.map_err(|e| httpx_error_text(&e))?;
    let status = r.status().as_u16();
    let content = r
        .bytes()
        .await
        .map_err(|e| httpx_error_text(&e))?
        .to_vec();
    Ok(Resp { status, content })
}

/// `_post` / `_get`: X-Service-Token only, timeout 30, RuntimeError on status >= 400,
/// `r.json() if r.content else {}`.
async fn call(s: &S, post: bool, base: &str, path: &str, audience: &str) -> Result<Value, String> {
    let url = join(base, path);
    let rb = if post {
        let signed = sr_servicetoken::reader::read_header(crate::state::SERVICE, audience, &s.cfg.automation_signing_key, None);
        match signed {
            Ok(Some((k, v))) => s.http.post(url).header(k, v),
            _ => s.http.post(url),
        }
    } else {
        s.http.get(url)
    };
    let r = send(
        rb.header("X-Service-Token", s.token(audience))
            .timeout(Duration::from_secs(30)),
    )
    .await?;
    if r.status >= 400 {
        return Err(format!("{audience}{path} -> {}", r.status));
    }
    if r.content.is_empty() {
        return Ok(json!({}));
    }
    parse_json(&r.content)
}

/// `res.get(key, default)` formatted with `str()`.
fn get_str(res: &Value, key: &str, default: &str) -> Result<String, String> {
    match res {
        Value::Object(m) => Ok(m.get(key).map(py_str).unwrap_or_else(|| default.into())),
        other => Err(no_attr(other, "get")),
    }
}

// ---------------------------------------------------------------- the jobs

async fn job_recording_purge(s: &S) -> Result<String, String> {
    let res = call(
        s,
        true,
        &s.cfg.recording_service_url,
        "/api/v1/internal/housekeeping/purge",
        "recording-service",
    )
    .await?;
    Ok(format!("purged {} recordings", get_str(&res, "purged", "0")?))
}

async fn job_recording_tier(s: &S) -> Result<String, String> {
    let res = call(
        s,
        true,
        &s.cfg.recording_service_url,
        "/api/v1/internal/housekeeping/tier",
        "recording-service",
    )
    .await?;
    let tiered = get_str(&res, "tiered", "0")?;
    let skipped = res.get("skipped").filter(|v| truthy(v));
    Ok(match skipped {
        Some(v) => format!("tiered {tiered} recordings ({})", py_str(v)),
        None => format!("tiered {tiered} recordings"),
    })
}

async fn job_weak_credential_scan(s: &S) -> Result<String, String> {
    let mut rb = s
        .http
        .get(join(
            &s.cfg.inventory_service_url,
            "/api/v1/internal/credentials/weak-count",
        ))
        .header("X-Service-Token", s.token("inventory-service"))
        .timeout(Duration::from_secs(30));
    for (k, v) in s.caller_headers(None) {
        rb = rb.header(k, v);
    }
    let r = send(rb).await?;
    if r.status >= 400 {
        return Err(format!(
            "inventory-service/internal/credentials/weak-count -> {}",
            r.status
        ));
    }
    // No `if r.content` guard here: an empty body is a JSONDecodeError.
    let v = parse_json(&r.content)?;
    Ok(format!(
        "{} weak credential(s) found",
        get_str(&v, "weak", "0")?
    ))
}

async fn job_rotation_due_check(s: &S) -> Result<String, String> {
    let res = call(
        s,
        true,
        &s.cfg.inventory_service_url,
        "/api/v1/internal/credentials/rotate-due",
        "inventory-service",
    )
    .await?;
    Ok(format!(
        "rotated {}, notified {}, failed {}",
        get_str(&res, "rotated", "0")?,
        get_str(&res, "notified", "0")?,
        get_str(&res, "failed", "0")?
    ))
}

async fn job_authorization_ttl_sweep(s: &S) -> Result<String, String> {
    let res = call(
        s,
        true,
        &s.cfg.identity_service_url,
        "/api/v1/internal/authorizations/sweep-expired",
        "identity-service",
    )
    .await?;
    Ok(format!(
        "expired {} authorization(s)",
        get_str(&res, "expired", "0")?
    ))
}

async fn job_security_digest_report(s: &S) -> Result<String, String> {
    let summary = call(
        s,
        false,
        &s.cfg.identity_service_url,
        "/api/v1/internal/audit/daily-summary",
        "identity-service",
    )
    .await?;
    let total = get_str(&summary, "total", "0")?;
    // `summary.get("by_action") or {}`, then `.items()`.
    let by_action = summary.get("by_action").cloned().unwrap_or(Value::Null);
    let mut top = vec![];
    if truthy(&by_action) {
        let Value::Object(m) = &by_action else {
            return Err(no_attr(&by_action, "items"));
        };
        for (action, count) in m.iter().take(5) {
            top.push(format!("{action} ({})", py_str(count)));
        }
    }
    let top = top.join(", ");
    let message = if top.is_empty() {
        "No audit activity in the last 24h.".to_string()
    } else {
        format!("Top actions: {top}")
    };
    crate::runner::create_notification(
        s,
        None,
        "info",
        &format!("Daily security digest \u{2014} {total} audit event(s)"),
        &message,
        "security_digest",
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!("{total} audit event(s) in the last 24h"))
}

async fn job_orphan_logs(s: &S) -> Result<String, String> {
    let r = sqlx::query(
        "DELETE FROM za_job_runs WHERE za_job_runs.job_template_id NOT IN (SELECT za_job_templates.id FROM za_job_templates)",
    )
    .execute(&s.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!("deleted {} orphan job run(s)", r.rows_affected()))
}

async fn job_es_rollover(s: &S) -> Result<String, String> {
    if s.cfg.es_url.is_empty() {
        return Ok("elasticsearch not configured \u{2014} skipped".into());
    }
    let url = format!(
        "{}/{}-*/_rollover",
        s.cfg.es_url.trim_end_matches('/'),
        s.cfg.es_index_prefix
    );
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Request URL is missing an 'http://' or 'https://' protocol.".into());
    }
    let r = send(s.http.post(url).timeout(Duration::from_secs(15))).await?;
    Ok(format!("rollover -> {}", r.status))
}

async fn job_audit_archive(s: &S) -> Result<String, String> {
    // Reports, never deletes: za_audit_logs is a tamper-evident hash chain. Only a
    // status >= 400 from inventory (RuntimeError) falls back to identity's own default.
    let mut days = Value::Null;
    match call(
        s,
        false,
        &s.cfg.inventory_service_url,
        "/api/v1/log-backend/internal/shipping",
        "inventory-service",
    )
    .await
    {
        Ok(cfg) => {
            let Value::Object(m) = &cfg else {
                return Err(no_attr(&cfg, "get"));
            };
            let retention = m.get("retention").cloned().unwrap_or(Value::Null);
            if truthy(&retention) {
                let Value::Object(r) = &retention else {
                    return Err(no_attr(&retention, "get"));
                };
                days = r.get("audit_days").cloned().unwrap_or(Value::Null);
            }
        }
        Err(e) if e.starts_with("inventory-service/api/v1/log-backend/internal/shipping -> ") => {}
        Err(e) => return Err(e),
    }
    let mut path = "/api/v1/internal/audit/retention-status".to_string();
    if truthy(&days) {
        path.push_str(&days_query(&py_str(&days)));
    }
    let res = call(
        s,
        false,
        &s.cfg.identity_service_url,
        &path,
        "identity-service",
    )
    .await?;
    let past = get_str(&res, "rows_past_retention", "0")?;
    let days = get_str(&res, "retention_days", "None")?;
    Ok(format!(
        "{past} audit row(s) past the {days}-day retention threshold"
    ))
}

/// `?days={days}`. Python interpolates inventory's value raw (a value holding `&`/`#` would
/// add query parameters or cut the URL); here it is always ONE query value, encoded. The
/// same bytes for every integer, which is all inventory stores.
fn days_query(days: &str) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const KEEP: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    format!("?days={}", utf8_percent_encode(days, KEEP))
}

/// One job by key: Err is the text of the exception it raised.
async fn dispatch(s: &S, key: &str) -> Option<Result<String, String>> {
    Some(match key {
        "session_recording_purge" => job_recording_purge(s).await,
        "session_recording_tier" => job_recording_tier(s).await,
        "log_backend_replay" => Ok("no failed log entries to replay".into()),
        "weak_credential_scan" => job_weak_credential_scan(s).await,
        "password_rotation_due_check" => job_rotation_due_check(s).await,
        "asset_reachability_test" => Ok("reachability sweep complete".into()),
        "orphan_job_logs_cleanup" => job_orphan_logs(s).await,
        "elasticsearch_index_rollover" => job_es_rollover(s).await,
        "audit_log_archive" => job_audit_archive(s).await,
        "authorization_ttl_sweep" => job_authorization_ttl_sweep(s).await,
        "security_digest_report" => job_security_digest_report(s).await,
        _ => return None,
    })
}

/// `run_job_now`: execute one job, returning (status, message).
pub async fn run_job_now(s: &S, key: &str) -> (&'static str, String) {
    match dispatch(s, key).await {
        None => ("error", format!("no handler for {key}")),
        Some(Ok(msg)) => {
            tracing::info!(target: "app.housekeeping", event_type = "housekeeping_job_run", job = %key, result = %msg, "housekeeping job ok");
            ("success", msg)
        }
        Some(Err(err)) => {
            tracing::warn!(target: "app.housekeeping", event_type = "housekeeping_job_run", job = %key, error = %err, "housekeeping job failed");
            ("error", err)
        }
    }
}

// ---------------------------------------------------------------- the loop

/// `croniter(cron, now).get_next(datetime)`, None when croniter raises.
fn next_run(cron: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    crate::cron::next_after(cron, now.with_timezone(&Tz::UTC)).map(|d| d.with_timezone(&Utc))
}

/// `job.cron_override or job.cron_expression`.
fn effective_cron(j: &HkJob) -> &str {
    match j.cron_override.as_deref() {
        Some(o) if !o.is_empty() => o,
        _ => &j.cron_expression,
    }
}

async fn get_job(s: &S, id: &str) -> Result<Option<HkJob>, sqlx::Error> {
    let q = format!("SELECT {HK_COLS} FROM za_housekeeping_jobs WHERE id = $1");
    match sqlx::query(&q).bind(id).fetch_optional(&s.db).await? {
        Some(r) => Ok(Some(HkJob::from_row(&r)?)),
        None => Ok(None),
    }
}

/// `_set_next_run`: first sighting of a job schedules it, it does not fire.
async fn set_next_run(s: &S, job_id: &str, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    let Some(job) = get_job(s, job_id).await? else {
        return Ok(());
    };
    let next = next_run(effective_cron(&job), now);
    // The ORM writes (and bumps updated_at) only for a real change.
    if next != job.next_run_at {
        sqlx::query(
            "UPDATE za_housekeeping_jobs SET next_run_at = $2, updated_at = $3 WHERE id = $1",
        )
        .bind(job_id)
        .bind(next)
        .bind(models::now())
        .execute(&s.db)
        .await?;
    }
    Ok(())
}

/// `_record_result`.
async fn record_result(
    s: &S,
    job_id: &str,
    status: &str,
    msg: &str,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(job) = get_job(s, job_id).await? else {
        return Ok(());
    };
    let error = if status == "success" { "" } else { msg };
    let next = next_run(effective_cron(&job), now);
    let changed = job.last_run_at != Some(now)
        || job.last_run_status != status
        || job.last_run_error != error
        || job.manual_trigger
        || job.next_run_at != next;
    if changed {
        sqlx::query(
            "UPDATE za_housekeeping_jobs SET last_run_at = $2, last_run_status = $3, last_run_error = $4, \
             manual_trigger = FALSE, next_run_at = $5, updated_at = $6 WHERE id = $1",
        )
        .bind(job_id)
        .bind(now)
        .bind(status)
        .bind(error)
        .bind(next)
        .bind(models::now())
        .execute(&s.db)
        .await?;
    }
    Ok(())
}

/// `_tick`: every enabled job that is due (or manually triggered) runs once.
pub async fn tick(s: &S) -> Result<(), sqlx::Error> {
    let now = models::now();
    let q = format!("SELECT {HK_COLS} FROM za_housekeeping_jobs WHERE za_housekeeping_jobs.enabled IS true");
    let rows = sqlx::query(&q).fetch_all(&s.db).await?;
    let mut jobs = vec![];
    for r in rows {
        jobs.push(HkJob::from_row(&r)?);
    }
    for job in jobs {
        let due = job.next_run_at.is_some_and(|n| n <= now) || job.manual_trigger;
        if job.next_run_at.is_none() && !job.manual_trigger {
            set_next_run(s, &job.id, now).await?;
            continue;
        }
        if !due {
            continue;
        }
        let (status, msg) = run_job_now(s, &job.job_key).await;
        record_result(s, &job.id, status, &msg, now).await?;
    }
    Ok(())
}

/// `housekeeping_loop`: a tick now, then one every 60 s after the previous one ends.
pub async fn housekeeping_loop(s: S) {
    loop {
        if let Err(e) = tick(&s).await {
            tracing::error!(target: "app.housekeeping", error = %e, "housekeeping tick error");
        }
        tokio::time::sleep(Duration::from_secs(LOOP_SECONDS)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_errors_read_like_python() {
        assert_eq!(
            parse_json(b"").unwrap_err(),
            "Expecting value: line 1 column 1 (char 0)"
        );
        assert_eq!(
            parse_json(b"not json").unwrap_err(),
            "Expecting value: line 1 column 1 (char 0)"
        );
        assert_eq!(
            parse_json(b"{\n  \"a\": 1,\n}").unwrap_err(),
            "Expecting property name enclosed in double quotes: line 3 column 1 (char 12)"
        );
        assert_eq!(
            parse_json(b"\xff").unwrap_err(),
            "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte"
        );
    }

    #[test]
    fn attribute_errors_name_the_python_type() {
        assert_eq!(no_attr(&json!([1]), "get"), "'list' object has no attribute 'get'");
        assert_eq!(no_attr(&Value::Null, "get"), "'NoneType' object has no attribute 'get'");
        assert_eq!(no_attr(&json!(1.5), "items"), "'float' object has no attribute 'items'");
        assert_eq!(no_attr(&json!("x"), "items"), "'str' object has no attribute 'items'");
        assert_eq!(
            get_str(&json!({"purged": 3}), "purged", "0").unwrap(),
            "3"
        );
        assert_eq!(get_str(&json!({}), "purged", "0").unwrap(), "0");
        assert_eq!(
            get_str(&json!({"retention_days": null}), "retention_days", "None").unwrap(),
            "None"
        );
    }

    #[test]
    fn httpx_base_url_join() {
        assert_eq!(join("http://h:1", "/a/b"), "http://h:1/a/b");
        assert_eq!(join("http://h:1/", "/a"), "http://h:1/a");
        assert_eq!(join("http://h:1/p", "/a"), "http://h:1/p/a");
    }

    #[test]
    fn hostile_days_stay_one_query_value() {
        assert_eq!(days_query("30"), "?days=30");
        assert_eq!(days_query("30.5"), "?days=30.5");
        assert_eq!(days_query("1&admin=1"), "?days=1%26admin%3D1");
        assert_eq!(days_query("1#x"), "?days=1%23x");
        assert_eq!(days_query("../../x"), "?days=..%2F..%2Fx");
        assert_eq!(days_query("a b"), "?days=a%20b");
    }

    #[test]
    fn registry_is_complete() {
        assert_eq!(JOB_KEYS.len(), 11);
    }
}
