//! app/runner.py (job run lifecycle: DB record, executor dispatch, output to Redis),
//! app/integration_state.py (which executors an admin switched off) and the notification
//! writer every part of the service uses.

use crate::approval::{audit, WAIVER_PARAM};
use crate::attribution::actor_user_id;
use crate::exec::{Executor, Masker, Publisher, RunRequest};
use crate::models::{self, isoformat, new_id, now, Notification};
use crate::pyval::{dumps_db, truthy};
use crate::state::S;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::{sync::Arc, time::Duration, time::Instant};

const INTEGRATION_TTL: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------- integration_state

async fn fetch_integration_state(s: &S) -> Option<Value> {
    let r = s
        .http
        .get(format!(
            "{}/api/v1/internal/integration-state",
            s.cfg.identity_service_url
        ))
        .header("X-Service-Token", s.token("identity-service"))
        .timeout(Duration::from_secs(4))
        .send()
        .await;
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(target: "app.integration_state", "integration state fetch failed: {e}");
            return None;
        }
    };
    if r.status() != 200 {
        return None;
    }
    let b = r.bytes().await.ok()?;
    let v = crate::pyval::loads(&b).ok()?;
    // `r.json() or {}`
    Some(if truthy(&v) { v } else { json!({}) })
}

/// `get_state`: cached 30 s; a failed lookup keeps the last good answer (never "nothing is
/// disabled" once an answer exists).
pub async fn integration_state(s: &S) -> Value {
    let fresh_enough = {
        let g = s.integration.lock().unwrap_or_else(|e| e.into_inner());
        match (&g.0, &g.1) {
            (Some(at), Some(v)) if at.elapsed() < INTEGRATION_TTL => Some(v.clone()),
            _ => None,
        }
    };
    if let Some(v) = fresh_enough {
        return v;
    }
    let fresh = fetch_integration_state(s).await;
    let mut g = s.integration.lock().unwrap_or_else(|e| e.into_inner());
    match fresh {
        Some(v) => {
            g.0 = Some(Instant::now());
            g.1 = Some(v.clone());
            v
        }
        None => match &g.1 {
            Some(v) => v.clone(),
            None => json!({"disabled": {}, "config": {}}),
        },
    }
}

pub async fn executor_disabled(s: &S, name: &str) -> bool {
    let st = integration_state(s).await;
    st.get("disabled")
        .and_then(|d| d.get("executors"))
        .and_then(|e| e.as_array())
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(name)))
}

// ---------------------------------------------------------------- notifications

const SEVERITIES_NOTIFIED: [(&str, &str); 3] =
    [("success", "info"), ("failed", "critical"), ("error", "critical")];

/// `create_notification`: the in-app row, the live fan-out and the best-effort group alert.
pub async fn create_notification(
    s: &S,
    user_id: Option<&str>,
    severity: &str,
    title: &str,
    message: &str,
    source_type: &str,
    source_id: Option<&str>,
) -> Result<Notification, sqlx::Error> {
    let id = new_id();
    let created = now();
    sqlx::query(
        "INSERT INTO za_notifications (id, user_id, severity, title, message, source_type, source_id, created_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(severity)
    .bind(title)
    .bind(message)
    .bind(source_type)
    .bind(source_id)
    .bind(created)
    .execute(&s.db)
    .await?;
    let notif = Notification {
        id,
        user_id: user_id.map(str::to_string),
        severity: severity.into(),
        title: title.into(),
        message: message.into(),
        source_type: source_type.into(),
        source_id: source_id.map(str::to_string),
        read_at: None,
        created_at: Some(created),
    };
    let channel = match user_id {
        Some(u) if !u.is_empty() => format!("notifications:{u}"),
        _ => "notifications:broadcast".to_string(),
    };
    let payload = dumps_db(&json!({
        "id": notif.id, "severity": severity, "title": notif.title, "message": notif.message,
        "source_type": source_type, "source_id": source_id,
        "created_at": isoformat(created),
    }));
    // Live fan-out only: the row above is the notification.
    if s.redis.publish(&channel, &payload).await.is_err() {
        tracing::warn!(target: "app.runner", "notification fan-out failed (saved, not pushed live) notification={}", notif.id);
    }
    if let Some(u) = user_id.filter(|u| !u.is_empty()) {
        dispatch_group_alert(s, u, severity, &notif.title).await;
    }
    Ok(notif)
}

async fn dispatch_group_alert(s: &S, user_id: &str, severity: &str, title: &str) {
    let body = dumps_db(&json!({
        "user_id": user_id, "severity": severity,
        "subject": format!("SeyalRun: {title}"), "body": title,
    }));
    let r = s
        .http
        .post(format!(
            "{}/api/v1/internal/notifications/dispatch-alert",
            s.cfg.identity_service_url
        ))
        .header("X-Service-Token", s.token("identity-service"))
        .header("content-type", "application/json")
        .body(body)
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    if let Err(e) = r {
        tracing::error!(target: "app.runner", "group alert dispatch failed (non-fatal, in-app notification already succeeded): {e}");
    }
}

async fn notify_completion(
    s: &S,
    run_id: &str,
    template_name: &str,
    triggered_by: Option<&str>,
    final_status: &str,
) {
    let user_id = triggered_by.and_then(|t| t.strip_prefix("user:"));
    let Some((_, severity)) = SEVERITIES_NOTIFIED.iter().find(|(k, _)| *k == final_status) else {
        return;
    };
    let name = if template_name.is_empty() { "Job" } else { template_name };
    if let Err(e) = create_notification(
        s,
        user_id,
        severity,
        &format!("{name}: {final_status}"),
        "",
        "job_run",
        Some(run_id),
    )
    .await
    {
        tracing::error!(target: "app.runner", "notification failed: {e}");
    }
}

// ---------------------------------------------------------------- output lines

/// `publish_line` of `_execute`: masked once, here, then published and persisted.
pub async fn publish_run_line(
    s: &S,
    run_id: &str,
    masker: &Masker,
    lines: &tokio::sync::Mutex<Vec<String>>,
    max_lines: usize,
    text: &str,
) {
    let line = masker.mask(text);
    let msg = dumps_db(&json!({"type": "line", "line": line}));
    let channel = format!("job:{run_id}:log");
    if s.redis.publish(&channel, &msg).await.is_err() {
        tracing::warn!(target: "app.runner", "job log fan-out failed (line still persisted) run={run_id}");
    }
    let mut g = lines.lock().await;
    g.push(line);
    // `lines[-max_lines:]`: with max_lines == 0 Python's slice keeps everything.
    if max_lines > 0 && g.len() > max_lines {
        let cut = g.len() - max_lines;
        g.drain(..cut);
    }
    let arr = Value::Array(g.iter().map(|l| Value::String(l.clone())).collect());
    let r = sqlx::query("UPDATE za_job_runs SET output_lines = $1::text::json WHERE id = $2")
        .bind(dumps_db(&arr))
        .bind(run_id)
        .execute(&s.db)
        .await;
    if let Err(e) = r {
        tracing::error!(target: "app.runner", "could not persist a job output line: {e}");
    }
}

// ---------------------------------------------------------------- execute

/// The extra arguments of `runner.execute`.
#[derive(Clone, Default)]
pub struct ExecOpts {
    pub timeout_seconds: Option<i64>,
    pub template_name: String,
    pub retry_count: i64,
    pub retry_delay_seconds: i64,
}

impl ExecOpts {
    pub fn new() -> Self {
        ExecOpts {
            timeout_seconds: None,
            template_name: String::new(),
            retry_count: 0,
            retry_delay_seconds: 30,
        }
    }
}

/// `runner.execute`: registers the run as live for the duration of the task.
pub async fn execute(s: S, run_id: String, executor: Arc<dyn Executor>, request: RunRequest, opts: ExecOpts) {
    s.live_add(&run_id);
    // Removed even if the task is dropped mid-way (a panic or a shutdown).
    struct Live(S, String);
    impl Drop for Live {
        fn drop(&mut self) {
            self.0.live_remove(&self.1);
        }
    }
    let _live = Live(s.clone(), run_id.clone());
    let mut request = request;
    execute_inner(&s, &run_id, executor, &mut request, opts).await;
}

/// `_warn_controller_run`: a template that runs on the SeyalRun server itself (run_local, a local
/// Ansible play) may be saved by a superadmin only (controller.rs). One saved before that rule
/// still runs, so nothing breaks on upgrade, but each run says so in the log when the people who
/// wrote or edited it are not all superadmins. Never stops or fails a run.
async fn warn_controller_run(s: &S, run_id: &str, request: &RunRequest, template_name: &str) {
    let params = Value::Object(request.params.clone());
    let script = request.params.get("script_content").and_then(Value::as_str);
    if !crate::controller::runs_on_controller(&request.action_type, &params, script) {
        return;
    }
    let tmpl = match models::get_run(&s.db, run_id).await {
        Ok(Some(run)) => models::get_template(&s.db, &run.job_template_id).await.ok().flatten(),
        _ => None,
    };
    let ids = crate::controller::authors(
        tmpl.as_ref().and_then(|t| t.created_by.as_deref()),
        tmpl.as_ref().and_then(|t| t.editor_ids.as_ref()),
    );
    let roles = crate::approval::fetch_roles(s, &ids).await.unwrap_or_default();
    if crate::controller::not_all_superadmin(&ids, &roles) {
        let who = if ids.is_empty() { "nobody on record".to_string() } else { ids.join(", ") };
        tracing::warn!(
            target: "app.runner",
            "job run {run_id}: template {template_name:?} runs on the SeyalRun server (run_local or a local Ansible play) and was written or edited by someone who is not a superadmin ({who}); have a superadmin review and re-save it"
        );
    }
}

pub const RESERVED_UNCHECKED: &str = "the roles behind this run's Ansible connection variables could not be checked";

/// `reserved_vars_decision`: why a run carrying ansible_* variables may not start, or None. A
/// value that is the template's own default was chosen by the template's authors and editors;
/// any other by whoever started the run (and whoever configured its schedule or trigger).
/// Whoever chose one must be on record and a superadmin, every one of them.
pub fn reserved_vars_decision(
    params: &Map<String, Value>,
    template_defaults: &Value,
    template_authors: &[String],
    run_people: &[String],
    roles: &[(String, Option<Vec<String>>)],
) -> Option<String> {
    let names = crate::params::reserved_vars(params);
    let chosen = crate::params::caller_reserved_vars(params, template_defaults);
    let own: Vec<String> = names.into_iter().filter(|k| !chosen.contains(k)).collect();
    if !own.is_empty() && crate::controller::not_all_superadmin(template_authors, roles) {
        return Some(crate::params::reserved_refusal(&own));
    }
    if !chosen.is_empty() && crate::controller::not_all_superadmin(run_people, roles) {
        return Some(crate::params::reserved_refusal(&chosen));
    }
    None
}

/// `_reserved_vars_refusal`: the launch check for Ansible's connection variables (params.rs).
/// Every path that starts a run comes through here. Stamps the request with what passed, which
/// is all the executor will accept.
async fn reserved_vars_refusal(s: &S, run_id: &str, request: &mut RunRequest) -> Option<String> {
    request.params.remove(crate::params::RESERVED_OK_PARAM); // never trusted from stored or replayed params
    let names = crate::params::reserved_vars(&request.params);
    // Only ansible-playbook hands params to Ansible as variables.
    if names.is_empty() || request.action_type != "ansible_playbook" {
        return None;
    }
    let tmpl = match models::get_run(&s.db, run_id).await {
        Ok(Some(run)) => models::get_template(&s.db, &run.job_template_id).await.ok().flatten(),
        _ => None,
    };
    let authors = crate::controller::authors(
        tmpl.as_ref().and_then(|t| t.created_by.as_deref()),
        tmpl.as_ref().and_then(|t| t.editor_ids.as_ref()),
    );
    let accountable: Vec<String> = match request.params.get(crate::attribution::ACCOUNTABLE_PARAM) {
        Some(Value::Array(a)) => a.iter().filter(|v| truthy(v)).map(crate::pyval::py_str).collect(),
        _ => vec![],
    };
    let actor = actor_user_id(request.triggered_by.as_deref());
    let people = crate::attribution::accountable_ids(
        std::iter::once(actor.as_deref()).chain(accountable.iter().map(|a| Some(a.as_str()))),
    );
    let everyone = crate::attribution::accountable_ids(authors.iter().chain(people.iter()).map(|a| Some(a.as_str())));
    let Ok(roles) = crate::approval::fetch_roles(s, &everyone).await else {
        return Some(RESERVED_UNCHECKED.to_string());
    };
    let defaults = tmpl.as_ref().map(|t| t.default_params.clone()).unwrap_or(Value::Null);
    let refused = reserved_vars_decision(&request.params, &defaults, &authors, &people, &roles);
    if refused.is_none() {
        request.params.insert(crate::params::RESERVED_OK_PARAM.into(), json!(names));
    }
    refused
}

/// `start_details`: the job.start audit row's details.
pub fn start_details(request: &RunRequest, executor: &dyn Executor, template_name: &str) -> Value {
    let mut d = Map::new();
    d.insert("action_type".into(), json!(request.action_type));
    d.insert("executor".into(), json!(executor.name()));
    d.insert("template".into(), json!(template_name));
    d.insert("target_host_ids".into(), json!(request.target_host_ids));
    d.insert("credential_id".into(), json!(request.credential_id));
    d.insert("triggered_by".into(), json!(request.triggered_by));
    if let Some(Value::Object(w)) = request.params.get(WAIVER_PARAM) {
        d.insert("approval".into(), w.get("approval").cloned().unwrap_or(Value::Null));
        d.insert("approval_skipped".into(), w.get("skipped").cloned().unwrap_or(Value::Null));
    }
    Value::Object(d)
}

async fn execute_inner(s: &S, run_id: &str, executor: Arc<dyn Executor>, request: &mut RunRequest, opts: ExecOpts) {
    let actor = actor_user_id(request.triggered_by.as_deref());

    // Disabled-executor gate: every dispatch path funnels through here.
    let executor_name = executor.name();
    if !executor_name.is_empty() && executor_disabled(s, executor_name).await {
        let reason = format!("executor '{executor_name}' is disabled in Settings → Integration");
        if let Ok(Some(run)) = models::get_run(&s.db, run_id).await {
            let mut lines = models::list_or_empty(&run.output_lines);
            lines.push(Value::String(format!("[refused] {reason}")));
            let _ = sqlx::query(
                "UPDATE za_job_runs SET status = 'failed', output_lines = $1::text::json WHERE id = $2",
            )
            .bind(dumps_db(&Value::Array(lines)))
            .bind(run_id)
            .execute(&s.db)
            .await;
        }
        audit(
            s,
            actor.as_deref(),
            "job.refused",
            "job_run",
            run_id,
            json!({"executor": executor_name, "template": opts.template_name, "reason": "executor_disabled"}),
            "failure",
        )
        .await;
        tracing::warn!(target: "app.runner", "refused job run {run_id}: {reason}");
        return;
    }

    if let Some(reason) = reserved_vars_refusal(s, run_id, request).await {
        if let Ok(Some(run)) = models::get_run(&s.db, run_id).await {
            let mut lines = models::list_or_empty(&run.output_lines);
            lines.push(Value::String(format!("[refused] {reason}")));
            let _ = sqlx::query(
                "UPDATE za_job_runs SET status = 'failed', ended_at = $3, output_lines = $1::text::json WHERE id = $2",
            )
            .bind(dumps_db(&Value::Array(lines)))
            .bind(run_id)
            .bind(models::now())
            .execute(&s.db)
            .await;
        }
        audit(
            s,
            actor.as_deref(),
            "job.refused",
            "job_run",
            run_id,
            json!({"executor": executor_name, "template": opts.template_name, "reason": "reserved_ansible_variables"}),
            "failure",
        )
        .await;
        tracing::warn!(target: "app.runner", "refused job run {run_id}: {reason}");
        return;
    }
    let request: &RunRequest = request;

    warn_controller_run(s, run_id, request, &opts.template_name).await;

    let mut effective_timeout = s.cfg.job_exec_timeout_seconds;
    if let Some(t) = opts.timeout_seconds.filter(|t| *t != 0) {
        effective_timeout = t.min(s.cfg.job_exec_timeout_seconds);
    }

    // Run row: gone = nothing to do. Status -> running.
    let run = match models::get_run(&s.db, run_id).await {
        Ok(Some(r)) => r,
        _ => return,
    };
    let initial: Vec<String> = models::list_or_empty(&run.output_lines)
        .iter()
        .map(crate::pyval::py_str)
        .collect();
    let _ = sqlx::query("UPDATE za_job_runs SET status = 'running' WHERE id = $1")
        .bind(run_id)
        .execute(&s.db)
        .await;

    audit(
        s,
        actor.as_deref(),
        "job.start",
        "job_run",
        run_id,
        start_details(request, executor.as_ref(), &opts.template_name),
        "started",
    )
    .await;

    // One secret scope per run, created before the first attempt.
    let publisher = Publisher::for_run(s.clone(), run_id, Masker::new(), initial);

    let total_attempts = (opts.retry_count + 1).max(1);
    let mut exit_code: Option<i64> = None;
    let mut final_status = "error";
    let mut diff_summary: Option<Value> = None;
    for attempt in 1..=total_attempts {
        if attempt > 1 {
            publisher
                .line(format!("=== attempt {attempt}/{total_attempts} ==="))
                .await;
        }
        exit_code = None;
        final_status = "error";
        let fut = executor.execute(s, request, &publisher);
        match tokio::time::timeout(Duration::from_secs(effective_timeout.max(0) as u64), fut).await {
            Ok(Ok(result)) => {
                exit_code = Some(result.exit_code.unwrap_or(if result.ok { 0 } else { 1 }));
                final_status = if result.ok { "success" } else { "failed" };
                if !result.output.is_empty() {
                    publisher.line(&result.output).await;
                }
                if let Some(d) = result.details.get("diff_summary").filter(|d| truthy(d)) {
                    diff_summary = Some(d.clone());
                }
            }
            Ok(Err(e)) => {
                final_status = "error";
                publisher.line(format!("[error] {e}")).await;
                tracing::error!(target: "app.runner", "job run {run_id} failed (attempt {attempt}/{total_attempts}): {e}");
            }
            Err(_) => {
                final_status = "error";
                publisher
                    .line(format!("[error] job timed out after {effective_timeout}s"))
                    .await;
            }
        }
        if final_status == "success" || attempt == total_attempts {
            break;
        }
        publisher
            .line(format!(
                "[retry] attempt {attempt}/{total_attempts} failed ({final_status}), retrying in {}s...",
                opts.retry_delay_seconds
            ))
            .await;
        tokio::time::sleep(Duration::from_secs(opts.retry_delay_seconds.max(0) as u64)).await;
    }

    // Final state. `if diff_summary:` keeps what an earlier attempt left when this one has none.
    let ds = diff_summary.as_ref().filter(|d| truthy(d)).map(dumps_db);
    let _ = sqlx::query(
        "UPDATE za_job_runs SET status = $1, exit_code = $2, ended_at = $3, \
         diff_summary = COALESCE($4::text::json, diff_summary) WHERE id = $5",
    )
    .bind(final_status)
    .bind(exit_code.map(|c| c as i32))
    .bind(now())
    .bind(ds)
    .bind(run_id)
    .execute(&s.db)
    .await
    .map_err(|e| tracing::error!(target: "app.runner", "could not finalise run {run_id}: {e}"));

    audit(
        s,
        actor.as_deref(),
        "job.finish",
        "job_run",
        run_id,
        json!({
            "action_type": request.action_type, "executor": executor.name(),
            "template": opts.template_name, "target_host_ids": request.target_host_ids,
            "exit_code": exit_code, "attempts": total_attempts, "triggered_by": request.triggered_by,
        }),
        final_status,
    )
    .await;

    let done = dumps_db(&json!({"type": "done", "status": final_status, "exit_code": exit_code}));
    if s.redis.publish(&format!("job:{run_id}:log"), &done).await.is_err() {
        tracing::warn!(target: "app.runner", "job done fan-out failed run={run_id}");
    }

    if final_status == "success" && !executor.notify_on_success() {
        return;
    }
    if final_status != "success" && !executor.notify_on_failure() {
        return;
    }
    notify_completion(s, run_id, &opts.template_name, request.triggered_by.as_deref(), final_status).await;
}

/// Is this run's row still readable (used by the stalled-run sweep and routes)?
pub async fn run_status(s: &S, run_id: &str) -> Option<String> {
    sqlx::query("SELECT status FROM za_job_runs WHERE id = $1")
        .bind(run_id)
        .fetch_optional(&s.db)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<String, _>("status").ok())
}
