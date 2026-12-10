//! The tables of app/models.py (Alembic owns the schema; nothing here creates or alters one).
//! JSON columns are `json` (text): they are read as `col::text` and written as `$n::text::json`
//! with `pyval::dumps_db`, so key order and number text survive as SQLAlchemy keeps them.

use crate::fapi::{Fail, Res};
use crate::pyval::{self, dumps_db, truthy};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgRow, PgPool, Row};

pub fn db_err(e: sqlx::Error) -> Fail {
    tracing::error!(target: "app.database", "database error: {e}");
    Fail::Unhandled
}

/// Python `datetime.isoformat()` of an aware UTC datetime.
pub fn isoformat(t: DateTime<Utc>) -> String {
    let base = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let micros = t.timestamp_subsec_micros();
    if micros == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{micros:06}+00:00")
    }
}
pub fn iso_opt(t: Option<DateTime<Utc>>) -> Value {
    t.map(isoformat).map(Value::String).unwrap_or(Value::Null)
}

/// `datetime.now(timezone.utc)` truncated to microseconds, as Python and Postgres hold it.
pub fn now() -> DateTime<Utc> {
    let n = Utc::now();
    DateTime::from_timestamp_micros(n.timestamp_micros()).unwrap_or(n)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn jcol(r: &PgRow, name: &str) -> Result<Value, sqlx::Error> {
    let t: Option<String> = r.try_get(name)?;
    Ok(t.map(|t| pyval::loads(t.as_bytes()).unwrap_or(Value::Null))
        .unwrap_or(Value::Null))
}

/// Python `x or default` for a stored JSON value that should be a list.
pub fn list_or_empty(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        o if !truthy(o) => vec![],
        // `list(x)` of a non-empty dict/str: iterate its keys/chars.
        Value::Object(m) => m.keys().map(|k| json!(k)).collect(),
        Value::String(s) => s.chars().map(|c| json!(c.to_string())).collect(),
        _ => vec![],
    }
}

// ------------------------------------------------------------------ projects

pub const PROJECT_COLS: &str =
    "id, name, description, source_type, git_url, git_branch, created_at, updated_at";

#[derive(Clone, Debug)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_type: String,
    pub git_url: String,
    pub git_branch: String,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}
impl Project {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Project {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            source_type: r.try_get("source_type")?,
            git_url: r.try_get("git_url")?,
            git_branch: r.try_get("git_branch")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "description": self.description,
            "source_type": self.source_type, "git_url": self.git_url, "git_branch": self.git_branch,
            "created_at": iso_opt(self.created_at), "updated_at": iso_opt(self.updated_at),
        })
    }
}
pub async fn get_project(db: &PgPool, id: &str) -> Res<Option<Project>> {
    let q = format!("SELECT {PROJECT_COLS} FROM za_projects WHERE id = $1");
    match sqlx::query(&q).bind(id).fetch_optional(db).await.map_err(db_err)? {
        Some(r) => Ok(Some(Project::from_row(&r).map_err(db_err)?)),
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ templates

pub const TEMPLATE_COLS: &str = "id, project_id, name, description, action_type, playbook_path, \
    script_content, target_scope, target_host_ids::text AS target_host_ids, target_host_group_id, \
    credential_id, subject_credential_id, survey_schema::text AS survey_schema, \
    default_params::text AS default_params, allowed_param_keys::text AS allowed_param_keys, \
    quick_action, enabled, created_by, editor_ids::text AS editor_ids, timeout_seconds, \
    retry_count, retry_delay_seconds, max_parallel, forks, requires_approval, approver_role, \
    chain_steps::text AS chain_steps, created_at, updated_at";

#[derive(Clone, Debug)]
pub struct Template {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub action_type: String,
    pub playbook_path: String,
    pub script_content: String,
    pub target_scope: String,
    pub target_host_ids: Value,
    pub target_host_group_id: Option<String>,
    pub credential_id: Option<String>,
    pub subject_credential_id: Option<String>,
    pub survey_schema: Value,
    pub default_params: Value,
    pub allowed_param_keys: Value,
    pub quick_action: bool,
    pub enabled: bool,
    pub created_by: Option<String>,
    pub editor_ids: Option<Value>,
    pub timeout_seconds: Option<i32>,
    pub retry_count: i32,
    pub retry_delay_seconds: i32,
    pub max_parallel: i32,
    pub forks: Option<i32>,
    pub requires_approval: bool,
    pub approver_role: Option<String>,
    pub chain_steps: Value,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Template {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        let editor: Option<String> = r.try_get("editor_ids")?;
        Ok(Template {
            id: r.try_get("id")?,
            project_id: r.try_get("project_id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            action_type: r.try_get("action_type")?,
            playbook_path: r.try_get("playbook_path")?,
            script_content: r.try_get("script_content")?,
            target_scope: r.try_get("target_scope")?,
            target_host_ids: jcol(r, "target_host_ids")?,
            target_host_group_id: r.try_get("target_host_group_id")?,
            credential_id: r.try_get("credential_id")?,
            subject_credential_id: r.try_get("subject_credential_id")?,
            survey_schema: jcol(r, "survey_schema")?,
            default_params: jcol(r, "default_params")?,
            allowed_param_keys: jcol(r, "allowed_param_keys")?,
            quick_action: r.try_get("quick_action")?,
            enabled: r.try_get("enabled")?,
            created_by: r.try_get("created_by")?,
            editor_ids: editor.map(|t| pyval::loads(t.as_bytes()).unwrap_or(Value::Null)),
            timeout_seconds: r.try_get("timeout_seconds")?,
            retry_count: r.try_get("retry_count")?,
            retry_delay_seconds: r.try_get("retry_delay_seconds")?,
            max_parallel: r.try_get("max_parallel")?,
            forks: r.try_get("forks")?,
            requires_approval: r.try_get("requires_approval")?,
            approver_role: r.try_get("approver_role")?,
            chain_steps: jcol(r, "chain_steps")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }

    /// `list(tmpl.target_host_ids or [])`.
    pub fn host_ids(&self) -> Vec<Value> {
        list_or_empty(&self.target_host_ids)
    }
    /// `_out` of job_templates.py.
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "project_id": self.project_id, "name": self.name,
            "description": self.description, "action_type": self.action_type,
            "playbook_path": self.playbook_path, "script_content": self.script_content,
            "target_scope": self.target_scope, "target_host_ids": self.target_host_ids,
            "target_host_group_id": self.target_host_group_id,
            "credential_id": self.credential_id, "subject_credential_id": self.subject_credential_id,
            "survey_schema": self.survey_schema, "default_params": self.default_params,
            "allowed_param_keys": list_or_empty(&self.allowed_param_keys),
            "quick_action": self.quick_action, "enabled": self.enabled, "created_by": self.created_by,
            "timeout_seconds": self.timeout_seconds, "retry_count": self.retry_count,
            "retry_delay_seconds": self.retry_delay_seconds, "max_parallel": self.max_parallel,
            "forks": self.forks, "requires_approval": self.requires_approval,
            "approver_role": self.approver_role, "chain_steps": list_or_empty(&self.chain_steps),
            "created_at": iso_opt(self.created_at), "updated_at": iso_opt(self.updated_at),
        })
    }
    pub fn updated_iso(&self) -> String {
        self.updated_at.map(isoformat).unwrap_or_default()
    }
}

pub async fn get_template(db: &PgPool, id: &str) -> Res<Option<Template>> {
    let q = format!("SELECT {TEMPLATE_COLS} FROM za_job_templates WHERE id = $1");
    match sqlx::query(&q).bind(id).fetch_optional(db).await.map_err(db_err)? {
        Some(r) => Ok(Some(Template::from_row(&r).map_err(db_err)?)),
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ schedules

pub const SCHEDULE_COLS: &str = "id, job_template_id, name, cron_expression, timezone, \
    params_override::text AS params_override, enabled, next_run_at, last_run_at, created_by, \
    editor_ids::text AS editor_ids, created_at";

#[derive(Clone, Debug)]
pub struct Schedule {
    pub id: String,
    pub job_template_id: String,
    pub name: String,
    pub cron_expression: String,
    pub timezone: String,
    pub params_override: Value,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub created_by: Option<String>,
    pub editor_ids: Option<Value>,
    pub created_at: Option<DateTime<Utc>>,
}
impl Schedule {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        let editor: Option<String> = r.try_get("editor_ids")?;
        Ok(Schedule {
            id: r.try_get("id")?,
            job_template_id: r.try_get("job_template_id")?,
            name: r.try_get("name")?,
            cron_expression: r.try_get("cron_expression")?,
            timezone: r.try_get("timezone")?,
            params_override: jcol(r, "params_override")?,
            enabled: r.try_get("enabled")?,
            next_run_at: r.try_get("next_run_at")?,
            last_run_at: r.try_get("last_run_at")?,
            created_by: r.try_get("created_by")?,
            editor_ids: editor.map(|t| pyval::loads(t.as_bytes()).unwrap_or(Value::Null)),
            created_at: r.try_get("created_at")?,
        })
    }
    /// `_out` of schedules.py (it has no `timezone` key).
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "job_template_id": self.job_template_id, "name": self.name,
            "cron_expression": self.cron_expression, "params_override": self.params_override,
            "enabled": self.enabled,
            "next_run_at": iso_opt(self.next_run_at), "last_run_at": iso_opt(self.last_run_at),
            "created_at": iso_opt(self.created_at),
            "created_by": self.created_by,
            "editor_ids": self.editor_ids.as_ref().map(list_or_empty).unwrap_or_default(),
        })
    }
}
pub async fn get_schedule(db: &PgPool, id: &str) -> Res<Option<Schedule>> {
    let q = format!("SELECT {SCHEDULE_COLS} FROM za_schedules WHERE id = $1");
    match sqlx::query(&q).bind(id).fetch_optional(db).await.map_err(db_err)? {
        Some(r) => Ok(Some(Schedule::from_row(&r).map_err(db_err)?)),
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ job runs

pub const RUN_COLS: &str = "id, job_template_id, triggered_by, status, params::text AS params, \
    output_lines::text AS output_lines, host_results::text AS host_results, exit_code, \
    diff_summary::text AS diff_summary, parent_run_id, started_at, ended_at";

#[derive(Clone, Debug)]
pub struct Run {
    pub id: String,
    pub job_template_id: String,
    pub triggered_by: String,
    pub status: String,
    pub params: Value,
    pub output_lines: Value,
    pub host_results: Value,
    pub exit_code: Option<i32>,
    pub diff_summary: Option<Value>,
    pub parent_run_id: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub ended_at: Option<DateTime<Utc>>,
}
impl Run {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        let ds: Option<String> = r.try_get("diff_summary")?;
        Ok(Run {
            id: r.try_get("id")?,
            job_template_id: r.try_get("job_template_id")?,
            triggered_by: r.try_get("triggered_by")?,
            status: r.try_get("status")?,
            params: jcol(r, "params")?,
            output_lines: jcol(r, "output_lines")?,
            host_results: jcol(r, "host_results")?,
            exit_code: r.try_get("exit_code")?,
            diff_summary: ds.map(|t| pyval::loads(t.as_bytes()).unwrap_or(Value::Null)),
            parent_run_id: r.try_get("parent_run_id")?,
            started_at: r.try_get("started_at")?,
            ended_at: r.try_get("ended_at")?,
        })
    }
    /// `r.params or {}`.
    pub fn params_map(&self) -> Map<String, Value> {
        match &self.params {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        }
    }
}
pub async fn get_run(db: &PgPool, id: &str) -> Res<Option<Run>> {
    let q = format!("SELECT {RUN_COLS} FROM za_job_runs WHERE id = $1");
    match sqlx::query(&q).bind(id).fetch_optional(db).await.map_err(db_err)? {
        Some(r) => Ok(Some(Run::from_row(&r).map_err(db_err)?)),
        None => Ok(None),
    }
}

/// INSERT of a new ZAJobRun (status as given, `output_lines` []), including the
/// `before_insert` stamp of app/_template_version.py for a run that waits for approval.
pub async fn insert_run(
    db: &PgPool,
    id: &str,
    template_id: &str,
    triggered_by: &str,
    status: &str,
    mut params: Map<String, Value>,
    parent_run_id: Option<&str>,
) -> Res<()> {
    if status == "pending_approval" {
        let v = template_version(db, template_id).await?;
        params.insert(crate::approval::TEMPLATE_VERSION_PARAM.into(), json!(v));
    }
    sqlx::query(
        "INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, \
         host_results, parent_run_id, started_at) \
         VALUES ($1,$2,$3,$4,$5::text::json,'[]'::json,'{}'::json,$6,$7)",
    )
    .bind(id)
    .bind(template_id)
    .bind(triggered_by)
    .bind(status)
    .bind(dumps_db(&Value::Object(params)))
    .bind(parent_run_id)
    .bind(now())
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// app/_template_version.py `template_version`: the template's last edit, and for a chain
/// also that of every step.
pub async fn template_version(db: &PgPool, template_id: &str) -> Res<String> {
    let row = sqlx::query(
        "SELECT updated_at, action_type, chain_steps::text AS chain_steps FROM za_job_templates WHERE id = $1",
    )
    .bind(template_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(String::new());
    };
    let action: String = row.try_get("action_type").map_err(db_err)?;
    let mut ids: Vec<String> = vec![template_id.to_string()];
    if action == "chain" {
        let steps: Option<String> = row.try_get("chain_steps").map_err(db_err)?;
        if let Some(Value::Array(a)) = steps.and_then(|t| pyval::loads(t.as_bytes()).ok()) {
            for s in a {
                // `s.get("template_id")` on a non-dict step raises AttributeError (unhandled).
                let Value::Object(m) = &s else {
                    return Err(Fail::Unhandled);
                };
                if let Some(t) = m.get("template_id").filter(|t| truthy(t)) {
                    // A non-string id would not match any row; Python then KeyErrors on lookup.
                    match t {
                        Value::String(t) => ids.push(t.clone()),
                        _ => return Err(Fail::Unhandled),
                    }
                }
            }
        }
    }
    // dict.fromkeys: de-duplicated, first occurrence order.
    let mut seen = std::collections::HashSet::new();
    ids.retain(|i| seen.insert(i.clone()));
    let rows = sqlx::query("SELECT id, updated_at FROM za_job_templates WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(db)
        .await
        .map_err(db_err)?;
    let mut edited: std::collections::HashMap<String, Option<DateTime<Utc>>> = Default::default();
    for r in rows {
        let id: String = r.try_get("id").map_err(db_err)?;
        edited.insert(id, r.try_get("updated_at").map_err(db_err)?);
    }
    let mut parts = vec![];
    for i in &ids {
        // `edited[i]` raises KeyError for an id that is not a template (chain step deleted).
        let Some(t) = edited.get(i) else {
            return Err(Fail::Unhandled);
        };
        parts.push(format!("{i}={}", t.map(isoformat).unwrap_or_default()));
    }
    Ok(parts.join(";"))
}

// ------------------------------------------------------------------ notifications

pub const NOTIF_COLS: &str =
    "id, user_id, severity, title, message, source_type, source_id, read_at, created_at";

#[derive(Clone, Debug)]
pub struct Notification {
    pub id: String,
    pub user_id: Option<String>,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub source_type: String,
    pub source_id: Option<String>,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: Option<DateTime<Utc>>,
}
impl Notification {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Notification {
            id: r.try_get("id")?,
            user_id: r.try_get("user_id")?,
            severity: r.try_get("severity")?,
            title: r.try_get("title")?,
            message: r.try_get("message")?,
            source_type: r.try_get("source_type")?,
            source_id: r.try_get("source_id")?,
            read_at: r.try_get("read_at")?,
            created_at: r.try_get("created_at")?,
        })
    }
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "severity": self.severity, "title": self.title, "message": self.message,
            "source_type": self.source_type, "source_id": self.source_id,
            "read": self.read_at.is_some(), "created_at": iso_opt(self.created_at),
        })
    }
}

// ------------------------------------------------------------------ housekeeping jobs

pub const HK_COLS: &str = "id, job_key, display_name, description, enabled, cron_expression, \
    cron_override, last_run_at, last_run_status, last_run_error, next_run_at, manual_trigger, \
    created_at, updated_at";

#[derive(Clone, Debug)]
pub struct HkJob {
    pub id: String,
    pub job_key: String,
    pub display_name: String,
    pub description: String,
    pub enabled: bool,
    pub cron_expression: String,
    pub cron_override: Option<String>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_run_status: String,
    pub last_run_error: String,
    pub next_run_at: Option<DateTime<Utc>>,
    pub manual_trigger: bool,
}
impl HkJob {
    pub fn from_row(r: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(HkJob {
            id: r.try_get("id")?,
            job_key: r.try_get("job_key")?,
            display_name: r.try_get("display_name")?,
            description: r.try_get("description")?,
            enabled: r.try_get("enabled")?,
            cron_expression: r.try_get("cron_expression")?,
            cron_override: r.try_get("cron_override")?,
            last_run_at: r.try_get("last_run_at")?,
            last_run_status: r.try_get("last_run_status")?,
            last_run_error: r.try_get("last_run_error")?,
            next_run_at: r.try_get("next_run_at")?,
            manual_trigger: r.try_get("manual_trigger")?,
        })
    }
    pub fn out(&self) -> Value {
        json!({
            "id": self.id, "job_key": self.job_key, "display_name": self.display_name,
            "description": self.description, "enabled": self.enabled,
            "cron_expression": self.cron_expression, "cron_override": self.cron_override,
            "last_run_at": iso_opt(self.last_run_at),
            "last_run_status": self.last_run_status, "last_run_error": self.last_run_error,
            "next_run_at": iso_opt(self.next_run_at), "manual_trigger": self.manual_trigger,
        })
    }
}
