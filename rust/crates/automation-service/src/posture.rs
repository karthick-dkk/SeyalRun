//! app/_posture.py: the built-in system templates (posture facts, package/reboot/policy
//! operations) and the sweeps over their runs.

use crate::fapi::Res;
use crate::models::{db_err, get_template, new_id, now, Run, Template, RUN_COLS};
use crate::pyval::{dumps_db, loads};
use crate::state::S;
use crate::util::{APPROVED_BY_PARAM, HOST_OP_PARAM, OP_TOKEN_PARAM, READ_ONLY_OPS};
use serde_json::{Map, Value};
use sqlx::Row;

pub const POSTURE_ACTION: &str = "posture_facts";
pub const POSTURE_PROJECT: &str = "Posture";
pub const POSTURE_TEMPLATE_NAME: &str = "System · Collect Posture Facts";

/// HOST_OP_TEMPLATES in dict order: (action, name, description).
pub const HOST_OP_TEMPLATES: [(&str, &str, &str); 4] = [
    (
        "package_ops",
        "System · Package Operations",
        "Package changes on one host. Started from Posture → Patching only; the script is fixed in the image.",
    ),
    (
        "host_reboot",
        "System · Snapshot And Reboot",
        "Host state snapshot, and reboot with a wait until the host is back. Started from Posture → Patching only; the script is fixed in the image.",
    ),
    (
        "server_policy",
        "System · Server Policy",
        "Checks a host against its server policy (users, groups, sudoers, sshd, password rules, file permissions) and applies it. Started from Posture → Server policy only; the script is fixed in the image.",
    ),
    (
        "benchmark_scan",
        "System · CIS Benchmark Scan",
        "Read-only: runs the OpenSCAP scanner installed on a host against the CIS benchmark of its distribution. Started from Compliance → Frameworks only; the script is fixed in the image.",
    ),
];
pub const POSTURE_DESCRIPTION: &str = "Read-only: OS, kernel, installed and pending packages, reboot flag. Triggered by posture-service; the script is fixed in the image.";

pub fn is_host_op_template(action: &str) -> bool {
    HOST_OP_TEMPLATES.iter().any(|(a, _, _)| *a == action)
}

/// `_ensure`: the one system template of an action type (found by action_type, not by name).
pub async fn ensure(s: &S, action: &str, name: &str, description: &str) -> Res<Template> {
    let row = sqlx::query(
        "SELECT id FROM za_job_templates WHERE action_type = $1 ORDER BY created_at LIMIT 1",
    )
    .bind(action)
    .fetch_optional(&s.db)
    .await
    .map_err(db_err)?;
    if let Some(r) = row {
        let id: String = r.try_get("id").map_err(db_err)?;
        return get_template(&s.db, &id).await?.ok_or(crate::fapi::Fail::Unhandled);
    }
    let proj = sqlx::query("SELECT id FROM za_projects WHERE name = $1 LIMIT 1")
        .bind(POSTURE_PROJECT)
        .fetch_optional(&s.db)
        .await
        .map_err(db_err)?;
    let t = now();
    let mut tx = s.db.begin().await.map_err(db_err)?;
    let pid: String = match proj {
        Some(r) => r.try_get("id").map_err(db_err)?,
        None => {
            let pid = new_id();
            sqlx::query(
                "INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) \
                 VALUES ($1,$2,$3,'local','','main',$4,$4)",
            )
            .bind(&pid)
            .bind(POSTURE_PROJECT)
            .bind("Built-in posture management jobs")
            .bind(t)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            pid
        }
    };
    let tid = new_id();
    sqlx::query(
        "INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, script_content, \
         target_scope, target_host_ids, survey_schema, default_params, allowed_param_keys, quick_action, enabled, \
         retry_count, retry_delay_seconds, max_parallel, requires_approval, chain_steps, created_at, updated_at) \
         VALUES ($1,$2,$3,$4,$5,'','','hosts','[]'::json,'{}'::json,'{}'::json,'[]'::json,false,true,0,30,1,false,'[]'::json,$6,$6)",
    )
    .bind(&tid)
    .bind(&pid)
    .bind(name)
    .bind(description)
    .bind(action)
    .bind(t)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    get_template(&s.db, &tid).await?.ok_or(crate::fapi::Fail::Unhandled)
}

pub async fn ensure_posture_template(s: &S) -> Res<Template> {
    ensure(s, POSTURE_ACTION, POSTURE_TEMPLATE_NAME, POSTURE_DESCRIPTION).await
}

pub async fn ensure_host_op_template(s: &S, action: &str) -> Res<Template> {
    let (_, name, desc) = HOST_OP_TEMPLATES
        .iter()
        .find(|(a, _, _)| *a == action)
        .copied()
        .ok_or(crate::fapi::Fail::Unhandled)?;
    ensure(s, action, name, desc).await
}

/// Unfinished package/reboot runs on one host, read-only ones included.
pub async fn host_op_runs(s: &S, host_id: &str) -> Res<Vec<Run>> {
    let actions: Vec<String> = HOST_OP_TEMPLATES.iter().map(|(a, _, _)| a.to_string()).collect();
    let ids: Vec<String> = sqlx::query("SELECT id FROM za_job_templates WHERE action_type = ANY($1)")
        .bind(&actions)
        .fetch_all(&s.db)
        .await
        .map_err(db_err)?
        .iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect();
    let q = format!(
        "SELECT {RUN_COLS} FROM za_job_runs WHERE job_template_id = ANY($1) AND status IN ('pending','running','pending_approval')"
    );
    let rows = sqlx::query(&q).bind(&ids).fetch_all(&s.db).await.map_err(db_err)?;
    let mut out = vec![];
    for r in rows {
        let run = Run::from_row(&r).map_err(db_err)?;
        let hosts = run.params_map().get("_target_host_ids").cloned();
        if let Some(Value::Array(a)) = hosts {
            if a.iter().any(|h| h.as_str() == Some(host_id)) {
                out.push(run);
            }
        }
    }
    Ok(out)
}

fn host_op_name(run: &Run) -> Option<String> {
    run.params_map()
        .get(HOST_OP_PARAM)
        .and_then(|h| h.get("op"))
        .and_then(|o| o.as_str())
        .map(str::to_string)
}

/// Operations changing the host right now (a request still waiting is not one).
pub async fn mutating_host_ops(s: &S, host_id: &str, exclude: &str, token: &str) -> Res<Vec<Run>> {
    Ok(host_op_runs(s, host_id)
        .await?
        .into_iter()
        .filter(|r| {
            r.id != exclude
                && s.is_live(&r.id)
                && !(!token.is_empty()
                    && r.params_map().get(OP_TOKEN_PARAM).and_then(|t| t.as_str()) == Some(token))
                && !host_op_name(r).is_some_and(|o| READ_ONLY_OPS.contains(&o.as_str()))
        })
        .collect())
}

/// Who approved an earlier run of exactly this operation.
pub async fn earlier_approver(
    s: &S,
    template_id: &str,
    host_id: &str,
    token: &str,
    host_op: &Value,
) -> Res<Option<String>> {
    let q = format!(
        "SELECT {RUN_COLS} FROM za_job_runs WHERE job_template_id = $1 AND (params ->> '{OP_TOKEN_PARAM}') = $2"
    );
    let rows = sqlx::query(&q)
        .bind(template_id)
        .bind(token)
        .fetch_all(&s.db)
        .await
        .map_err(db_err)?;
    for r in rows {
        let run = Run::from_row(&r).map_err(db_err)?;
        let p = run.params_map();
        if let Some(a) = p.get(APPROVED_BY_PARAM).filter(|a| crate::pyval::truthy(a)) {
            if p.get(HOST_OP_PARAM) == Some(host_op)
                && p.get("_target_host_ids") == Some(&serde_json::json!([host_id]))
            {
                return Ok(a.as_str().map(str::to_string));
            }
        }
    }
    Ok(None)
}

/// At startup nothing runs in this process, so a fixed-script run that says it does has lost
/// its task.
pub async fn reconcile_interrupted(s: &S) -> Res<usize> {
    let mut actions: Vec<String> = vec![POSTURE_ACTION.to_string()];
    actions.extend(HOST_OP_TEMPLATES.iter().map(|(a, _, _)| a.to_string()));
    let ids: Vec<String> = sqlx::query("SELECT id FROM za_job_templates WHERE action_type = ANY($1)")
        .bind(&actions)
        .fetch_all(&s.db)
        .await
        .map_err(db_err)?
        .iter()
        .filter_map(|r| r.try_get::<String, _>("id").ok())
        .collect();
    let rows = sqlx::query(
        "SELECT id, output_lines::text AS output_lines FROM za_job_runs WHERE job_template_id = ANY($1) AND status IN ('pending','running')",
    )
    .bind(&ids)
    .fetch_all(&s.db)
    .await
    .map_err(db_err)?;
    let t = now();
    for r in &rows {
        let id: String = r.try_get("id").map_err(db_err)?;
        let ol: Option<String> = r.try_get("output_lines").map_err(db_err)?;
        let mut lines = ol
            .and_then(|t| loads(t.as_bytes()).ok())
            .map(|v| crate::models::list_or_empty(&v))
            .unwrap_or_default();
        lines.push(Value::String("[error] interrupted by a service restart".into()));
        sqlx::query("UPDATE za_job_runs SET status='error', ended_at=$2, output_lines=$3::text::json WHERE id=$1")
            .bind(&id)
            .bind(t)
            .bind(dumps_db(&Value::Array(lines)))
            .execute(&s.db)
            .await
            .map_err(db_err)?;
    }
    Ok(rows.len())
}

/// `tunable_params`: the template default_params an admin may set to change HOW the fixed
/// script is run.
pub fn tunable_params(t: &Template) -> Map<String, Value> {
    let mut m = Map::new();
    if let Value::Object(d) = &t.default_params {
        for (k, v) in d {
            if k == "use_sudo" || k == "sudo_credential_id" {
                m.insert(k.clone(), v.clone());
            }
        }
    }
    m
}

const DEFAULT_TEMPLATES: [(&str, &str); 4] = [
    ("Default · Create / Push Account", "account_push"),
    ("Default · Rotate Secret", "rotate_secret"),
    ("Default · Disable Account", "disable_account"),
    ("Default · Remove Account", "remove_account"),
];

/// main.py `_seed_default_templates`: idempotent built-in account-lifecycle templates.
pub async fn seed_default_templates(s: &S) -> Res<()> {
    let t = now();
    let proj = sqlx::query("SELECT id FROM za_projects WHERE name = 'Account Operations'")
        .fetch_optional(&s.db)
        .await
        .map_err(db_err)?;
    let pid: String = match proj {
        Some(r) => r.try_get("id").map_err(db_err)?,
        None => {
            let pid = new_id();
            sqlx::query(
                "INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) \
                 VALUES ($1,'Account Operations','Built-in account lifecycle operations','local','','main',$2,$2)",
            )
            .bind(&pid)
            .bind(t)
            .execute(&s.db)
            .await
            .map_err(db_err)?;
            pid
        }
    };
    for (name, action) in DEFAULT_TEMPLATES {
        let ex = sqlx::query("SELECT id FROM za_job_templates WHERE name = $1")
            .bind(name)
            .fetch_optional(&s.db)
            .await
            .map_err(db_err)?;
        if ex.is_none() {
            sqlx::query(
                "INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, script_content, \
         target_scope, target_host_ids, survey_schema, default_params, allowed_param_keys, quick_action, enabled, \
         retry_count, retry_delay_seconds, max_parallel, requires_approval, chain_steps, created_at, updated_at) \
         VALUES ($1,$2,$3,$4,$5,'','','hosts','[]'::json,'{}'::json,'{}'::json,'[]'::json,false,true,0,30,1,false,'[]'::json,$6,$6)",
            )
            .bind(new_id())
            .bind(&pid)
            .bind(name)
            .bind("")
            .bind(action)
            // The ORM default `_now` runs per row: later templates are newer, which the
            // list's `ORDER BY created_at DESC` shows.
            .bind(now())
            .execute(&s.db)
            .await
            .map_err(db_err)?;
        }
    }
    Ok(())
}

pub async fn seed_posture_templates(s: &S) -> Res<()> {
    ensure_posture_template(s).await?;
    for (action, _, _) in HOST_OP_TEMPLATES {
        ensure_host_op_template(s, action).await?;
    }
    Ok(())
}
