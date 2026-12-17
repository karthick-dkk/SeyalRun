//! app/scheduler.py: the cron schedule poller. Every 60 s it alerts about stalled runs and
//! fires the enabled schedules whose `next_run_at` has passed.
//!
//! Python runs one tick in one session and commits per run/schedule; an exception that is
//! not caught inside the tick ends the tick ("scheduler tick error") with what was already
//! committed kept. The same steps, in the same order, are taken here.

use crate::api::templates::live_run_id;
use crate::approval::{any_production_hosts, audit, people_waiver, without_internal, PRODUCTION, WAIVER_PARAM};
use crate::run_authz::{authorize_people, chain_legs, step_templates, template_leg, template_people, without, Leg};
use crate::attribution::{accountable_ids, ACCOUNTABLE_PARAM};
use crate::exec::RunRequest;
use crate::models::{self, get_template, list_or_empty, Run, Schedule, RUN_COLS, SCHEDULE_COLS};
use crate::params::template_code_params;
use crate::pyval::{dumps_db, py_str, truthy};
use crate::runner::{self, ExecOpts};
use crate::state::S;
use crate::util::NO_RERUN_ACTIONS;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde_json::{json, Map, Value};
use std::time::Duration;

/// How long a run may sit in pending_approval, or run past its own ceiling, before anyone
/// is told.
pub const STALE_APPROVAL_SECONDS: i64 = 60 * 60;
pub const STUCK_RUN_GRACE_SECONDS: i64 = 60 * 5;
const LOOP_SECONDS: u64 = 60;
const STALL_MARKER: &str = "_stall_notified";

/// Why a tick ended early (Python: the exception that escaped `_tick`).
#[derive(Debug)]
pub struct TickError(pub String);

impl From<sqlx::Error> for TickError {
    fn from(e: sqlx::Error) -> Self {
        TickError(e.to_string())
    }
}
impl From<crate::fapi::Fail> for TickError {
    fn from(e: crate::fapi::Fail) -> Self {
        TickError(format!("{e:?}"))
    }
}

/// `_local_now`: `now` in the schedule's own zone; an unset or unknown zone is UTC.
pub fn local_now(tz: &str, now: DateTime<Utc>) -> DateTime<Tz> {
    let name = if tz.is_empty() { "UTC" } else { tz };
    let zone: Tz = name.parse().unwrap_or(Tz::UTC);
    now.with_timezone(&zone)
}

/// `croniter(expr, base).get_next(datetime)`; None where croniter raises.
fn cron_next(expr: &str, base: DateTime<Tz>) -> Result<DateTime<Utc>, TickError> {
    crate::cron::next_after(expr, base)
        .map(|d| d.with_timezone(&Utc))
        .ok_or_else(|| TickError(format!("croniter could not step {expr:?}")))
}

/// `dict(run.params or {})`.
fn params_dict(v: &Value) -> Result<Map<String, Value>, TickError> {
    match v {
        Value::Object(m) => Ok(m.clone()),
        v if !truthy(v) => Ok(Map::new()),
        _ => Err(TickError("cannot convert params to dict".into())),
    }
}

/// `_alert_stalled_runs`: notified ONCE per run (marker in params, written before sending).
pub async fn alert_stalled_runs(s: &S, now: DateTime<Utc>) -> Result<(), TickError> {
    let stale_approval = now - chrono::Duration::seconds(STALE_APPROVAL_SECONDS);
    let stuck_cutoff = now
        - chrono::Duration::seconds(s.cfg.job_exec_timeout_seconds + STUCK_RUN_GRACE_SECONDS);
    let q = format!(
        "SELECT {RUN_COLS} FROM za_job_runs WHERE (status = 'pending_approval' AND started_at < $1) \
         OR (status = 'running' AND started_at < $2) LIMIT 50"
    );
    let rows = sqlx::query(&q)
        .bind(stale_approval)
        .bind(stuck_cutoff)
        .fetch_all(&s.db)
        .await?;
    let mut runs = vec![];
    for r in rows {
        runs.push(Run::from_row(&r)?);
    }
    for run in runs {
        let mut params = params_dict(&run.params)?;
        if params.get(STALL_MARKER).is_some_and(truthy) {
            continue;
        }
        let waiting = run.status == "pending_approval";
        params.insert(STALL_MARKER.into(), Value::Bool(true));
        sqlx::query("UPDATE za_job_runs SET params = $2::text::json WHERE id = $1")
            .bind(&run.id)
            .bind(dumps_db(&Value::Object(params)))
            .execute(&s.db)
            .await?;
        let (severity, title) = if waiting {
            ("medium", "Approval still pending")
        } else {
            (
                "critical",
                "Job run has outlived its timeout without finishing",
            )
        };
        runner::create_notification(s, None, severity, title, "", "job_run", Some(&run.id)).await?;
    }
    Ok(())
}

/// `{**a, **b}` where both must be mappings.
fn merge_into(out: &mut Map<String, Value>, v: &Value) -> Result<(), TickError> {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                out.insert(k.clone(), v.clone());
            }
            Ok(())
        }
        _ => Err(TickError("argument after ** must be a mapping".into())),
    }
}

/// `accountable_ids(sched.created_by, *(sched.editor_ids or []))`.
fn schedule_accountable(sched: &Schedule) -> Vec<String> {
    let editors: Vec<Value> = sched.editor_ids.as_ref().map(list_or_empty).unwrap_or_default();
    let mut ids: Vec<Option<&str>> = vec![sched.created_by.as_deref()];
    ids.extend(editors.iter().map(|v| v.as_str()));
    accountable_ids(ids)
}

async fn fire(s: &S, sched: &Schedule, now: DateTime<Utc>) -> Result<(), TickError> {
    let Some(tmpl) = get_template(&s.db, &sched.job_template_id).await? else {
        return Ok(());
    };
    if !tmpl.enabled {
        return Ok(());
    }
    let run_id = models::new_id();
    let mut merged = Map::new();
    merge_into(&mut merged, &tmpl.default_params)?;
    merge_into(&mut merged, &sched.params_override)?;
    for (k, v) in template_code_params(&tmpl) {
        merged.insert(k, v);
    }
    // "_" keys are this service's own markers: none may come from stored data.
    let mut params = without_internal(&Value::Object(merged));
    let accountable = schedule_accountable(sched);
    params.insert(
        ACCOUNTABLE_PARAM.into(),
        Value::Array(accountable.iter().map(|a| json!(a)).collect()),
    );
    let target_host_ids = tmpl.host_ids();
    // Recorded with the run: an approval starts it on the hosts this gate was decided on, not
    // on whatever the template lists by then.
    params.insert("_target_host_ids".into(), Value::Array(target_host_ids.clone()));
    params.insert("_credential_id".into(), serde_json::json!(tmpl.credential_id));
    params.insert("_run_id".into(), serde_json::json!(run_id));
    // A schedule runs with nobody signed in: everyone on record for it (author and editors)
    // must still be allowed what it does (run_authz), asked at every fire. Refused = a failed
    // run that says why, an audit row, and the cron cursor moves on.
    let mut legs = vec![Leg {
        target_host_ids: target_host_ids.clone(),
        mode: Some("default".into()),
        pinned_credential_id: tmpl.credential_id.clone().map(Value::String),
        params: Some(Value::Object(params.clone())),
        action_type: Some(tmpl.action_type.clone()),
        ..Default::default()
    }];
    let steps = if tmpl.action_type == "chain" { step_templates(s, &tmpl.chain_steps).await? } else { vec![] };
    legs.extend(chain_legs(&steps));
    // The template's author and editors pointed it at these hosts, and a chain's at its steps':
    // they answer for it like the schedule's own people. Each step template's, for that step.
    let refused = async {
        authorize_people(s, &accountable, &legs).await?;
        let authors = without(&template_people(&tmpl), &accountable);
        if !authors.is_empty() {
            authorize_people(s, &authors, &legs).await?;
        }
        let mut asked = accountable.clone();
        asked.extend(authors);
        for step in &steps {
            let step_authors = without(&template_people(step), &asked);
            if !step_authors.is_empty() {
                authorize_people(s, &step_authors, &[template_leg(step)]).await?;
            }
        }
        Ok::<(), crate::run_authz::Refusal>(())
    }
    .await;
    if let Err((_, reason)) = refused {
        let next = cron_next(&sched.cron_expression, local_now(&sched.timezone, now))?;
        models::insert_run(&s.db, &run_id, &sched.job_template_id, &format!("schedule:{}", sched.id), "failed", params.clone(), None).await?;
        sqlx::query("UPDATE za_job_runs SET output_lines = $2::text::json, ended_at = $3 WHERE id = $1")
            .bind(&run_id)
            .bind(dumps_db(&json!([format!("[refused] {reason}")])))
            .bind(now)
            .execute(&s.db)
            .await?;
        update_schedule(s, &sched.id, next, now).await?;
        audit(
            s,
            None,
            "job.refused",
            "job_run",
            &run_id,
            json!({"schedule_id": sched.id, "schedule": sched.name, "template": tmpl.name,
                   "reason": "not_authorized", "detail": reason, "accountable_user_ids": accountable}),
            "failure",
        )
        .await;
        tracing::warn!(target: "app.scheduler", "scheduled run refused: {reason} (schedule {}, run {run_id})", sched.name);
        return Ok(());
    }
    // Production is gated regardless of trigger mechanism.
    let mut force_approval = any_production_hosts(s, &target_host_ids).await?;
    let skipped: Vec<String> = if force_approval {
        vec![PRODUCTION.to_string()]
    } else {
        vec![]
    };
    if let Some(w) = people_waiver(s, &accountable, &skipped).await {
        if truthy(&w) {
            params.insert(WAIVER_PARAM.into(), w);
            force_approval = false;
        }
    }

    // A schedule firing again while its previous run is still going: skipped, and the cron
    // cursor still advances (evaluated in UTC on this path, as in Python).
    if let Some(busy) = live_run_id(s, &sched.job_template_id).await? {
        tracing::warn!(target: "app.scheduler", schedule = %sched.name, template_id = %sched.job_template_id, live_run_id = %busy, "scheduled run skipped \u{2014} previous run still live");
        let next = cron_next(&sched.cron_expression, now.with_timezone(&Tz::UTC))?;
        update_schedule(s, &sched.id, next, now).await?;
        return Ok(());
    }

    let triggered_by = format!("schedule:{}", sched.id);
    let status = if force_approval {
        "pending_approval"
    } else {
        "pending"
    };
    // croniter runs before the commit: an expression it cannot step saves neither row.
    let next = cron_next(
        &sched.cron_expression,
        local_now(&sched.timezone, now),
    )?;
    models::insert_run(
        &s.db,
        &run_id,
        &sched.job_template_id,
        &triggered_by,
        status,
        params.clone(),
        None,
    )
    .await?;
    update_schedule(s, &sched.id, next, now).await?;

    if force_approval {
        tracing::info!(target: "app.scheduler", run_id = %run_id, schedule = %sched.name, "scheduled run held for approval (production host)");
        return Ok(());
    }
    let executor = if NO_RERUN_ACTIONS.contains(&tmpl.action_type.as_str()) {
        None
    } else {
        s.registry().get(&tmpl.action_type)
    };
    let Some(executor) = executor else {
        tracing::warn!(target: "app.scheduler", "no executor for action_type={} (run_id={})", tmpl.action_type, run_id);
        return Ok(());
    };
    let req = RunRequest {
        action_type: tmpl.action_type.clone(),
        target_host_ids: target_host_ids.iter().map(py_str).collect(),
        credential_id: tmpl.credential_id.clone(),
        params,
        triggered_by: Some(triggered_by),
    };
    tokio::spawn(runner::execute(
        s.clone(),
        run_id.clone(),
        executor,
        req,
        ExecOpts::new(),
    ));
    tracing::info!(target: "app.scheduler", run_id = %run_id, schedule = %sched.name, "scheduled job run started");
    Ok(())
}

async fn update_schedule(
    s: &S,
    id: &str,
    next: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), TickError> {
    sqlx::query("UPDATE za_schedules SET next_run_at = $2, last_run_at = $3 WHERE id = $1")
        .bind(id)
        .bind(next)
        .bind(now)
        .execute(&s.db)
        .await?;
    Ok(())
}

/// `_tick`.
pub async fn tick(s: &S) -> Result<(), TickError> {
    let now = models::now();
    // Guarded: a missed alert is bad, a stopped scheduler is worse.
    if let Err(e) = alert_stalled_runs(s, now).await {
        tracing::error!(target: "app.scheduler", error = %e.0, "stalled-run check failed");
    }
    let q = format!(
        "SELECT {SCHEDULE_COLS} FROM za_schedules WHERE za_schedules.enabled IS true AND za_schedules.next_run_at <= $1"
    );
    let rows = sqlx::query(&q).bind(now).fetch_all(&s.db).await?;
    let mut schedules = vec![];
    for r in rows {
        schedules.push(Schedule::from_row(&r)?);
    }
    for sched in &schedules {
        fire(s, sched, now).await?;
    }
    Ok(())
}

/// `scheduler_loop`: a tick now, then one every 60 s after the previous one ends.
pub async fn scheduler_loop(s: S) {
    loop {
        if let Err(e) = tick(&s).await {
            tracing::error!(target: "app.scheduler", error = %e.0, "scheduler tick error");
        }
        tokio::time::sleep(Duration::from_secs(LOOP_SECONDS)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// Parity hook (rust/parity/run_automation_c2.sh): one scheduler or housekeeping tick
    /// against the database in C2_DB_URL, then C2_WAIT seconds for spawned runs.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn c2_tick_once() {
        let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&env("C2_DB_URL", ""))
            .await
            .expect("db");
        let cfg = crate::state::Cfg {
            service_jwt_secret: env("SERVICE_JWT_SECRET", ""),
            gateway_signing_pub: String::new(),
            automation_signing_key: env("AUTOMATION_SIGNING_KEY", ""),
            caller_pubs: Default::default(),
            identity_service_url: env("IDENTITY_SERVICE_URL", ""),
            inventory_service_url: env("INVENTORY_SERVICE_URL", ""),
            recording_service_url: env("RECORDING_SERVICE_URL", ""),
            redis_url: env("REDIS_URL", "redis://127.0.0.1:1/0"),
            job_exec_timeout_seconds: env("JOB_EXEC_TIMEOUT_SECONDS", "3600").parse().unwrap(),
            max_output_lines: 500,
            ssh_known_hosts_path: String::new(),
            es_url: env("ES_URL", ""),
            es_index_prefix: env("ES_INDEX_PREFIX", "seyalrun"),
        };
        let s: S = std::sync::Arc::new(crate::state::AppState::new(db, cfg));
        let _ = s.executors.set(crate::exec::Registry::builtin());
        match env("C2_TICK", "").as_str() {
            "scheduler" => println!("C2-TICK {:?}", tick(&s).await),
            "housekeeping" => println!("C2-TICK {:?}", crate::housekeeping::tick(&s).await),
            other => panic!("C2_TICK={other}"),
        }
        let wait: u64 = env("C2_WAIT", "0").parse().unwrap();
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }

    #[test]
    fn local_now_falls_back_to_utc() {
        let t = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
        assert_eq!(local_now("", t).timezone(), Tz::UTC);
        assert_eq!(local_now("Not/AZone", t).timezone(), Tz::UTC);
        let ny = local_now("America/New_York", t);
        assert_eq!(ny.format("%H").to_string(), "08");
    }

    #[test]
    fn params_merge_requires_mappings() {
        let mut m = Map::new();
        assert!(merge_into(&mut m, &json!({"a": 1})).is_ok());
        assert!(merge_into(&mut m, &json!([])).is_err());
        assert!(merge_into(&mut m, &Value::Null).is_err());
        assert!(params_dict(&Value::Null).unwrap().is_empty());
        assert!(params_dict(&json!([])).unwrap().is_empty());
        assert!(params_dict(&json!([1])).is_err());
    }

    #[test]
    fn accountable_from_creator_and_editors() {
        let sched = Schedule {
            id: "s".into(),
            job_template_id: "t".into(),
            name: "n".into(),
            cron_expression: "* * * * *".into(),
            timezone: "UTC".into(),
            params_override: json!({}),
            enabled: true,
            next_run_at: None,
            last_run_at: None,
            created_by: Some("a".into()),
            editor_ids: Some(json!(["b", "a", "", "c"])),
            created_at: None,
        };
        assert_eq!(schedule_accountable(&sched), vec!["a", "b", "c"]);
    }
}
