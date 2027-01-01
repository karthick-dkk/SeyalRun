//! app/plugins/executors/chain.py: executor `chain`, a template that is an ordered list of
//! other templates. Each step replays the step template's own defaults as a child run
//! (`parent_run_id`), awaited in turn through `runner::execute`.

use super::agent::tname;
use super::{ExecError, Executor, Publisher, Registry, RunRequest, RunResult, BASE_SUMMARY};
use crate::approval::{
    any_production_hosts, deciders, people_waiver, without_internal, PRODUCTION, TEMPLATE, WAIVER_PARAM,
};
use crate::attribution::ACCOUNTABLE_PARAM;
use crate::run_authz::{authorize_people, template_people, without, Leg};
use crate::models::{get_template, get_run, insert_run, Template};
use crate::params::template_code_params;
use crate::pyval::{py_repr, py_str, truthy};
use crate::runner::{execute, ExecOpts};
use crate::state::S;
use async_trait::async_trait;
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub fn register(r: &mut Registry) {
    r.add(Arc::new(ChainExecutor));
}

/// `app._host_ops.NO_RERUN_ACTIONS`.
const NO_RERUN_ACTIONS: [&str; 4] = ["package_ops", "host_reboot", "server_policy", "benchmark_scan"];

/// A database / gateway failure that Python would raise from SQLAlchemy or httpx; its exact
/// text is not reproducible (the integrator's helpers return `Fail::Unhandled`).
fn unhandled(what: &str) -> ExecError {
    ExecError(format!("{what} failed"))
}

/// `step.get(k)` on a chain step (AttributeError for a non-dict step).
fn sget<'a>(step: &'a Value, k: &str) -> Result<Option<&'a Value>, ExecError> {
    super::agent::dget(step, k)
}

/// `session.get(ZAJobTemplate, template_id)`.
async fn load_template(s: &S, template_id: Option<&Value>) -> Result<Option<Template>, ExecError> {
    match template_id {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => get_template(&s.db, id)
            .await
            .map_err(|_| unhandled("template lookup")),
        // asyncpg refuses a non-str primary key for a String column.
        Some(other) => Err(ExecError(format!(
            "invalid input for query argument $1: {} (expected str, got {})",
            py_repr(other),
            tname(other)
        ))),
    }
}

/// Python iteration over `_chain_steps` (a list in every real run).
fn steps_of(v: Option<&Value>) -> Result<Vec<Value>, ExecError> {
    match v.filter(|v| truthy(v)) {
        None => Ok(vec![]),
        Some(Value::Array(a)) => Ok(a.clone()),
        Some(Value::Object(m)) => Ok(m.keys().map(|k| json!(k)).collect()),
        Some(Value::String(s)) => Ok(s.chars().map(|c| json!(c.to_string())).collect()),
        Some(other) => Err(ExecError(format!("'{}' object is not iterable", tname(other)))),
    }
}

/// `list(tmpl.target_host_ids or [])` as RunRequest ids.
fn host_id_strings(ids: &[Value]) -> Vec<String> {
    ids.iter().map(py_str).collect()
}

pub struct ChainExecutor;

struct Waiver {
    decided_by: Vec<String>,
    waived: Option<Value>,
}

impl Waiver {
    /// `waive(reason)`: asks identity-service until a waiver is granted, then keeps it.
    async fn waive(&mut self, s: &S, reason: &str) -> bool {
        if self.waived.is_none() {
            self.waived = people_waiver(s, &self.decided_by, &[reason.to_string()]).await;
        }
        self.waived.is_some()
    }
}

#[async_trait]
impl Executor for ChainExecutor {
    fn name(&self) -> &'static str {
        "chain"
    }
    fn module(&self) -> &'static str {
        "app.plugins.executors.chain"
    }
    fn class(&self) -> &'static str {
        "ChainExecutor"
    }
    fn summary(&self) -> &'static str {
        BASE_SUMMARY
    }

    async fn execute(&self, s: &S, req: &RunRequest, publish: &Publisher) -> Result<RunResult, ExecError> {
        let steps = steps_of(req.params.get("_chain_steps"))?;
        let parent_run_id: Option<String> = req.params.get("_run_id").and_then(|v| match v {
            Value::Null => None,
            other => Some(py_str(other)),
        });
        if steps.is_empty() {
            return Ok(RunResult::new(false, "chain has no steps configured", Some(1)));
        }

        // {template_id: template} — one entry per distinct id, first-seen order.
        let mut step_templates: Vec<(Value, Option<Template>)> = vec![];
        for step in &steps {
            let tid = sget(step, "template_id")?.cloned().unwrap_or(Value::Null);
            if matches!(tid, Value::Array(_) | Value::Object(_)) {
                return Err(ExecError(format!("unhashable type: '{}'", tname(&tid))));
            }
            let t = load_template(s, Some(&tid)).await?;
            match step_templates.iter_mut().find(|(k, _)| *k == tid) {
                Some(slot) => slot.1 = t,
                None => step_templates.push((tid, t)),
            }
        }
        // Whoever wrote or edited the chain put these steps in it.
        let chain_authors: Vec<String> = match &parent_run_id {
            Some(pid) => match get_run(&s.db, pid).await.map_err(|_| unhandled("run lookup"))? {
                Some(parent) => get_template(&s.db, &parent.job_template_id)
                    .await
                    .map_err(|_| unhandled("template lookup"))?
                    .map(|t| template_people(&t))
                    .unwrap_or_default(),
                None => vec![],
            },
            None => vec![],
        };
        let all_step_host_ids: Vec<Value> = step_templates
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .flat_map(|t| t.host_ids())
            .collect();

        let accountable: Vec<String> = match req.params.get(ACCOUNTABLE_PARAM) {
            Some(Value::Array(a)) => a.iter().filter(|v| truthy(v)).map(py_str).collect(),
            _ => vec![],
        };
        let mut w = Waiver {
            decided_by: deciders(req.triggered_by.as_deref(), &accountable),
            waived: None,
        };

        let production = any_production_hosts(s, &all_step_host_ids)
            .await
            .map_err(|_| unhandled("production check"))?;
        if production && !w.waive(s, PRODUCTION).await {
            publish
                .line(
                    "[error] this chain has a step targeting a production-tagged host — \
                     chains cannot run against production; run that step individually \
                     so it goes through the normal approval flow",
                )
                .await;
            return Ok(RunResult::new(false, "chain targets a production host — blocked", Some(1)));
        }

        let needs: Vec<String> = step_templates
            .iter()
            .filter_map(|(_, t)| t.as_ref())
            .filter(|t| t.requires_approval)
            .map(|t| py_repr(&Value::String(t.name.clone())))
            .collect();
        if !needs.is_empty() && !w.waive(s, TEMPLATE).await {
            publish
                .line(format!(
                    "[error] step template(s) {} require approval — \
                     run them individually so they go through the approval flow",
                    needs.join(", ")
                ))
                .await;
            return Ok(RunResult::new(false, "chain has a step that requires approval — blocked", Some(1)));
        }

        let n = steps.len();
        let mut overall_ok = true;
        for (i0, step) in steps.iter().enumerate() {
            let i = i0 + 1;
            let step_tmpl_id = sget(step, "template_id")?.cloned().unwrap_or(Value::Null);
            let continue_on_failure = sget(step, "continue_on_failure")?.is_some_and(truthy);
            publish
                .line(format!("=== step {i}/{n}: template {} ===", py_str(&step_tmpl_id)))
                .await;

            let step_tmpl = load_template(s, Some(&step_tmpl_id)).await?;
            let Some(step_tmpl) = step_tmpl else {
                publish
                    .line(format!("[error] step {i}: template {} not found", py_str(&step_tmpl_id)))
                    .await;
                overall_ok = false;
                if !continue_on_failure {
                    break;
                }
                continue;
            };
            if !step_tmpl.enabled {
                publish
                    .line(format!("[error] step {i}: template '{}' is disabled", step_tmpl.name))
                    .await;
                overall_ok = false;
                if !continue_on_failure {
                    break;
                }
                continue;
            }
            if step_tmpl.requires_approval && !w.waive(s, TEMPLATE).await {
                publish
                    .line(format!(
                        "[error] step {i}: '{}' now requires approval — chain stopped",
                        step_tmpl.name
                    ))
                    .await;
                return Ok(RunResult::new(false, "a chain step now requires approval — blocked", Some(1)));
            }
            if step_tmpl.action_type == "chain" || NO_RERUN_ACTIONS.contains(&step_tmpl.action_type.as_str()) {
                publish
                    .line(format!(
                        "[error] step {i}: '{}' cannot be a chain step \
                         (nested chains and Posture patching operations aren't supported)",
                        step_tmpl.name
                    ))
                    .await;
                overall_ok = false;
                if !continue_on_failure {
                    break;
                }
                continue;
            }

            let Some(step_executor) = s.registry().get(&step_tmpl.action_type) else {
                publish
                    .line(format!(
                        "[error] step {i}: no executor for action_type={}",
                        step_tmpl.action_type
                    ))
                    .await;
                overall_ok = false;
                if !continue_on_failure {
                    break;
                }
                continue;
            };

            let step_run_id = uuid::Uuid::new_v4().to_string();
            let target_host_ids = step_tmpl.host_ids();
            let mut stored = without_internal(&step_tmpl.default_params);
            stored.insert("_target_host_ids".into(), Value::Array(target_host_ids.clone()));
            stored.insert("_target_host_group_id".into(), json!(step_tmpl.target_host_group_id));
            stored.insert("_credential_mode".into(), json!("default"));
            stored.insert("_credential_id".into(), json!(step_tmpl.credential_id));
            stored.insert("_host_credentials".into(), json!({}));
            stored.insert("_dry_run".into(), json!(false));
            stored.insert("_max_parallel".into(), json!(step_tmpl.max_parallel));
            stored.insert("_forks".into(), json!(step_tmpl.forks));
            // A step runs on ITS template's hosts with ITS credential, not the chain's. The
            // person who started the chain (or everyone on record for the schedule that did) is
            // held to each step as to a run of their own (run_authz), asked now: the step
            // template may have changed since the chain was started.
            let tb = req.triggered_by.as_deref().unwrap_or("");
            let leg = Leg {
                target_host_ids: target_host_ids.clone(),
                mode: Some("default".into()),
                pinned_credential_id: step_tmpl.credential_id.clone().map(Value::String),
                params: Some(Value::Object(stored.clone())),
                action_type: Some(step_tmpl.action_type.clone()),
                ..Default::default()
            };
            let mut asked: Vec<String> = vec![];
            if tb.starts_with("user:") || tb.starts_with("schedule:") {
                asked = w.decided_by.clone();
                if let Err((_, detail)) = authorize_people(s, &w.decided_by, &[leg.clone()]).await {
                    publish
                        .line(format!("[error] step {i}: '{}' {detail} \u{2014} chain stopped", step_tmpl.name))
                        .await;
                    return Ok(RunResult::new(
                        false,
                        "a chain step is not authorized for whoever started the chain \u{2014} blocked",
                        Some(1),
                    ));
                }
            }
            // Whatever started the chain (an admin, a trigger): the step runs on hosts its
            // template's author and editors chose, in a chain its author and editors put it in.
            // They are held to the step too.
            let mut authors = chain_authors.clone();
            authors.extend(without(&template_people(&step_tmpl), &chain_authors));
            let authors = without(&authors, &asked);
            if !authors.is_empty() {
                if let Err((_, detail)) = authorize_people(s, &authors, &[leg]).await {
                    publish
                        .line(format!("[error] step {i}: '{}' {detail} \u{2014} chain stopped", step_tmpl.name))
                        .await;
                    return Ok(RunResult::new(
                        false,
                        "a chain step is not authorized for whoever wrote it \u{2014} blocked",
                        Some(1),
                    ));
                }
            }
            if let Some(waived) = w.waived.clone() {
                let mut skipped: Vec<Value> = vec![];
                if step_tmpl.requires_approval {
                    skipped.push(json!(TEMPLATE));
                }
                if production
                    && any_production_hosts(s, &target_host_ids)
                        .await
                        .map_err(|_| unhandled("production check"))?
                {
                    skipped.push(json!(PRODUCTION));
                }
                if !skipped.is_empty() {
                    let mut wv = match waived {
                        Value::Object(m) => m,
                        _ => Map::new(),
                    };
                    wv.insert("skipped".into(), Value::Array(skipped));
                    stored.insert(WAIVER_PARAM.into(), Value::Object(wv));
                }
            }

            insert_run(
                &s.db,
                &step_run_id,
                &step_tmpl.id,
                req.triggered_by.as_deref().unwrap_or(""),
                "pending",
                stored.clone(),
                parent_run_id.as_deref(),
            )
            .await
            .map_err(|_| unhandled("child run insert"))?;

            let mut params = stored;
            for (k, v) in template_code_params(&step_tmpl) {
                params.insert(k, v);
            }
            let step_req = RunRequest {
                action_type: step_tmpl.action_type.clone(),
                target_host_ids: host_id_strings(&target_host_ids),
                credential_id: step_tmpl.credential_id.clone(),
                params,
                triggered_by: req.triggered_by.clone(),
            };
            execute(
                s.clone(),
                step_run_id.clone(),
                step_executor,
                step_req,
                ExecOpts {
                    timeout_seconds: step_tmpl.timeout_seconds.map(i64::from),
                    template_name: step_tmpl.name.clone(),
                    retry_count: step_tmpl.retry_count as i64,
                    retry_delay_seconds: step_tmpl.retry_delay_seconds as i64,
                },
            )
            .await;

            let finished = get_run(&s.db, &step_run_id)
                .await
                .map_err(|_| unhandled("child run lookup"))?;
            let status = finished.as_ref().map(|r| r.status.clone());
            let step_ok = status.as_deref() == Some("success");
            publish
                .line(format!(
                    "[step {i}] {}: {}",
                    step_tmpl.name,
                    status.as_deref().unwrap_or("error")
                ))
                .await;
            if !step_ok {
                overall_ok = false;
                if !continue_on_failure {
                    publish
                        .line(format!(
                            "[chain] stopping — step {i} failed and continue_on_failure is not set"
                        ))
                        .await;
                    break;
                }
            }
        }
        Ok(RunResult::new(overall_ok, "", Some(if overall_ok { 0 } else { 1 })))
    }
}
