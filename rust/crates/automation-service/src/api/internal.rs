//! app/api/internal.py: the endpoints other services call with the shared service token AND
//! an X-Caller-Token signed with their own Ed25519 key (deps.internal_caller): Zabbix- and
//! rotation-triggered runs, in-app notifications, posture facts runs, package/reboot/policy
//! operations and a rollout's drain/undrain hook runs.
//!
//! Python mutates one session and commits once, so a request that ends in an HTTPException
//! part-way (a 403/503 from the production gate, the early "reused" answer of host-runs)
//! leaves nothing behind. Here every write a handler makes is collected in [`Writes`] and
//! applied in one transaction exactly where Python commits.

use crate::approval::{
    self, any_production_hosts, deciders, people_waiver, users_are_admins, without_internal,
    AuditEntry, PRODUCTION, TEMPLATE, WAIVER_PARAM,
};
use crate::attribution::{accountable_ids, ACCOUNTABLE_PARAM};
use crate::deps::Deps;
use crate::exec::{Executor, RunRequest};
use crate::fapi::{check_list_len, http, json_response, model_input_error, Body_, Fail, Fields, Res};
use crate::models::{self, db_err, get_template, now, Run, Template, RUN_COLS};
use crate::params::{filter_caller_params, template_code_params};
use crate::posture::{self, tunable_params, POSTURE_ACTION};
use crate::pyval::{dumps_db, py_repr, py_str, truthy};
use crate::runner::{self, ExecOpts};
use crate::util::{
    APPROVED_BY_PARAM, HOOK_TEMPLATE_PARAM, HOST_OP_PARAM, NO_RERUN_ACTIONS, OP_TOKEN_PARAM,
    READ_ONLY_OPS,
};
use crate::Ctx;
use axum::response::Response;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::{Arc, OnceLock};

// Who may call which endpoint, proven by the caller's own Ed25519 key.
const INV: &str = "inventory-service";
const ZBX: &str = "zabbix-integration-service";
const POS: &str = "posture-service";
const IDN: &str = "identity-service";
/// Rotation, Zabbix triggers and webhooks.
const RUN_STARTERS: [&str; 2] = [INV, ZBX];
const RUN_READERS: [&str; 2] = [POS, ZBX];
const NOTIFIERS: [&str; 3] = [IDN, INV, POS];
const POSTURE: [&str; 1] = [POS];

const LIVE_STATUSES: &str = "('pending','running','pending_approval')";

/// `router = APIRouter(dependencies=[Depends(require_service_token)])` + the route's
/// `internal_caller(...)`: a missing service token is collected (422 later), a bad one is a
/// 401, and the caller check (503/403) runs before the body is validated.
fn gate<'a>(c: &'a Ctx, allowed: &[&str]) -> Res<Deps<'a>> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.internal_caller(allowed)?;
    Ok(d)
}

/// Validates the JSON body as one pydantic model; its errors join the dependency errors.
fn parse_body<T>(
    d: &mut Deps,
    body: &Body_,
    parse: impl FnOnce(&mut Fields) -> Option<T>,
) -> Option<T> {
    if let Some(e) = model_input_error(body) {
        d.errs.push(e);
        return None;
    }
    let Body_::Json(Value::Object(o)) = body else {
        return None;
    };
    let mut f = Fields::new(o);
    let r = parse(&mut f);
    let ok = f.errs.is_empty();
    d.errs.extend(f.errs);
    if ok {
        r
    } else {
        None
    }
}

/// `list[str] = Field(default_factory=list, max_length=...)`. pydantic counts items while it
/// validates them and stops with `too_long` the moment the count passes the maximum, so a list
/// that is too long reports only that (item errors before it are dropped).
fn str_list(
    f: &mut Fields,
    name: &str,
    required: bool,
    min: Option<usize>,
    max: Option<usize>,
) -> Option<Vec<String>> {
    let obj = f.obj;
    if let (Some(m), Some(v @ Value::Array(a))) = (max, obj.get(name)) {
        if a.len() > m {
            if let Err(e) = check_list_len(a.len(), f.loc(name), v, None, Some(m)) {
                f.push(e);
            }
            return None;
        }
    }
    f.str_list(name, required, min, max)
}

/// HostOpApproval: a rollout a second person approved, as posture-service recorded it.
#[derive(Clone, Debug)]
struct Approval {
    reference: String,
    approved_by: String,
    accountable_user_ids: Vec<String>,
}

/// `approval: HostOpApproval | None = None`.
fn approval_field(f: &mut Fields) -> Option<Option<Approval>> {
    let m = f.model("approval", false)?;
    let Some(m) = m else {
        return Some(None);
    };
    let mut g = Fields::nested(m, f.loc("approval"));
    let reference = g.req_str("reference", Some(1), Some(80));
    let approved_by = g.req_str("approved_by", Some(1), Some(36));
    let acc = str_list(&mut g, "accountable_user_ids", false, None, Some(200));
    let ok = g.errs.is_empty();
    for e in g.errs {
        f.push(e);
    }
    if !ok {
        return None;
    }
    Some(Some(Approval {
        reference: reference?,
        approved_by: approved_by?,
        accountable_user_ids: acc?,
    }))
}

fn ids_of(v: &[String]) -> impl Iterator<Item = Option<&str>> {
    v.iter().map(|s| Some(s.as_str()))
}

/// Python iteration over a stored JSON value (`for x in value or []`): a list's items, a
/// dict's keys, a str's characters; a truthy number or bool is not iterable (TypeError).
fn py_iter(v: Option<&Value>) -> Res<Vec<Value>> {
    let Some(v) = v.filter(|v| truthy(v)) else {
        return Ok(vec![]);
    };
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::Object(m) => Ok(m.keys().map(|k| Value::String(k.clone())).collect()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        _ => Err(Fail::Unhandled),
    }
}

/// `accountable_ids(*values)` over stored values: truthy ones, de-duplicated, in order.
fn accountable_values(items: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let mut out: Vec<Value> = vec![];
    for u in items {
        if truthy(&u) && !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

/// `tmpl.created_by, *(tmpl.editor_ids or [])`.
fn template_people(t: &Template) -> Res<Vec<Value>> {
    let mut v = vec![t.created_by.clone().map(Value::String).unwrap_or(Value::Null)];
    v.extend(py_iter(t.editor_ids.as_ref())?);
    Ok(v)
}

fn repr(s: &str) -> String {
    py_repr(&Value::String(s.to_string()))
}

fn s_val(v: &[String]) -> Vec<Value> {
    v.iter().map(|s| Value::String(s.clone())).collect()
}

/// `_waive(params, skipped)`.
fn waive(params: &mut Map<String, Value>, skipped: &Option<Vec<String>>) {
    if let Some(s) = skipped.as_ref().filter(|s| !s.is_empty()) {
        params.insert(WAIVER_PARAM.into(), sr_adminapproval::waiver(s));
    }
}

// ------------------------------------------------------------------ the session's writes

struct NewRun {
    id: String,
    template_id: String,
    triggered_by: String,
    status: &'static str,
    params: Map<String, Value>,
}

/// What the request has done to its session so far; applied by [`Writes::commit`].
#[derive(Default)]
struct Writes {
    /// Runs `_supersede` cancelled (their in-memory state is final at commit).
    superseded: Vec<Run>,
    added: Vec<NewRun>,
}

impl Writes {
    /// `_supersede(run, why)`: status cancelled, ended now, a `[cancelled]` line appended.
    fn supersede(&mut self, run: &mut Run, why: &str) {
        run.status = "cancelled".into();
        run.ended_at = Some(now());
        let mut lines = if truthy(&run.output_lines) {
            match &run.output_lines {
                Value::Array(a) => a.clone(),
                other => py_iter(Some(other)).unwrap_or_default(),
            }
        } else {
            vec![]
        };
        lines.push(Value::String(format!("[cancelled] {why}")));
        run.output_lines = Value::Array(lines);
        match self.superseded.iter_mut().find(|r| r.id == run.id) {
            Some(r) => *r = run.clone(),
            None => self.superseded.push(run.clone()),
        }
    }

    fn add(&mut self, r: NewRun) {
        self.added.push(r);
    }

    /// `await session.commit()`: one transaction. A run that waits for approval is stamped
    /// with its template's version (app/_template_version.py's before_insert).
    async fn commit(self, c: &Ctx) -> Res<()> {
        if self.superseded.is_empty() && self.added.is_empty() {
            return Ok(());
        }
        let mut stamped = Vec::with_capacity(self.added.len());
        for mut r in self.added {
            if r.status == "pending_approval" {
                let v = models::template_version(&c.s.db, &r.template_id).await?;
                r.params
                    .insert(approval::TEMPLATE_VERSION_PARAM.into(), json!(v));
            }
            stamped.push(r);
        }
        let mut tx = c.s.db.begin().await.map_err(db_err)?;
        for run in &self.superseded {
            sqlx::query(
                "UPDATE za_job_runs SET status = $2, ended_at = $3, output_lines = $4::text::json WHERE id = $1",
            )
            .bind(&run.id)
            .bind(&run.status)
            .bind(run.ended_at)
            .bind(dumps_db(&run.output_lines))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        for r in stamped {
            sqlx::query(
                "INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, \
                 host_results, parent_run_id, started_at) \
                 VALUES ($1,$2,$3,$4,$5::text::json,'[]'::json,'{}'::json,NULL,$6)",
            )
            .bind(&r.id)
            .bind(&r.template_id)
            .bind(&r.triggered_by)
            .bind(r.status)
            .bind(dumps_db(&Value::Object(r.params)))
            .bind(now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)
    }
}

// ------------------------------------------------------------------ gating

/// `_production_gated`: true when this run must wait for a per-run approval. `skipped` is
/// Some only when the requester is an admin: a production host then needs no approval and
/// the reason is recorded. A rollout approval is checked (F-2) and recorded in the audit
/// chain before it is accepted.
async fn production_gated(
    c: &Ctx,
    host_id: &str,
    requested_by: &str,
    approval: Option<&Approval>,
    action: &str,
    run_id: &str,
    skipped: &mut Option<Vec<String>>,
) -> Res<bool> {
    if !any_production_hosts(&c.s, &[json!(host_id)]).await? {
        return Ok(false);
    }
    let Some(a) = approval else {
        if let Some(s) = skipped {
            s.push(PRODUCTION.into());
            return Ok(false);
        }
        return Ok(true);
    };
    if a.approved_by == requested_by || a.accountable_user_ids.contains(&a.approved_by) {
        return http(403, "the approver is accountable for this change and cannot approve it");
    }
    let details = json!({
        "via": "patch_rollout", "reference": a.reference, "requested_by": requested_by,
        "host_id": host_id, "action_type": action,
    });
    approval::log_action(
        &c.s,
        AuditEntry {
            user_id: Some(&a.approved_by),
            username: "",
            action: "job.approve",
            resource_type: "job_run",
            resource_id: run_id,
            details,
            result: Some("success"),
            critical: true,
        },
    )
    .await
    .map_err(|_| {
        Fail::Http(
            503,
            "approval could not be recorded in the audit log; the run was not started".into(),
        )
    })?;
    Ok(false)
}

/// `_admin_waivable`: identity-service's current answer about the requester.
async fn admin_waivable(c: &Ctx, requested_by: &str) -> bool {
    users_are_admins(&c.s, &[requested_by.to_string()]).await
}

/// `_dispatch_host_op`: `timeout_seconds` can only tighten the template's limit. The run is
/// live before the first poll can see it.
fn dispatch_host_op(
    c: &Ctx,
    run_id: String,
    executor: Arc<dyn Executor>,
    req: RunRequest,
    tmpl: &Template,
    timeout_seconds: Option<i64>,
) {
    let limit = tighten(tmpl.timeout_seconds.map(i64::from), timeout_seconds);
    c.s.live_add(&run_id);
    let opts = ExecOpts {
        timeout_seconds: limit,
        template_name: tmpl.name.clone(),
        ..ExecOpts::new()
    };
    tokio::spawn(runner::execute(c.s.clone(), run_id, executor, req, opts));
}

/// `min(limit, t) if limit else t`, applied only when `t` is truthy.
fn tighten(limit: Option<i64>, t: Option<i64>) -> Option<i64> {
    match t.filter(|t| *t != 0) {
        None => limit,
        Some(t) => match limit.filter(|l| *l != 0) {
            Some(l) => Some(l.min(t)),
            None => Some(t),
        },
    }
}

fn accepted(v: Value) -> Response {
    json_response(202, &v)
}

async fn live_runs_of(c: &Ctx, template_id: &str) -> Res<Vec<Run>> {
    let q = format!(
        "SELECT {RUN_COLS} FROM za_job_runs WHERE job_template_id = $1 AND status IN {LIVE_STATUSES}"
    );
    let rows = sqlx::query(&q)
        .bind(template_id)
        .fetch_all(&c.s.db)
        .await
        .map_err(db_err)?;
    rows.iter()
        .map(|r| Run::from_row(r).map_err(db_err))
        .collect()
}

// ------------------------------------------------------------------ POST /internal/job-runs

struct RunCreate {
    job_template_id: String,
    triggered_by: String,
    params: Map<String, Value>,
    target_host_ids: Vec<String>,
    accountable_user_ids: Vec<String>,
}

pub async fn create_run(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::fapi::read_body(&c.headers, raw)?;
    let mut d = gate(c, &RUN_STARTERS)?;
    let p = parse_body(&mut d, &body, |f| {
        let job_template_id = f.req_str("job_template_id", None, None);
        let triggered_by = f.req_str("triggered_by", None, None);
        let params = f.def_dict("params");
        let target_host_ids = str_list(f, "target_host_ids", false, None, None);
        let accountable_user_ids = str_list(f, "accountable_user_ids", false, None, None);
        Some(RunCreate {
            job_template_id: job_template_id?,
            triggered_by: triggered_by?,
            params: params?,
            target_host_ids: target_host_ids?,
            accountable_user_ids: accountable_user_ids?,
        })
    });
    d.finish()?;
    let p = p.ok_or(Fail::Unhandled)?;

    let Some(tmpl) = get_template(&c.s.db, &p.job_template_id).await? else {
        return http(404, "job template not found");
    };
    // Disabling a template stops it for every trigger, not only for the Run button.
    if !tmpl.enabled {
        return http(400, "template is disabled");
    }
    if NO_RERUN_ACTIONS.contains(&tmpl.action_type.as_str()) {
        return http(400, "this template is run by Posture → Patching only");
    }
    let run_id = models::new_id();
    let target_host_ids: Vec<Value> = if p.target_host_ids.is_empty() {
        tmpl.host_ids()
    } else {
        s_val(&p.target_host_ids)
    };
    // Webhook payloads are attacker-influenceable: caller params are allowlisted and the code
    // that runs comes from the template only.
    let caller_params = filter_caller_params(&tmpl, &p.params).map_err(|e| Fail::Http(400, e.0))?;
    let mut params = without_internal(&tmpl.default_params);
    params.extend(caller_params);
    params.extend(template_code_params(&tmpl));
    // No superadmin stands behind a trigger's payload: it sets no ansible_* variable.
    let chosen = crate::params::caller_reserved_vars(&params, &tmpl.default_params);
    if !chosen.is_empty() {
        return http(400, crate::params::reserved_refusal(&chosen));
    }
    // The run reaches hosts with the template's credential on somebody's word (run_authz): the
    // person triggered_by names (a manual trigger, a rotation an admin asked for) must hold a
    // grant on every host and credential it uses, exactly as if they had pressed Run; a machine
    // trigger (Zabbix event, webhook) is held to the people on record for its binding. Asked
    // before a run row exists. A machine trigger with nobody on record is let through: only a
    // superadmin creates or edits a trigger binding (zabbix-integration-service), the rotation
    // sweep ("system:") runs the rotation policy an admin set on the credential's own hosts,
    // and this endpoint accepts only those two services' signed calls.
    let answerable = crate::run_authz::trigger_people(&p.triggered_by, &p.accountable_user_ids);
    if !answerable.is_empty() {
        let mut legs = vec![crate::run_authz::Leg {
            target_host_ids: target_host_ids.clone(),
            mode: Some("default".into()),
            pinned_credential_id: tmpl.credential_id.clone().map(Value::String),
            params: Some(Value::Object(params.clone())),
            action_type: Some(tmpl.action_type.clone()),
            ..Default::default()
        }];
        legs.extend(crate::run_authz::template_legs(&c.s, &tmpl).await?);
        if let Err((status, detail)) = crate::run_authz::authorize_people(&c.s, &answerable, &legs).await {
            return http(status, detail);
        }
    }
    params.insert(
        ACCOUNTABLE_PARAM.into(),
        json!(accountable_ids(ids_of(&p.accountable_user_ids))),
    );
    // The hosts the gate below is decided on are the hosts the run is for: recorded with the
    // run, so an approval starts it on exactly these (approve_run never falls back to the
    // template's own list, which may differ from what the caller asked for).
    params.insert("_target_host_ids".into(), Value::Array(target_host_ids.clone()));
    params.insert("_credential_id".into(), json!(tmpl.credential_id));
    params.insert("_run_id".into(), json!(run_id));

    // Production is gated whatever triggered the run; a trigger admins configured (and fired)
    // needs no second admin.
    // The template's own requires_approval holds for a trigger exactly as it does for a
    // person pressing Run.
    let production = any_production_hosts(&c.s, &target_host_ids).await?;
    let mut force_approval = tmpl.requires_approval || production;
    let mut skipped: Vec<String> = vec![];
    if tmpl.requires_approval {
        skipped.push(TEMPLATE.into());
    }
    if production {
        skipped.push(PRODUCTION.into());
    }
    let who = deciders(Some(p.triggered_by.as_str()), &p.accountable_user_ids);
    if let Some(w) = people_waiver(&c.s, &who, &skipped).await {
        params.insert(WAIVER_PARAM.into(), w);
        force_approval = false;
    }
    let status = if force_approval {
        "pending_approval"
    } else {
        "pending"
    };
    models::insert_run(
        &c.s.db,
        &run_id,
        &p.job_template_id,
        &p.triggered_by,
        status,
        params.clone(),
        None,
    )
    .await?;
    if force_approval {
        return Ok(accepted(
            json!({"run_id": run_id, "status": "pending_approval"}),
        ));
    }
    if let Some(executor) = c.s.registry().get(&tmpl.action_type) {
        let req = RunRequest {
            action_type: tmpl.action_type.clone(),
            target_host_ids: target_host_ids.iter().map(py_str).collect(),
            credential_id: tmpl.credential_id.clone(),
            params,
            triggered_by: Some(p.triggered_by.clone()),
        };
        tokio::spawn(runner::execute(
            c.s.clone(),
            run_id.clone(),
            executor,
            req,
            ExecOpts::new(),
        ));
    }
    Ok(accepted(json!({"run_id": run_id})))
}

// ------------------------------------------------------------------ POST /internal/notifications

struct NotificationCreate {
    user_id: Option<String>,
    severity: String,
    title: String,
    message: String,
    source_type: String,
    source_id: Option<String>,
}

pub async fn create_notification(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::fapi::read_body(&c.headers, raw)?;
    let mut d = gate(c, &NOTIFIERS)?;
    let p = parse_body(&mut d, &body, |f| {
        let user_id = f.opt_str("user_id");
        let severity = f.literal("severity", &["info", "medium", "critical"], Some("info"));
        let title = f.req_str("title", None, Some(300));
        let message = f.def_str("message", "", Some(2000));
        let source_type = f.def_str("source_type", "external", Some(30));
        let source_id = f.opt_str_max("source_id", 36);
        Some(NotificationCreate {
            user_id: user_id?,
            severity: severity?,
            title: title?,
            message: message?,
            source_type: source_type?,
            source_id: source_id?,
        })
    });
    d.finish()?;
    let p = p.ok_or(Fail::Unhandled)?;
    let n = runner::create_notification(
        &c.s,
        p.user_id.as_deref(),
        &p.severity,
        &p.title,
        &p.message,
        &p.source_type,
        p.source_id.as_deref(),
    )
    .await
    .map_err(|_| Fail::Unhandled)?;
    Ok(json_response(201, &json!({"id": n.id})))
}

// ------------------------------------------------------------------ POST /internal/posture/facts-runs

struct FactsCreate {
    host_ids: Vec<String>,
    requested_by: String,
    approval: Option<Approval>,
}

/// One read-only facts run per host. A host with a live facts run gets that run back; a
/// production host goes through the approval gate like any other job.
pub async fn facts_runs(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::fapi::read_body(&c.headers, raw)?;
    let mut d = gate(c, &POSTURE)?;
    let p = parse_body(&mut d, &body, |f| {
        let host_ids = str_list(f, "host_ids", true, Some(1), Some(1000));
        let requested_by = f.req_str("requested_by", Some(1), Some(36));
        let approval = approval_field(f);
        Some(FactsCreate {
            host_ids: host_ids?,
            requested_by: requested_by?,
            approval: approval?,
        })
    });
    d.finish()?;
    let p = p.ok_or(Fail::Unhandled)?;

    let Some(executor) = c.s.registry().get(POSTURE_ACTION) else {
        return http(503, "posture_facts executor is not loaded");
    };
    let tmpl = posture::ensure_posture_template(&c.s).await?;
    let waivable = admin_waivable(c, &p.requested_by).await;
    let wanted = |hid: &Value| p.host_ids.iter().any(|h| hid.as_str() == Some(h.as_str()));

    let mut w = Writes::default();
    let mut runs = live_runs_of(c, &tmpl.id).await?;
    let mut live: Vec<(Value, usize)> = vec![];
    for i in 0..runs.len() {
        for hid in py_iter(runs[i].params_map().get("_target_host_ids"))? {
            if runs[i].status == "pending_approval" {
                if let Some(a) = &p.approval {
                    if wanted(&hid) {
                        w.supersede(&mut runs[i], &format!("superseded by {}", a.reference));
                        continue;
                    }
                }
                if waivable && wanted(&hid) {
                    // Read-only and no longer waiting for anyone: collect afresh.
                    w.supersede(
                        &mut runs[i],
                        "superseded: approval not required (requested by an admin)",
                    );
                    continue;
                }
            } else if !c.s.is_live(&runs[i].id) {
                continue; // its task is gone; reusing it would wait for nothing
            }
            match live.iter_mut().find(|(h, _)| *h == hid) {
                Some(e) => e.1 = i,
                None => live.push((hid, i)),
            }
        }
    }

    let triggered_by = format!("user:{}", p.requested_by);
    let mut out = vec![];
    let mut dispatch = vec![];
    let mut seen: Vec<&str> = vec![];
    for host_id in &p.host_ids {
        if seen.contains(&host_id.as_str()) {
            continue;
        }
        seen.push(host_id);
        if let Some((_, i)) = live.iter().find(|(h, _)| h.as_str() == Some(host_id.as_str())) {
            let r = &runs[*i];
            out.push(json!({"host_id": host_id, "run_id": r.id, "status": r.status, "reused": true}));
            continue;
        }
        let run_id = models::new_id();
        let mut params = tunable_params(&tmpl);
        params.insert("_target_host_ids".into(), json!([host_id]));
        params.insert("_credential_id".into(), Value::Null);
        params.insert("_host_credentials".into(), json!({}));
        params.insert("_max_parallel".into(), json!(1));
        params.insert("_run_id".into(), json!(run_id));
        params.insert(
            ACCOUNTABLE_PARAM.into(),
            json!(accountable_ids([Some(p.requested_by.as_str())])),
        );
        let mut skipped = waivable.then(Vec::new);
        let gated = production_gated(
            c,
            host_id,
            &p.requested_by,
            p.approval.as_ref(),
            POSTURE_ACTION,
            &run_id,
            &mut skipped,
        )
        .await?;
        waive(&mut params, &skipped);
        let status = if gated { "pending_approval" } else { "pending" };
        w.add(NewRun {
            id: run_id.clone(),
            template_id: tmpl.id.clone(),
            triggered_by: triggered_by.clone(),
            status,
            params: params.clone(),
        });
        out.push(json!({"host_id": host_id, "run_id": run_id, "status": status, "reused": false}));
        if !gated {
            dispatch.push((
                run_id,
                RunRequest {
                    action_type: POSTURE_ACTION.into(),
                    target_host_ids: vec![host_id.clone()],
                    credential_id: None,
                    params,
                    triggered_by: Some(triggered_by.clone()),
                },
            ));
        }
    }
    w.commit(c).await?;

    for (run_id, req) in dispatch {
        c.s.live_add(&run_id);
        let opts = ExecOpts {
            timeout_seconds: tmpl.timeout_seconds.map(i64::from),
            template_name: tmpl.name.clone(),
            ..ExecOpts::new()
        };
        tokio::spawn(runner::execute(c.s.clone(), run_id, executor.clone(), req, opts));
    }
    Ok(accepted(json!({"runs": out})))
}

// ------------------------------------------------------------------ GET /internal/job-runs/{id}

pub async fn get_run(c: &Ctx, run_id: &str) -> Res<Response> {
    let d = gate(c, &RUN_READERS)?;
    d.finish()?;
    let Some(run) = models::get_run(&c.s.db, run_id).await? else {
        return http(404, "Not Found");
    };
    let lines = if truthy(&run.output_lines) {
        run.output_lines.clone()
    } else {
        json!([])
    };
    Ok(json_response(
        200,
        &json!({
            "id": run.id, "status": run.status, "exit_code": run.exit_code,
            "triggered_by": run.triggered_by,
            "output_lines": lines,
            "live": c.s.is_live(&run.id),
            "started_at": models::iso_opt(run.started_at),
            "ended_at": models::iso_opt(run.ended_at),
        }),
    ))
}

// ------------------------------------------------------------------ POST /internal/posture/host-runs/{id}/collected

/// posture-service has stored the result of a benchmark scan: the copy in the job output (about
/// 2 MB) goes, the lines that say what ran stay.
pub async fn host_run_collected(c: &Ctx, run_id: &str) -> Res<Response> {
    gate(c, &POSTURE)?.finish()?;
    let run = models::get_run(&c.s.db, run_id).await?;
    let tmpl = match &run {
        Some(r) => models::get_template(&c.s.db, &r.job_template_id).await?,
        None => None,
    };
    let (Some(run), Some(_)) = (run, tmpl.filter(|t| t.action_type == crate::host_ops::BENCHMARK_ACTION)) else {
        return http(404, "no such benchmark scan run");
    };
    if ["pending", "running", "pending_approval"].contains(&run.status.as_str()) {
        return http(409, "the run has not finished");
    }
    let lines = run.output_lines.as_array().cloned().unwrap_or_default();
    let first = lines
        .iter()
        .position(|x| x.as_str().is_some_and(|s| s.contains("SEYALRUN-SCAN-BEGIN")));
    if let Some(i) = first {
        let mut kept = lines[..i].to_vec();
        kept.push(json!("[result stored in Compliance]"));
        sqlx::query("UPDATE za_job_runs SET output_lines = $1::text::json WHERE id = $2")
            .bind(dumps_db(&Value::Array(kept)))
            .bind(&run.id)
            .execute(&c.s.db)
            .await
            .map_err(db_err)?;
    }
    Ok(json_response(200, &json!({"removed": first.is_some()})))
}

// ------------------------------------------------------------------ POST /internal/posture/host-runs

struct HostOpCreate {
    action: String,
    op: String,
    args: Map<String, Value>,
    host_id: String,
    token: String,
    requested_by: String,
    approval: Option<Approval>,
    accountable_user_ids: Vec<String>,
}

/// The `op` of a stored `_host_op` (`(params.get(HOST_OP_PARAM) or {}).get("op")`); a truthy
/// non-dict there is an AttributeError in Python.
fn stored_op(run: &Run) -> Res<Option<Value>> {
    match run.params_map().get(HOST_OP_PARAM) {
        Some(Value::Object(m)) => Ok(m.get("op").cloned()),
        Some(v) if truthy(v) => Err(Fail::Unhandled),
        _ => Ok(None),
    }
}

fn read_only(op: Option<&Value>) -> bool {
    op.and_then(Value::as_str)
        .is_some_and(|o| READ_ONLY_OPS.contains(&o))
}

/// One validated package, reboot or policy operation on one host for posture-service.
pub async fn host_runs(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::fapi::read_body(&c.headers, raw)?;
    let mut d = gate(c, &POSTURE)?;
    let p = parse_body(&mut d, &body, |f| {
        let action = f.literal(
            "action",
            &["package_ops", "host_reboot", "server_policy", "benchmark_scan"],
            None,
        );
        let op = f.req_str("op", Some(1), Some(20));
        let args = f.def_dict("args");
        let host_id = f.req_str("host_id", Some(1), Some(36));
        let token = f.req_str("token", Some(8), Some(80));
        let requested_by = f.req_str("requested_by", Some(1), Some(36));
        let approval = approval_field(f);
        let acc = str_list(f, "accountable_user_ids", false, None, Some(200));
        Some(HostOpCreate {
            action: action?,
            op: op?,
            args: args?,
            host_id: host_id?,
            token: token?,
            requested_by: requested_by?,
            approval: approval?,
            accountable_user_ids: acc?,
        })
    });
    d.finish()?;
    let p = p.ok_or(Fail::Unhandled)?;

    let Some(executor) = c.s.registry().get(&p.action) else {
        return http(503, format!("{} executor is not loaded", p.action));
    };
    // `except (HostOpError, TypeError, ValueError)` -> 400 str(exc); anything else is unhandled.
    let client = |e: crate::host_ops::HostOpError| {
        if e.is_client_error() {
            Fail::Http(400, e.to_string())
        } else {
            Fail::Unhandled
        }
    };
    crate::host_ops::check_token(&json!(p.token)).map_err(client)?;
    crate::host_ops::argv_for(&p.action, &p.op, &Value::Object(p.args.clone())).map_err(client)?;
    let tmpl = posture::ensure_host_op_template(&c.s, &p.action).await?;
    if !tmpl.enabled {
        return http(409, format!("template {} is disabled", repr(&tmpl.name)));
    }

    let mut w = Writes::default();
    let op_read_only = READ_ONLY_OPS.contains(&p.op.as_str());
    for mut run in posture::host_op_runs(&c.s, &p.host_id).await? {
        let op = stored_op(&run)?;
        if run.params_map().get(OP_TOKEN_PARAM).and_then(Value::as_str) == Some(p.token.as_str()) {
            if c.s.is_live(&run.id) || run.status == "pending_approval" {
                // Nothing is committed: what this loop superseded so far is rolled back.
                return Ok(accepted(
                    json!({"run_id": run.id, "status": run.status, "reused": true}),
                ));
            }
            // Left behind by a restart: the new run re-attaches to it on the host.
            w.supersede(&mut run, "interrupted; continued in a new run");
        } else if let Some(a) = &p.approval {
            if run.status == "pending_approval" && !op_read_only && !read_only(op.as_ref()) {
                // An unapproved request must not block, or later run inside, an approved rollout.
                w.supersede(
                    &mut run,
                    &format!(
                        "superseded by {}; request it again afterwards",
                        a.reference
                    ),
                );
            }
        }
    }
    if !op_read_only {
        // The session flushes the supersedes before this query: those runs are no longer live.
        let busy = posture::mutating_host_ops(&c.s, &p.host_id, "", &p.token)
            .await?
            .into_iter()
            .any(|r| !w.superseded.iter().any(|s| s.id == r.id));
        if busy {
            w.commit(c).await?;
            return http(
                409,
                "another package, reboot or policy operation is active on this host",
            );
        }
    }

    let run_id = models::new_id();
    let mut acc: Vec<Option<&str>> = vec![Some(p.requested_by.as_str())];
    acc.extend(ids_of(&p.accountable_user_ids));
    if let Some(a) = &p.approval {
        acc.extend(ids_of(&a.accountable_user_ids));
    }
    let accountable = accountable_ids(acc);
    let host_op = json!({"op": p.op, "args": p.args});
    let approver =
        posture::earlier_approver(&c.s, &tmpl.id, &p.host_id, &p.token, &host_op).await?;
    // Decided here, not by posture-service, so it covers every action this endpoint runs.
    let mut skipped = None;
    if approver.is_none() && admin_waivable(c, &p.requested_by).await {
        skipped = Some(vec![]);
    }
    let gated = if approver.is_none() {
        production_gated(
            c,
            &p.host_id,
            &p.requested_by,
            p.approval.as_ref(),
            &format!("{}:{}", p.action, p.op),
            &run_id,
            &mut skipped,
        )
        .await?
    } else {
        false
    };
    let mut params = tunable_params(&tmpl);
    params.insert("_target_host_ids".into(), json!([p.host_id]));
    params.insert("_credential_id".into(), Value::Null);
    params.insert("_host_credentials".into(), json!({}));
    params.insert("_run_id".into(), json!(run_id));
    params.insert(OP_TOKEN_PARAM.into(), json!(p.token));
    params.insert(HOST_OP_PARAM.into(), host_op);
    params.insert(ACCOUNTABLE_PARAM.into(), json!(accountable));
    if let Some(a) = approver.as_ref().filter(|a| !a.is_empty()) {
        params.insert(APPROVED_BY_PARAM.into(), json!(a));
    }
    waive(&mut params, &skipped);
    let triggered_by = format!("user:{}", p.requested_by);
    w.add(NewRun {
        id: run_id.clone(),
        template_id: tmpl.id.clone(),
        triggered_by: triggered_by.clone(),
        status: if gated { "pending_approval" } else { "pending" },
        params: params.clone(),
    });
    w.commit(c).await?;
    if gated {
        return Ok(accepted(
            json!({"run_id": run_id, "status": "pending_approval", "reused": false}),
        ));
    }
    let req = RunRequest {
        action_type: p.action.clone(),
        target_host_ids: vec![p.host_id.clone()],
        credential_id: None,
        params,
        triggered_by: Some(triggered_by),
    };
    dispatch_host_op(c, run_id.clone(), executor, req, &tmpl, None);
    Ok(accepted(
        json!({"run_id": run_id, "status": "pending", "reused": false}),
    ))
}

// ------------------------------------------------------------------ hook runs

const HOOK_ACTIONS: [&str; 2] = ["bash_script", "ansible_playbook"];
/// A health-check playbook's context: only these names (anything else could override what
/// the template runs).
pub const HOOK_EXTRA_VARS: [&str; 3] = ["seyalrun_phase", "seyalrun_rollout_id", "seyalrun_changes"];
pub const MAX_EXTRA_VARS_BYTES: usize = 256 * 1024;

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

// Ansible templates extra vars: a "{{ ... }}" in one would run on the controller. Every value
// is a fixed word, an id, or a package name/arch/version from a strict alphabet. (Python's
// `re.match(...\Z)`: anchored at both ends.)
fn xv_id(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^[A-Za-z0-9-]{1,36}$").is_match(s)
}
fn xv_name(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^[A-Za-z0-9._+-]{1,200}$").is_match(s)
}
fn xv_arch(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^[A-Za-z0-9_]{0,20}$").is_match(s)
}
fn xv_ver(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^[A-Za-z0-9._+:~^-]{1,200}$").is_match(s)
}

/// `_plain_change`: exactly {name, arch, old, new}, every value from its alphabet.
fn plain_change(c: &Value) -> bool {
    let Value::Object(m) = c else {
        return false;
    };
    if m.len() != 4 || !["name", "arch", "old", "new"].iter().all(|k| m.contains_key(*k)) {
        return false;
    }
    let name_ok = m["name"].as_str().is_some_and(xv_name);
    let arch_ok = m["arch"].as_str().is_some_and(xv_arch);
    if !(name_ok && arch_ok) {
        return false;
    }
    ["old", "new"].iter().all(|k| match &m[*k] {
        Value::Null => true,
        Value::String(s) => xv_ver(s),
        _ => false,
    })
}

/// `hook_extra_vars`: the validated extra vars of a hook run (known names, plain JSON,
/// bounded size).
pub fn hook_extra_vars(raw: Option<&Map<String, Value>>) -> Res<Map<String, Value>> {
    let Some(raw) = raw.filter(|m| !m.is_empty()) else {
        return Ok(Map::new());
    };
    let mut unknown: Vec<String> = raw
        .keys()
        .filter(|k| !HOOK_EXTRA_VARS.contains(&k.as_str()))
        .map(|k| k.chars().take(40).collect())
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        unknown.truncate(5);
        return http(400, format!("unknown extra var(s): {}", unknown.join(", ")));
    }
    if let Some(ph) = raw.get("seyalrun_phase").filter(|v| !v.is_null()) {
        if !matches!(ph.as_str(), Some("pre") | Some("post")) {
            return http(400, "seyalrun_phase must be pre or post");
        }
    }
    if let Some(rid) = raw.get("seyalrun_rollout_id").filter(|v| !v.is_null()) {
        if !rid.as_str().is_some_and(xv_id) {
            return http(400, "seyalrun_rollout_id is invalid");
        }
    }
    if let Some(ch) = raw.get("seyalrun_changes").filter(|v| !v.is_null()) {
        let ok = matches!(ch, Value::Array(a) if a.iter().all(plain_change));
        if !ok {
            return http(
                400,
                "seyalrun_changes must be a list of {name, arch, old, new} with plain package names and versions",
            );
        }
    }
    // len(json.dumps(raw)): ensure_ascii output, so characters are bytes.
    if dumps_db(&Value::Object(raw.clone())).len() > MAX_EXTRA_VARS_BYTES {
        return http(400, "extra vars are too large");
    }
    Ok(raw.clone())
}

/// The template a hook names, if it is a bash or ansible one.
async fn hook_tmpl(c: &Ctx, id: &str) -> Res<Template> {
    match get_template(&c.s.db, id).await? {
        Some(t) if HOOK_ACTIONS.contains(&t.action_type.as_str()) => Ok(t),
        _ => http(404, "no such bash or ansible template"),
    }
}

pub async fn hook_template(c: &Ctx, template_id: &str) -> Res<Response> {
    let d = gate(c, &POSTURE)?;
    d.finish()?;
    let t = hook_tmpl(c, template_id).await?;
    Ok(json_response(
        200,
        &json!({
            "id": t.id, "name": t.name, "action_type": t.action_type, "enabled": t.enabled,
            "requires_approval": t.requires_approval,
            "editor_ids": accountable_values(template_people(&t)?),
            "updated_at": t.updated_iso(),
        }),
    ))
}

struct HookCreate {
    job_template_id: String,
    expect_updated_at: String,
    host_id: String,
    requested_by: String,
    approval: Option<Approval>,
    accountable_user_ids: Vec<String>,
    extra_vars: Option<Map<String, Value>>,
    timeout_minutes: Option<i128>,
}

/// A rollout's drain/undrain hook: an existing template, on one host, as approved.
pub async fn hook_runs(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::fapi::read_body(&c.headers, raw)?;
    let mut d = gate(c, &POSTURE)?;
    let p = parse_body(&mut d, &body, |f| {
        let job_template_id = f.req_str("job_template_id", Some(1), Some(36));
        let expect_updated_at = f.req_str("expect_updated_at", Some(1), Some(40));
        let host_id = f.req_str("host_id", Some(1), Some(36));
        let requested_by = f.req_str("requested_by", Some(1), Some(36));
        let approval = approval_field(f);
        let acc = str_list(f, "accountable_user_ids", false, None, Some(200));
        let extra_vars = f.opt_dict("extra_vars");
        let timeout_minutes = f.opt_int_bounded("timeout_minutes", 1, 120);
        Some(HookCreate {
            job_template_id: job_template_id?,
            expect_updated_at: expect_updated_at?,
            host_id: host_id?,
            requested_by: requested_by?,
            approval: approval?,
            accountable_user_ids: acc?,
            extra_vars: extra_vars?,
            timeout_minutes: timeout_minutes?,
        })
    });
    d.finish()?;
    let p = p.ok_or(Fail::Unhandled)?;

    let tmpl = hook_tmpl(c, &p.job_template_id).await?;
    if !tmpl.enabled {
        return http(409, format!("hook template {} is disabled", repr(&tmpl.name)));
    }
    if tmpl.updated_iso() != p.expect_updated_at {
        return http(
            409,
            format!(
                "hook template {} changed after the rollout was approved",
                repr(&tmpl.name)
            ),
        );
    }
    let Some(executor) = c.s.registry().get(&tmpl.action_type) else {
        return http(503, format!("{} executor is not loaded", tmpl.action_type));
    };
    let extra = hook_extra_vars(p.extra_vars.as_ref())?;
    let run_id = models::new_id();
    let mut skipped = admin_waivable(c, &p.requested_by).await.then(Vec::new);
    let mut gated = production_gated(
        c,
        &p.host_id,
        &p.requested_by,
        p.approval.as_ref(),
        &format!("hook:{}", tmpl.action_type),
        &run_id,
        &mut skipped,
    )
    .await?;
    if tmpl.requires_approval && p.approval.is_none() {
        // posture-service plans such a hook only for an admin; if identity-service no longer
        // says the requester is one, the hook waits.
        match &mut skipped {
            None => gated = true,
            Some(s) => s.push(TEMPLATE.into()),
        }
    }
    let mut people: Vec<Value> = vec![json!(p.requested_by)];
    people.extend(s_val(&p.accountable_user_ids));
    people.extend(template_people(&tmpl)?);
    if let Some(a) = &p.approval {
        people.extend(s_val(&a.accountable_user_ids));
    }
    let mut params = without_internal(&tmpl.default_params);
    params.extend(extra);
    params.extend(template_code_params(&tmpl));
    params.insert("run_local".into(), json!(false));
    params.insert("_target_host_ids".into(), json!([p.host_id]));
    params.insert("_credential_id".into(), json!(tmpl.credential_id));
    params.insert("_host_credentials".into(), json!({}));
    params.insert("_max_parallel".into(), json!(1));
    params.insert("_run_id".into(), json!(run_id));
    params.insert(HOOK_TEMPLATE_PARAM.into(), json!(p.expect_updated_at));
    params.insert(
        ACCOUNTABLE_PARAM.into(),
        Value::Array(accountable_values(people)),
    );
    waive(&mut params, &skipped);
    let triggered_by = format!("user:{}", p.requested_by);
    let status = if gated { "pending_approval" } else { "pending" };
    let mut w = Writes::default();
    w.add(NewRun {
        id: run_id.clone(),
        template_id: tmpl.id.clone(),
        triggered_by: triggered_by.clone(),
        status,
        params: params.clone(),
    });
    w.commit(c).await?;
    if !gated {
        let limit = p
            .timeout_minutes
            .filter(|m| *m != 0)
            .map(|m| (m * 60) as i64);
        let req = RunRequest {
            action_type: tmpl.action_type.clone(),
            target_host_ids: vec![p.host_id.clone()],
            credential_id: tmpl.credential_id.clone(),
            params,
            triggered_by: Some(triggered_by),
        };
        dispatch_host_op(c, run_id.clone(), executor, req, &tmpl, limit);
    }
    Ok(accepted(json!({"run_id": run_id, "status": status})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    fn detail(r: Res<Map<String, Value>>) -> String {
        match r {
            Err(Fail::Http(400, d)) => d,
            Err(other) => panic!("unexpected {other:?}"),
            Ok(_) => "ok".into(),
        }
    }

    #[test]
    fn extra_vars_empty_and_valid() {
        assert!(hook_extra_vars(None).unwrap().is_empty());
        assert!(hook_extra_vars(Some(&Map::new())).unwrap().is_empty());
        let m = obj(json!({"seyalrun_phase": "pre", "seyalrun_rollout_id": "ab-12",
            "seyalrun_changes": [{"name": "openssl", "arch": "", "old": null, "new": "3.0.2-0ubuntu1.10"}]}));
        assert_eq!(hook_extra_vars(Some(&m)).unwrap(), m);
        let m = obj(json!({"seyalrun_phase": null, "seyalrun_rollout_id": null, "seyalrun_changes": null}));
        assert_eq!(hook_extra_vars(Some(&m)).unwrap(), m);
    }

    #[test]
    fn extra_vars_unknown_keys_truncated_sorted_first_five() {
        let long = "z".repeat(50);
        let m = obj(json!({"f": 1, "e": 1, &long: 1, "d": 1, "c": 1, "b": 1, "seyalrun_phase": "pre"}));
        assert_eq!(detail(hook_extra_vars(Some(&m))), "unknown extra var(s): b, c, d, e, f");
        let m = obj(json!({&long: 1}));
        assert_eq!(
            detail(hook_extra_vars(Some(&m))),
            format!("unknown extra var(s): {}", "z".repeat(40))
        );
    }

    #[test]
    fn extra_vars_value_checks() {
        for (v, want) in [
            (json!({"seyalrun_phase": "during"}), "seyalrun_phase must be pre or post"),
            (json!({"seyalrun_phase": ["pre"]}), "seyalrun_phase must be pre or post"),
            (json!({"seyalrun_phase": 0}), "seyalrun_phase must be pre or post"),
            (json!({"seyalrun_rollout_id": "a b"}), "seyalrun_rollout_id is invalid"),
            (json!({"seyalrun_rollout_id": "a\n"}), "seyalrun_rollout_id is invalid"),
            (json!({"seyalrun_rollout_id": 5}), "seyalrun_rollout_id is invalid"),
            (json!({"seyalrun_rollout_id": "x".repeat(37)}), "seyalrun_rollout_id is invalid"),
        ] {
            assert_eq!(detail(hook_extra_vars(Some(&obj(v)))), want);
        }
        let bad = "seyalrun_changes must be a list of {name, arch, old, new} with plain package names and versions";
        for ch in [
            json!({}),
            json!([{"name": "a", "arch": "", "old": null}]),
            json!([{"name": "a", "arch": "", "old": null, "new": null, "x": 1}]),
            json!([{"name": "{{x}}", "arch": "", "old": null, "new": null}]),
            json!([{"name": "a", "arch": "x86-64", "old": null, "new": null}]),
            json!([{"name": "a", "arch": "", "old": "", "new": null}]),
            json!([{"name": "a", "arch": null, "old": null, "new": null}]),
            json!([{"name": "a", "arch": "", "old": 1, "new": null}]),
            json!(["a"]),
        ] {
            let m = obj(json!({"seyalrun_changes": ch}));
            assert_eq!(detail(hook_extra_vars(Some(&m))), bad, "{ch}");
        }
    }

    #[test]
    fn extra_vars_size_limit_counts_json_dumps() {
        let one = json!({"name": "p", "arch": "", "old": null, "new": "1"});
        // json.dumps of one item: {"name": "p", "arch": "", "old": null, "new": "1"} = 50 chars
        assert_eq!(dumps_db(&one).len(), 50);
        // {"seyalrun_changes": [ ... ]}: 22 + n*50 + (n-1)*2 + 2
        let size = |n: usize| 22 + n * 50 + (n - 1) * 2 + 2;
        let mut n = 1;
        while size(n + 1) <= MAX_EXTRA_VARS_BYTES {
            n += 1;
        }
        let at = obj(json!({"seyalrun_changes": vec![one.clone(); n]}));
        assert_eq!(dumps_db(&Value::Object(at.clone())).len(), size(n));
        assert!(hook_extra_vars(Some(&at)).is_ok());
        let over = obj(json!({"seyalrun_changes": vec![one; n + 1]}));
        assert_eq!(detail(hook_extra_vars(Some(&over))), "extra vars are too large");
    }

    #[test]
    fn tighten_only() {
        assert_eq!(tighten(None, None), None);
        assert_eq!(tighten(Some(600), None), Some(600));
        assert_eq!(tighten(Some(600), Some(60)), Some(60));
        assert_eq!(tighten(Some(60), Some(600)), Some(60));
        assert_eq!(tighten(None, Some(120)), Some(120));
        assert_eq!(tighten(Some(0), Some(120)), Some(120));
        assert_eq!(tighten(Some(0), None), Some(0));
        assert_eq!(tighten(Some(30), Some(0)), Some(30));
    }

    #[test]
    fn python_iteration_and_accountable() {
        assert_eq!(py_iter(None).unwrap(), Vec::<Value>::new());
        assert_eq!(py_iter(Some(&json!([]))).unwrap(), Vec::<Value>::new());
        assert_eq!(py_iter(Some(&json!(["a", 1]))).unwrap(), vec![json!("a"), json!(1)]);
        assert_eq!(py_iter(Some(&json!({"k": 1}))).unwrap(), vec![json!("k")]);
        assert_eq!(py_iter(Some(&json!("ab"))).unwrap(), vec![json!("a"), json!("b")]);
        assert!(matches!(py_iter(Some(&json!(3))), Err(Fail::Unhandled)));
        assert_eq!(py_iter(Some(&json!(0))).unwrap(), Vec::<Value>::new());
        assert_eq!(
            accountable_values(vec![json!(null), json!("u1"), json!(""), json!("u2"), json!("u1")]),
            vec![json!("u1"), json!("u2")]
        );
    }

    #[test]
    fn list_too_long_wins_over_item_errors() {
        let mut items: Vec<Value> = (0..201).map(|i| json!(format!("u{i}"))).collect();
        items[3] = json!(7);
        let o = obj(json!({"accountable_user_ids": items}));
        let mut f = Fields::new(&o);
        assert!(str_list(&mut f, "accountable_user_ids", false, None, Some(200)).is_none());
        assert_eq!(f.errs.len(), 1);
        assert_eq!(f.errs[0].typ, "too_long");
        assert_eq!(f.errs[0].msg, "List should have at most 200 items after validation, not 201");
        let o = obj(json!({"accountable_user_ids": ["a", 7]}));
        let mut f = Fields::new(&o);
        assert!(str_list(&mut f, "accountable_user_ids", false, None, Some(200)).is_none());
        assert_eq!(f.errs[0].typ, "string_type");
        let o = obj(json!({}));
        let mut f = Fields::new(&o);
        assert_eq!(str_list(&mut f, "x", false, None, Some(200)), Some(vec![]));
    }

    #[test]
    fn approval_model_nested_locations() {
        let o = obj(json!({"approval": {"reference": "", "accountable_user_ids": [1]}}));
        let mut f = Fields::new(&o);
        assert!(approval_field(&mut f).is_none());
        let locs: Vec<String> = f.errs.iter().map(|e| format!("{}:{:?}", e.typ, e.loc)).collect();
        assert_eq!(
            locs,
            vec![
                "string_too_short:[String(\"body\"), String(\"approval\"), String(\"reference\")]",
                "missing:[String(\"body\"), String(\"approval\"), String(\"approved_by\")]",
                "string_type:[String(\"body\"), String(\"approval\"), String(\"accountable_user_ids\"), Number(0)]",
            ]
        );
        let o = obj(json!({"approval": null}));
        let mut f = Fields::new(&o);
        assert!(matches!(approval_field(&mut f), Some(None)));
        let o = obj(json!({"approval": {"reference": "R", "approved_by": "a"}}));
        let mut f = Fields::new(&o);
        let a = approval_field(&mut f).unwrap().unwrap();
        assert_eq!((a.reference.as_str(), a.approved_by.as_str()), ("R", "a"));
        assert!(a.accountable_user_ids.is_empty());
    }

    #[test]
    fn plain_change_shapes() {
        assert!(plain_change(&json!({"name": "a.b+c-d_e", "arch": "x86_64", "old": "1:2.3~rc1^git", "new": null})));
        assert!(!plain_change(&json!({"name": "", "arch": "", "old": null, "new": null})));
        assert!(!plain_change(&json!({"name": "a", "arch": "", "old": "1 2", "new": null})));
        assert!(!plain_change(&json!({"name": "é", "arch": "", "old": null, "new": null})));
        assert!(!plain_change(&json!("name")));
    }

    #[test]
    fn repr_of_names() {
        assert_eq!(repr("Drain"), "'Drain'");
        assert_eq!(repr("it's"), "\"it's\"");
        assert_eq!(repr("a'b\"c"), "'a\\'b\"c'");
        assert_eq!(py_str(&json!(5)), "5");
    }
}
