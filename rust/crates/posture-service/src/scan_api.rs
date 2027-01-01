//! The scan and schedule routes of app/api/compliance.py.

use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx, Val};
use crate::fapi::{check_str_len, http, json_response, Fail, Fields, Res};
use crate::patchutil::audit_critical;
use crate::policy_engine::pol_db::{self, now};
use crate::policy_engine::Row;
use crate::{clients, deps, policy_pure, scan_engine as engine, Ctx};
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

fn pick(r: &Row, keys: &[&str]) -> Row {
    keys.iter().map(|k| (k.to_string(), r.get(*k).cloned().unwrap_or(Value::Null))).collect()
}

fn scan_out(r: &Row) -> Row {
    const KEYS: [&str; 14] = [
        "id", "host_id", "hostname", "level", "trigger", "status", "error", "not_before", "job_run_id", "run_id", "requested_by_name", "created_at",
        "started_at", "finished_at",
    ];
    pick(r, &KEYS)
}

const SETTINGS: [&str; 5] = ["enabled", "level", "group_ids", "every_days", "hour"];

fn schedule_out(c: &Ctx, r: Option<&Row>) -> Response {
    let mut o = match r {
        Some(r) => pick(r, &["enabled", "level", "group_ids", "every_days", "hour", "next_run_at", "updated_by_name", "updated_at"]),
        // Never saved: off, with what the form should suggest.
        None => {
            let d = json!({"enabled": false, "level": 2, "group_ids": [], "every_days": 7, "hour": 3, "next_run_at": null, "updated_by_name": null, "updated_at": null});
            d.as_object().cloned().unwrap_or_default()
        }
    };
    let tz = &c.s.cfg.posture_policy_check_timezone;
    o.insert("timezone".into(), json!(if tz.is_empty() { "UTC" } else { tz }));
    json_response(200, &Value::Object(o))
}

fn ids(v: Vec<String>, what: &str) -> Res<BTreeSet<String>> {
    if v.iter().any(|i| i.is_empty() || i.chars().count() > 36) {
        return http(400, format!("{what}_ids must be host{} ids", if what == "group" { " group" } else { "" }));
    }
    Ok(v.into_iter().collect())
}

pub async fn list_scans(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let host_id = c.query_last("host_id");
    if let Some(h) = &host_id {
        check_str_len(h, vec![json!("query"), json!("host_id")], None, Some(36)).map_err(|e| Fail::Validation(vec![e]))?;
    }
    let only: Option<Vec<String>> = clients::visible_host_ids(&c.s, &caller).await?.map(|a| a.into_iter().collect());
    let q = sqlx::query(
        "SELECT * FROM posture_compliance_scans WHERE ($1::text[] IS NULL OR host_id = ANY($1)) AND ($2::text IS NULL OR host_id = $2) \
         ORDER BY created_at DESC, id DESC LIMIT 500",
    );
    let rows = db::rows(&q.bind(only).bind(host_id.filter(|h| !h.is_empty())).fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &json!({"items": rows.iter().map(scan_out).collect::<Vec<_>>()})))
}

/// One scan per host. Hosts that already wait for one, or are no enabled Linux host, are named in the answer.
pub async fn start_scans(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let hosts = f.list_str("host_ids", false, None, Some(1000));
    let groups = f.list_str("group_ids", false, None, Some(500));
    let level = f.req_int_bounded("level", 1, 2);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (Some(hosts), Some(groups), Some(level)) = (hosts, groups, level) else { return Err(Fail::Unhandled) };
    let (host_ids, group_ids) = (ids(hosts, "host")?, ids(groups, "group")?);
    if host_ids.is_empty() && group_ids.is_empty() {
        return http(400, "name the hosts or the host groups to scan");
    }
    let (hosts, unfit) = engine::targets(&c.s, &host_ids, &group_ids).await?;
    if hosts.is_empty() {
        return http(400, "none of these is an enabled Linux host");
    }
    let mut tx = c.s.db.begin().await.db()?;
    engine::lock(&mut tx).await?;
    let by = (caller.user_id.as_str(), caller.username.as_str());
    let (new, busy) = engine::enqueue(&mut tx, &hosts, level as i64, "manual", by, policy_pure::MANUAL_STAGGER_SECS).await?;
    let mut rows = vec![];
    for id in &new {
        rows.push(engine::get(&mut tx, id).await?.ok_or(Fail::Unhandled)?);
    }
    let names: Vec<&Value> = rows.iter().take(200).map(|r| &r["hostname"]).collect();
    let details = json!({
        "level": level as i64, "group_ids": group_ids, "hosts": rows.len(), "hostnames": names, "already_waiting": busy.len(),
        "not_scannable": unfit.iter().take(200).collect::<Vec<_>>()});
    audit_critical(c, &caller, "posture.compliance.scan", "compliance", "", details).await?;
    tx.commit().await.db()?;
    let items: Vec<Row> = rows.iter().map(scan_out).collect();
    Ok(json_response(201, &json!({"items": items, "already_waiting": busy, "not_scannable": unfit})))
}

/// Takes back a scan that automation-service does not have yet. One that waits for approval there could still be
/// approved and run, so it ends by being rejected there.
pub async fn cancel_scan(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let mut tx = c.s.db.begin().await.db()?;
    let Some(scan) = pol_db::one(&mut tx, "SELECT * FROM posture_compliance_scans WHERE id=$1 FOR UPDATE", &[id]).await? else {
        return http(404, "scan not found");
    };
    let status = db::s(&scan, "status");
    if status == "awaiting_approval" {
        return http(409, "this scan waits for approval: reject its run under Approvals");
    }
    if status != "scheduled" {
        return http(409, format!("this scan is already {status}"));
    }
    let details = json!({"scan_id": scan["id"], "hostname": scan["hostname"], "level": scan["level"], "status": status});
    audit_critical(c, &caller, "posture.compliance.cancel_scan", "host", &db::s(&scan, "host_id"), details).await?;
    let cols = [
        ("status", Val::S("cancelled".into())),
        ("error", Val::S(crate::pystr::clip(&format!("cancelled by {}", caller.username), 4000))),
        ("finished_at", Val::T(now())),
    ];
    pol_db::update(&mut tx, "posture_compliance_scans", id, &cols, &scan, false).await.db()?;
    tx.commit().await.db()?;
    Ok(crate::proxies::no_content())
}

pub async fn get_schedule(c: &Ctx) -> Res<Response> {
    let _ = deps::fleet_admin(c)?;
    let row = engine::schedule_row(&mut *c.s.db.acquire().await.db()?).await?;
    Ok(schedule_out(c, row.as_ref()))
}

/// Scans started by it run in the name of whoever saved it last. No groups: every enabled Linux host.
pub async fn set_schedule(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    if !o.contains_key("enabled") {
        f.missing("enabled");
    }
    let enabled = f.def_bool("enabled", false);
    let level = f.req_int_bounded("level", 1, 2);
    let groups = f.list_str("group_ids", true, None, Some(500));
    let every = f.req_int_bounded("every_days", 1, 90);
    let hour = f.req_int_bounded("hour", 0, 23);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (Some(enabled), Some(level), Some(groups), Some(every), Some(hour)) = (enabled, level, groups, every, hour) else {
        return Err(Fail::Unhandled);
    };
    let groups = ids(groups, "group")?;
    let mut tx = c.s.db.begin().await.db()?;
    engine::lock(&mut tx).await?;
    let old = engine::schedule_row(&mut tx).await?;
    let after = json!({"enabled": enabled, "level": level as i64, "group_ids": groups, "every_days": every as i64, "hour": hour as i64});
    let before = old.as_ref().map(|r| pick(r, &SETTINGS));
    audit_critical(c, &caller, "posture.compliance.schedule", "compliance", "schedule", json!({"before": before, "after": after})).await?;
    let at = now();
    let next = enabled.then(|| engine::next_run(at, hour as u32, engine::zone(&c.s.cfg.posture_policy_check_timezone)));
    let cols = [
        ("id", Val::S(engine::SCHEDULE_ID.into())),
        ("enabled", Val::B(enabled)),
        ("level", Val::I(level as i64)),
        ("group_ids", Val::J(after["group_ids"].clone())),
        ("every_days", Val::I(every as i64)),
        ("hour", Val::I(hour as i64)),
        ("next_run_at", Val::OT(next)),
        ("updated_by", Val::S(caller.user_id.clone())),
        ("updated_by_name", Val::S(caller.username.clone())),
        ("updated_at", Val::T(at)),
    ];
    match &old {
        Some(r) => pol_db::update(&mut tx, "posture_compliance_schedule", engine::SCHEDULE_ID, &cols, r, false).await.map(|_| ()),
        None => pol_db::insert(&mut tx, "posture_compliance_schedule", &cols).await,
    }
    .db()?;
    let row: Map<String, Value> = engine::schedule_row(&mut tx).await?.ok_or(Fail::Unhandled)?;
    tx.commit().await.db()?;
    Ok(schedule_out(c, Some(&row)))
}
