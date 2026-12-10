//! Package operations on one host (app/api/patching.py): POST hosts/{id}/packages,
//! POST hosts/{id}/reboot, GET package-ops.

use super::patch_util::{self as pu, g, NULL};
use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx};
use crate::deps;
use crate::fapi::{body_loc, check_str, http, json_response, Fail, Fields, Res, VErr};
use crate::patchutil::{audit_critical, bad, new_id};
use crate::pyval::{py_str, py_strip};
use crate::Ctx;
use axum::response::Response;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

const OP_PAT: &str = "^(plan|refresh|install|upgrade|remove|purge|hold|unhold|pin|repo_apply|proxy_apply|proxy_remove)$";
pub const REBOOT_WAIT_SECONDS: i64 = 900;

fn op_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(OP_PAT).unwrap())
}

/// `list[Model]` items: each a dict validated by `item`, errors located under the list.
pub fn model_list(
    f: &mut Fields,
    name: &str,
    class: &str,
    max: Option<usize>,
    item: &dyn Fn(&Map<String, Value>, Vec<Value>, &mut Vec<VErr>) -> Option<Value>,
) -> Option<Vec<Value>> {
    let v = match f.obj.get(name) {
        None => return Some(vec![]),
        Some(v) => v.clone(),
    };
    let Value::Array(items) = &v else {
        f.errs.push(VErr::new("list_type", body_loc(name), "Input should be a valid list", v.clone()));
        return None;
    };
    let mut out = vec![];
    let mut ok = true;
    for (i, it) in items.iter().enumerate() {
        let mut loc = body_loc(name);
        loc.push(json!(i));
        match it {
            Value::Object(o) => match item(o, loc, &mut f.errs) {
                Some(x) => out.push(x),
                None => ok = false,
            },
            _ => {
                let _ = class;
                f.errs.push(VErr::new("model_attributes_type", loc, "Input should be a valid dictionary or object to extract fields from", it.clone()));
                ok = false;
            }
        }
    }
    if !ok {
        return None;
    }
    if let Some(m) = max {
        if items.len() > m {
            f.errs.push(
                VErr::new("too_long", body_loc(name), format!("List should have at most {m} items after validation, not {}", items.len()), v.clone())
                    .with_ctx(json!({"field_type": "List", "max_length": m, "actual_length": items.len()})),
            );
            return None;
        }
    }
    Some(out)
}

/// One str field of a nested model: required (`default` None) or with a default.
pub fn sub_str(o: &Map<String, Value>, loc: &[Value], name: &str, default: Option<&str>, min: Option<usize>, max: Option<usize>, errs: &mut Vec<VErr>) -> Option<String> {
    let mut l = loc.to_vec();
    l.push(json!(name));
    match o.get(name) {
        None => match default {
            Some(d) => Some(d.to_string()),
            None => {
                errs.push(VErr::new("missing", l, "Field required", Value::Object(o.clone())));
                None
            }
        },
        Some(v) => match check_str(v, l, min, max) {
            Ok(s) => Some(s),
            Err(e) => {
                errs.push(e);
                None
            }
        },
    }
}

fn package_ref(o: &Map<String, Value>, loc: Vec<Value>, errs: &mut Vec<VErr>) -> Option<Value> {
    let n = sub_str(o, &loc, "name", None, None, Some(200), errs);
    let a = sub_str(o, &loc, "arch", Some(""), None, Some(20), errs);
    let v = sub_str(o, &loc, "version", Some(""), None, Some(200), errs);
    Some(json!({"name": n?, "arch": a?, "version": v?}))
}

/// `ReasonIn`: reason min 3, max 1000.
pub fn reason_in(b: crate::fapi::Body_) -> Res<String> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let r = f.req_str("reason", Some(3), Some(1000));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    Ok(r.unwrap())
}

fn op_out(o: &Map<String, Value>) -> Value {
    let args = o.get("args").cloned().unwrap_or(Value::Null);
    let packages = match g(&args, "packages") {
        v if crate::pyval::truthy(v) => v.clone(),
        _ => json!([]),
    };
    let result: Map<String, Value> = match o.get("result") {
        Some(Value::Object(m)) => m.iter().filter(|(k, _)| k.as_str() != "accountable" && k.as_str() != "tries").map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => Map::new(),
    };
    json!({"id": db::s(o, "id"), "host_id": db::s(o, "host_id"), "op": db::s(o, "op"), "packages": packages,
        "status": db::s(o, "status"), "job_run_id": o.get("job_run_id").cloned().unwrap_or(Value::Null),
        "result": result, "error": o.get("error").cloned().unwrap_or(Value::Null),
        "requested_by": db::s(o, "requested_by"), "requested_by_name": db::s(o, "requested_by_name"),
        "created_at": o.get("created_at").cloned().unwrap_or(Value::Null), "finished_at": o.get("finished_at").cloned().unwrap_or(Value::Null)})
}

async fn linux_host(c: &Ctx, caller: &deps::Caller, host_id: &str) -> Res<Value> {
    let inv = crate::hosts::visible_inventory_host(&c.s, caller, host_id).await?;
    let os = g(&inv, "os_type");
    if crate::clients::os_family(os.as_str()) != "linux" || g(&inv, "enabled") == &Value::Bool(false) {
        return bad("only enabled Linux hosts are supported");
    }
    Ok(inv)
}

async fn busy(c: &Ctx, host_id: &str) -> Res<bool> {
    let r = sqlx::query("SELECT id FROM posture_rollout_hosts WHERE active_host_id = $1 AND status = 'running'")
        .bind(host_id)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    if r.len() > 1 {
        return Err(Fail::Unhandled); // scalar_one_or_none: MultipleResultsFound
    }
    Ok(!r.is_empty())
}

async fn proxy_op_args(c: &Ctx, op: &str, host_id: &str) -> Res<(Value, Vec<String>)> {
    if op == "proxy_remove" {
        return Ok((json!({"only": "any"}), vec![]));
    }
    let proxies = crate::proxies::all_proxies(&c.s).await?;
    let (chosen, _) = crate::proxies::defaults(&c.s, &proxies).await?;
    let mut cfg = Map::new();
    cfg.insert("proxy_families".into(), json!(pu::FAMILIES));
    let p = chosen.get(host_id).and_then(|row| pu::frozen(row, &cfg));
    let Some(p) = p else { return bad("no package proxy applies to this host") };
    let pid = py_str(g(&p, "id"));
    let editors = proxies.iter().find(|x| db::s(x, "id") == pid).map(|x| pu::str_list(x.get("editor_ids").unwrap_or(&NULL))).unwrap_or_default();
    let mut sub = Map::new();
    for k in ["url", "families", "no_proxy", "credential_id", "scope"] {
        sub.insert(k.into(), g(&p, k).clone());
    }
    Ok((json!({"proxy": sub}), editors))
}

async fn insert_op(c: &Ctx, id: &str, host_id: &str, op: &str, args: &Value, status: &str, job_run_id: &str, result: &Value, caller: &deps::Caller) -> Res<()> {
    sqlx::query(
        "INSERT INTO posture_package_ops (id, host_id, op, args, status, job_run_id, result, error, requested_by, requested_by_name, created_at, finished_at) \
         VALUES ($1,$2,$3,$4::text::json,$5,$6,$7::text::json,NULL,$8,$9,$10,NULL)",
    )
    .bind(id)
    .bind(host_id)
    .bind(op)
    .bind(crate::pyval::dumps_db(args))
    .bind(status)
    .bind(job_run_id)
    .bind(crate::pyval::dumps_db(result))
    .bind(&caller.user_id)
    .bind(&caller.username)
    .bind(crate::state::now_utc())
    .execute(&c.s.db)
    .await
    .db()?;
    Ok(())
}

fn upstream_bad<T>(e: crate::clients::UpstreamError) -> Res<T> {
    http(if e.status == 400 || e.status == 409 { e.status } else { 502 }, e.detail)
}

fn run_status(run: &Value) -> Res<(String, String)> {
    let rid = py_str(pu::key(run, "run_id")?);
    let st = if g(run, "status") == &json!("pending_approval") { "awaiting_approval" } else { "queued" };
    Ok((rid, st.to_string()))
}

pub async fn package_op(c: &Ctx, host_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let obj = model_obj(body)?;
    let mut f = Fields::new(&obj);
    let op = f.req_str_pat("op", OP_PAT, op_rx(), None, None);
    let packages = model_list(&mut f, "packages", "PackageRef", Some(500), &package_ref);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let (op, packages) = (op.unwrap(), packages.unwrap());
    let inv = linux_host(c, &caller, host_id).await?;
    let host = pu::posture_host(&c.s, host_id).await?;
    if busy(c, host_id).await? && op != "plan" && op != "refresh" {
        return http(409, "a patch rollout is working on this host");
    }
    let all = crate::clients::inventory_hosts(&c.s).await?;
    let full = all.into_iter().find(|h| pu::key(h, "id").map(|i| i == host_id).unwrap_or(false)).unwrap_or(inv);
    let (repos, mut editors) = pu::repos_for(&c.s, &full, host.as_ref()).await?;
    let mut args = if op == "repo_apply" {
        json!({"repos": repos})
    } else {
        json!({"packages": packages, "repo_mode": if repos.is_empty() { "host" } else { "managed" }})
    };
    if op == "proxy_apply" || op == "proxy_remove" {
        let (a, e) = proxy_op_args(c, &op, host_id).await?;
        args = a;
        editors = e;
    }
    let id = new_id();
    let names: Vec<Value> = packages.iter().take(100).map(|p| g(p, "name").clone()).collect();
    audit_critical(c, &caller, &format!("posture.package.{op}"), "host", host_id, json!({"packages": names, "op_id": id})).await?;
    let run = match pu::host_op_run(&c.s, "package_ops", &op, &args, host_id, &format!("op-{id}"), &caller.user_id, &editors).await {
        Ok(r) => r,
        Err(e) => return upstream_bad(e),
    };
    let (rid, st) = run_status(&run)?;
    insert_op(c, &id, host_id, &op, &args, &st, &rid, &json!({"accountable": editors}), &caller).await?;
    let row = crate::patchutil::get(c, "posture_package_ops", &id, "package operation").await?;
    Ok(json_response(202, &op_out(&row)))
}

pub async fn reboot_host(c: &Ctx, host_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let reason = reason_in(body)?;
    linux_host(c, &caller, host_id).await?;
    if busy(c, host_id).await? {
        return http(409, "a patch rollout is working on this host");
    }
    let q = sqlx::query("SELECT id FROM posture_package_ops WHERE host_id = $1 AND op = 'reboot' AND status IN ('queued','running','awaiting_approval')")
        .bind(host_id)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    if q.len() > 1 {
        return Err(Fail::Unhandled);
    }
    if !q.is_empty() {
        return http(409, "a reboot of this host is already queued");
    }
    let args = json!({"health_urls": [], "wait_seconds": REBOOT_WAIT_SECONDS});
    let id = new_id();
    let r = py_strip(&reason).to_string();
    let r500: String = r.chars().take(500).collect();
    audit_critical(c, &caller, "posture.host.reboot", "host", host_id, json!({"op_id": id, "reason": r500})).await?;
    let run = match pu::host_op_run(&c.s, crate::rollout_engine::op_action("reboot"), "reboot", &args, host_id, &format!("op-{id}"), &caller.user_id, &[]).await {
        Ok(r) => r,
        Err(e) => return upstream_bad(e),
    };
    let (rid, st) = run_status(&run)?;
    insert_op(c, &id, host_id, "reboot", &args, &st, &rid, &json!({"accountable": [], "reason": r}), &caller).await?;
    let row = crate::patchutil::get(c, "posture_package_ops", &id, "package operation").await?;
    Ok(json_response(202, &op_out(&row)))
}

pub async fn list_package_ops(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let host_id = c.query_last("host_id");
    let limit = crate::hosts::query_int(c, "limit", 50, Some(1), Some(200), &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let allowed = crate::clients::visible_host_ids(&c.s, &caller).await?;
    let mut wh: Vec<String> = vec![];
    let mut binds: Vec<String> = vec![];
    if let Some(h) = host_id.filter(|h| !h.is_empty()) {
        binds.push(h);
        wh.push(format!("host_id = ${}", binds.len()));
    }
    if let Some(a) = allowed {
        let mut ids: Vec<String> = a.into_iter().collect();
        if ids.is_empty() {
            ids.push(String::new());
        }
        let start = binds.len() + 1;
        wh.push(format!("host_id IN ({})", pu::ph(start, ids.len())));
        binds.extend(ids);
    }
    let sql = format!(
        "SELECT * FROM posture_package_ops{} ORDER BY created_at DESC LIMIT {}",
        if wh.is_empty() { String::new() } else { format!(" WHERE {}", wh.join(" AND ")) },
        limit
    );
    let mut q = sqlx::query(&sql);
    for b in binds {
        q = q.bind(b);
    }
    let rows = db::rows(&q.fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &Value::Array(rows.iter().map(op_out).collect())))
}
