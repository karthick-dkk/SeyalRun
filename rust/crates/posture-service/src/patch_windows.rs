//! Maintenance windows and patch baselines (app/api/patching.py).

use super::patch_util::{self as pu, g, soft, NULL};
use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx, Val};
use crate::deps::{self, Caller};
use crate::fapi::{http, json_response, Fail, Fields, Res};
use crate::hosts::{window_members, GroupIndex};
use crate::patchutil::{audit_critical, bad, editors, get, new_id, unique};
use crate::pyval::py_str;
use crate::rollout_core as core;
use crate::state::{iso, now_utc};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

// ── windows ──────────────────────────────────────────────────────────────────

/// `_win_dict`: what a rollout plan freezes of a window.
pub fn win_dict(w: &Map<String, Value>) -> Value {
    json!({"id": w.get("id").cloned().unwrap_or(Value::Null), "name": w.get("name").cloned().unwrap_or(Value::Null),
        "timezone": w.get("timezone").cloned().unwrap_or(Value::Null), "days": pu::list_or_empty(w.get("days").unwrap_or(&NULL)),
        "start": w.get("start").cloned().unwrap_or(Value::Null), "duration_minutes": w.get("duration_minutes").cloned().unwrap_or(Value::Null)})
}

/// Group tree and the caller's visible hosts (None: inventory could not answer).
pub struct WinCtx {
    pub index: GroupIndex,
    pub hosts: Option<Vec<Value>>,
}

impl WinCtx {
    pub fn hosts_of(&self, w: &Map<String, Value>) -> Vec<Value> {
        let groups = self.index.descendants(&pu::str_list(w.get("group_ids").unwrap_or(&NULL)));
        if groups.is_empty() {
            return vec![];
        }
        self.hosts
            .iter()
            .flatten()
            .filter(|h| pu::str_list(g(h, "group_ids")).iter().any(|x| groups.contains(x)))
            .cloned()
            .collect()
    }
    pub fn name(&self, gid: &str) -> String {
        py_str(g(&self.index.reference(gid), "name"))
    }
}

pub async fn win_ctx(c: &Ctx, caller: &Caller, soft_: bool) -> Res<WinCtx> {
    let r: Res<WinCtx> = async {
        let groups = crate::clients::host_groups(&c.s).await?;
        let hosts = crate::clients::visible_hosts(&c.s, caller).await?;
        Ok(WinCtx { index: GroupIndex::new(&groups), hosts: Some(hosts) })
    }
    .await;
    if !soft_ {
        return r;
    }
    Ok(soft(r)?.unwrap_or(WinCtx { index: GroupIndex::new(&[]), hosts: None }))
}

/// `_win_state`.
pub fn win_state(d: &Value) -> Map<String, Value> {
    let at = now_utc();
    let end = core::window_end(d, at);
    let nxt = core::next_open(d, at);
    let mut m = Map::new();
    m.insert("open_now".into(), json!(end.is_some()));
    m.insert("next_open".into(), nxt.map(|t| json!(iso(&t))).unwrap_or(Value::Null));
    m.insert("closes_at".into(), end.map(|t| json!(iso(&t))).unwrap_or(Value::Null));
    m
}

fn win_out(w: &Map<String, Value>, ctx: &WinCtx) -> Value {
    let d = win_dict(w);
    let state = win_state(&d);
    let mut m = d.as_object().cloned().unwrap_or_default();
    for (k, v) in &state {
        m.insert(k.clone(), v.clone());
    }
    m.insert("open_until".into(), state["closes_at"].clone());
    let gids = pu::str_list(w.get("group_ids").unwrap_or(&NULL));
    m.insert("group_ids".into(), Value::Array(pu::list_or_empty(w.get("group_ids").unwrap_or(&NULL))));
    m.insert("group_names".into(), json!(gids.iter().map(|x| ctx.name(x)).collect::<Vec<_>>()));
    m.insert("servers".into(), if ctx.hosts.is_some() { json!(ctx.hosts_of(w).len()) } else { Value::Null });
    Value::Object(m)
}

/// `WindowIn` + `_check_win`: the stored dict (name, timezone, days, start, duration_minutes, group_ids).
fn window_in(b: crate::fapi::Body_) -> Res<Map<String, Value>> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let name = f.req_str("name", Some(1), Some(200));
    let tz = f.def_str("timezone", "Asia/Kolkata", Some(64));
    let days = f.list_int("days", true, Some(1), Some(7));
    let start = f.req_str("start", None, Some(5));
    let dur = f.req_int("duration_minutes");
    let gids = f.list_str("group_ids", false, None, Some(200));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let days: BTreeSet<i128> = days.unwrap().into_iter().collect();
    let gids = pu::dedupe(gids.unwrap().into_iter().filter(|x| !x.is_empty()).collect());
    let mut d = Map::new();
    d.insert("name".into(), json!(name.unwrap()));
    d.insert("timezone".into(), json!(tz.unwrap()));
    d.insert("days".into(), Value::Array(days.into_iter().map(pu::num).collect()));
    d.insert("start".into(), json!(start.unwrap()));
    d.insert("duration_minutes".into(), pu::num(dur.unwrap()));
    d.insert("group_ids".into(), json!(gids));
    if let Err(e) = core::check_window(&Value::Object(d.clone())) {
        return bad(e.0);
    }
    Ok(d)
}

static WINDOW_SAVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `_exclusive`: 409 if a server would then be in two windows.
async fn exclusive(c: &Ctx, window_id: Option<&str>, name: &str, group_ids: &[String], caller: &Caller) -> Res<()> {
    if group_ids.is_empty() {
        return Ok(());
    }
    let rows = db::rows(&sqlx::query("SELECT * FROM posture_patch_windows ORDER BY name").fetch_all(&c.s.db).await.db()?);
    let others: Vec<Map<String, Value>> = rows
        .into_iter()
        .filter(|w| Some(db::s(w, "id").as_str()) != window_id && w.get("group_ids").map(crate::pyval::truthy).unwrap_or(false))
        .collect();
    if others.is_empty() {
        return Ok(());
    }
    let index = GroupIndex::new(&crate::clients::host_groups(&c.s).await?);
    let mine = index.descendants(group_ids);
    let members = window_members(&others, &index);
    let mut hosts = crate::clients::inventory_hosts(&c.s).await?;
    let label = |h: &Value| -> String {
        let n = g(h, "name");
        if crate::pyval::truthy(n) { py_str(n) } else { py_str(g(h, "id")) }
    };
    hosts.sort_by_key(|h| label(h));
    for h in &hosts {
        let hg: BTreeSet<String> = pu::str_list(g(h, "group_ids")).into_iter().collect();
        if hg.is_disjoint(&mine) {
            continue;
        }
        let other = others.iter().find(|w| members.get(&db::s(w, "id")).is_some_and(|m| !m.is_disjoint(&hg)));
        if let Some(other) = other {
            let allowed = crate::clients::visible_host_ids(&c.s, caller).await?;
            let hid = py_str(pu::key(h, "id")?);
            let who = if allowed.as_ref().map(|a| a.contains(&hid)).unwrap_or(true) {
                format!("server {}", label(h))
            } else {
                "a server outside the hosts you can see".to_string()
            };
            return http(
                409,
                format!(
                    "{who} would be in two maintenance windows: {} and {}; a server belongs to at most one",
                    crate::pystr_repr(name),
                    crate::pystr_repr(&db::s(other, "name"))
                ),
            );
        }
    }
    Ok(())
}

fn win_cols(d: &Map<String, Value>) -> Vec<(&'static str, Val)> {
    vec![
        ("name", Val::S(db::s(d, "name"))),
        ("timezone", Val::S(db::s(d, "timezone"))),
        ("days", Val::J(d["days"].clone())),
        ("start", Val::S(db::s(d, "start"))),
        ("duration_minutes", Val::I(d["duration_minutes"].as_i64().unwrap_or(0))),
        ("group_ids", Val::J(d["group_ids"].clone())),
    ]
}

pub async fn list_windows(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let rows = db::rows(&sqlx::query("SELECT * FROM posture_patch_windows ORDER BY name").fetch_all(&c.s.db).await.db()?);
    let ctx = win_ctx(c, &caller, true).await?;
    Ok(json_response(200, &Value::Array(rows.iter().map(|w| win_out(w, &ctx)).collect())))
}

pub async fn create_window(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let d = window_in(body)?;
    let id = new_id();
    {
        let _g = WINDOW_SAVE.lock().await;
        exclusive(c, None, &db::s(&d, "name"), &pu::str_list(&d["group_ids"]), &caller).await?;
        let mut row = d.clone();
        row.insert("id".into(), json!(id));
        let mut details = win_dict(&row).as_object().cloned().unwrap_or_default();
        details.insert("group_ids".into(), d["group_ids"].clone());
        audit_critical(c, &caller, "posture.patch_window.create", "patch_window", &id, Value::Object(details)).await?;
        let now = now_utc();
        let mut cl = win_cols(&d);
        cl.insert(0, ("id", Val::S(id.clone())));
        cl.push(("editor_ids", Val::J(json!([caller.user_id]))));
        cl.push(("created_at", Val::T(now)));
        cl.push(("updated_at", Val::T(now)));
        unique(db::insert(&c.s.db, "posture_patch_windows", &cl).await, "a window with this name")?;
    }
    let row = get(c, "posture_patch_windows", &id, "window").await?;
    let ctx = win_ctx(c, &caller, true).await?;
    Ok(json_response(201, &win_out(&row, &ctx)))
}

pub async fn update_window(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let obj_check = window_in_lazy(body)?;
    let row = get(c, "posture_patch_windows", id, "window").await?;
    let d = obj_check()?;
    {
        let _g = WINDOW_SAVE.lock().await;
        exclusive(c, Some(id), &db::s(&d, "name"), &pu::str_list(&d["group_ids"]), &caller).await?;
        audit_critical(c, &caller, "posture.patch_window.update", "patch_window", id, Value::Object(d.clone())).await?;
        let mut cl = win_cols(&d);
        cl.push(("editor_ids", Val::J(editors(row.get("editor_ids"), &caller.user_id))));
        unique(db::update(&c.s.db, "posture_patch_windows", "id", id, &cl, &row, true).await, "a window with this name")?;
    }
    let row = get(c, "posture_patch_windows", id, "window").await?;
    let ctx = win_ctx(c, &caller, true).await?;
    Ok(json_response(200, &win_out(&row, &ctx)))
}

/// Model validation (422) now; `_check_win` (400) later, after the row lookup (404).
fn window_in_lazy(b: crate::fapi::Body_) -> Res<impl FnOnce() -> Res<Map<String, Value>>> {
    let obj = model_obj(b)?;
    {
        let mut f = Fields::new(&obj);
        f.req_str("name", Some(1), Some(200));
        f.def_str("timezone", "Asia/Kolkata", Some(64));
        f.list_int("days", true, Some(1), Some(7));
        f.req_str("start", None, Some(5));
        f.req_int("duration_minutes");
        f.list_str("group_ids", false, None, Some(200));
        if !f.errs.is_empty() {
            return Err(Fail::Validation(f.errs));
        }
    }
    Ok(move || window_in(crate::fapi::Body_::Json(Value::Object(obj))))
}

pub async fn window_hosts(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let row = get(c, "posture_patch_windows", id, "window").await?;
    let hosts = win_ctx(c, &caller, false).await?.hosts_of(&row);
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    if !hosts.is_empty() {
        let ids: Vec<String> = hosts.iter().map(|h| py_str(g(h, "id"))).collect();
        let sql = format!("SELECT * FROM posture_hosts WHERE host_id IN ({})", pu::ph(1, ids.len()));
        let mut q = sqlx::query(&sql);
        for i in &ids {
            q = q.bind(i.clone());
        }
        for r in db::rows(&q.fetch_all(&c.s.db).await.db()?) {
            let hn = db::s(&r, "hostname");
            if !hn.is_empty() {
                names.insert(db::s(&r, "host_id"), hn);
            }
        }
    }
    let or_s = |v: &Value| if crate::pyval::truthy(v) { py_str(v) } else { String::new() };
    let mut out: Vec<(String, String, Value)> = hosts
        .iter()
        .map(|h| {
            let hid = py_str(g(h, "id"));
            let hn = names.get(&hid).cloned().unwrap_or_else(|| or_s(g(h, "name")));
            let v = json!({"host_id": g(h, "id"), "hostname": hn, "ip": if crate::pyval::truthy(g(h, "ip")) { g(h, "ip").clone() } else { json!("") }});
            (hn, hid, v)
        })
        .collect();
    out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    Ok(json_response(200, &Value::Array(out.into_iter().map(|x| x.2).collect())))
}

pub async fn delete_window(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let row = get(c, "posture_patch_windows", id, "window").await?;
    audit_critical(c, &caller, "posture.patch_window.delete", "patch_window", id, json!({"name": row.get("name")})).await?;
    sqlx::query("DELETE FROM posture_patch_windows WHERE id=$1").bind(id).execute(&c.s.db).await.db()?;
    Ok(crate::proxies::no_content())
}

// ── baselines ────────────────────────────────────────────────────────────────

fn base_out(b: &Map<String, Value>) -> Value {
    json!({"id": b.get("id"), "name": b.get("name"), "description": b.get("description"),
        "group_ids": pu::list_or_empty(b.get("group_ids").unwrap_or(&NULL)), "config": b.get("config"), "updated_at": b.get("updated_at")})
}

/// `_config`: normalise_config, a PlanError is a 400.
pub fn config(raw: &Map<String, Value>) -> Res<Map<String, Value>> {
    core::normalise_config(raw).or_else(|e| bad(e.0))
}

struct BaselineIn {
    name: String,
    description: String,
    group_ids: Vec<String>,
    config: Map<String, Value>,
}

fn baseline_in(b: crate::fapi::Body_) -> Res<BaselineIn> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let name = f.req_str("name", Some(1), Some(200));
    let desc = f.def_str("description", "", Some(2000));
    let gids = f.list_str("group_ids", false, None, Some(200));
    let cfg = f.def_dict("config");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    Ok(BaselineIn { name: name.unwrap(), description: desc.unwrap(), group_ids: gids.unwrap(), config: cfg.unwrap() })
}

pub async fn list_baselines(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let rows = db::rows(&sqlx::query("SELECT * FROM posture_patch_baselines ORDER BY name").fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &json!({"items": rows.iter().map(base_out).collect::<Vec<_>>(), "defaults": core::defaults()})))
}

pub async fn create_baseline(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = baseline_in(body)?;
    let id = new_id();
    let cfg = config(&p.config)?;
    audit_critical(c, &caller, "posture.patch_baseline.create", "patch_baseline", &id, json!({"name": p.name, "config": cfg})).await?;
    let now = now_utc();
    let cl = vec![
        ("id", Val::S(id.clone())),
        ("name", Val::S(p.name.clone())),
        ("description", Val::S(p.description.clone())),
        ("group_ids", Val::J(json!(p.group_ids))),
        ("config", Val::J(Value::Object(cfg))),
        ("editor_ids", Val::J(json!([caller.user_id]))),
        ("created_at", Val::T(now)),
        ("updated_at", Val::T(now)),
    ];
    unique(db::insert(&c.s.db, "posture_patch_baselines", &cl).await, "a baseline with this name")?;
    let row = get(c, "posture_patch_baselines", &id, "baseline").await?;
    Ok(json_response(201, &base_out(&row)))
}

pub async fn update_baseline(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = baseline_in(body)?;
    let row = get(c, "posture_patch_baselines", id, "baseline").await?;
    let cfg = config(&p.config)?;
    audit_critical(c, &caller, "posture.patch_baseline.update", "patch_baseline", id, json!({"name": p.name, "config": cfg})).await?;
    let cl = vec![
        ("name", Val::S(p.name.clone())),
        ("description", Val::S(p.description.clone())),
        ("group_ids", Val::J(json!(p.group_ids))),
        ("config", Val::J(Value::Object(cfg))),
        ("editor_ids", Val::J(editors(row.get("editor_ids"), &caller.user_id))),
    ];
    unique(db::update(&c.s.db, "posture_patch_baselines", "id", id, &cl, &row, true).await, "a baseline with this name")?;
    let row = get(c, "posture_patch_baselines", id, "baseline").await?;
    Ok(json_response(200, &base_out(&row)))
}

pub async fn delete_baseline(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let row = get(c, "posture_patch_baselines", id, "baseline").await?;
    audit_critical(c, &caller, "posture.patch_baseline.delete", "patch_baseline", id, json!({"name": row.get("name")})).await?;
    sqlx::query("DELETE FROM posture_patch_baselines WHERE id=$1").bind(id).execute(&c.s.db).await.db()?;
    Ok(crate::proxies::no_content())
}
