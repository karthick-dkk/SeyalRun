//! Patch rollouts (app/api/patching.py): preview, create, list, view, approve / reject /
//! pause / resume / cancel, per-host actions and the evidence export.

use super::patch_ops::reason_in;
use super::patch_util::{self as pu, g, key, list_or_empty, soft, str_list, NULL};
use super::patch_windows::{config, win_dict, win_state};
use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, row_map, Dbx};
use crate::deps::{self, Caller};
use crate::fapi::{check_str_len, http, json_response, Fail, Fields, Res, VErr};
use crate::hosts::GroupIndex;
use crate::patchutil::{audit_critical, bad, get, new_id};
use crate::pyval::{py_repr, py_str, truthy};
use crate::rollout_core as core;
use crate::rollout_engine as engine;
use crate::state::now_utc;
use crate::Ctx;
use axum::body::Body;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const MAX_ROLLOUT_HOSTS: usize = 1000;
const MIDDOT: &str = "\u{b7}";

fn name_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$").unwrap())
}

fn s_of(v: &Value) -> String {
    py_str(v)
}

fn or_str(v: &Value, d: &str) -> String {
    if truthy(v) { py_str(v) } else { d.to_string() }
}

// ── request model ────────────────────────────────────────────────────────────

pub struct RolloutIn {
    pub name: String,
    pub baseline_id: Option<String>,
    pub config: Map<String, Value>,
    pub host_ids: Vec<String>,
    pub group_ids: Vec<String>,
    pub tag_selectors: Vec<String>,
    pub finding_ids: Vec<String>,
    pub window_id: Option<String>,
    pub ignore_window: bool,
    pub change_id: Option<i128>,
}

fn rollout_in(b: crate::fapi::Body_) -> Res<RolloutIn> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let name = f.req_str("name", Some(1), Some(200));
    let baseline_id = f.opt_str_max("baseline_id", Some(36));
    let cfg = f.def_dict("config");
    let host_ids = f.list_str("host_ids", false, None, Some(MAX_ROLLOUT_HOSTS));
    let group_ids = f.list_str("group_ids", false, None, Some(200));
    let tag_selectors = f.list_str("tag_selectors", false, None, Some(50));
    let finding_ids = f.list_str("finding_ids", false, None, Some(5000));
    let window_id = f.opt_str_max("window_id", Some(36));
    let ignore_window = f.def_bool("ignore_window", false);
    let change_id = f.opt_int("change_id");
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    Ok(RolloutIn {
        name: name.unwrap(),
        baseline_id: baseline_id.unwrap(),
        config: cfg.unwrap(),
        host_ids: host_ids.unwrap(),
        group_ids: group_ids.unwrap(),
        tag_selectors: tag_selectors.unwrap(),
        finding_ids: finding_ids.unwrap(),
        window_id: window_id.unwrap(),
        ignore_window: ignore_window.unwrap(),
        change_id: change_id.unwrap(),
    })
}

// ── output ───────────────────────────────────────────────────────────────────

fn progress_key(st: &str) -> &'static str {
    match st {
        "done" => "done",
        "running" => "running",
        "failed" | "rolled_back" => "failed",
        "skipped" | "cancelled" => "skipped",
        _ => "pending",
    }
}

fn progress(counts: &[(String, i64)]) -> Map<String, Value> {
    let mut out: Vec<(&str, i64)> = vec![("done", 0), ("running", 0), ("failed", 0), ("skipped", 0), ("pending", 0)];
    for (st, n) in counts {
        let k = progress_key(st);
        if let Some(e) = out.iter_mut().find(|(x, _)| *x == k) {
            e.1 += n;
        }
    }
    let total: i64 = out.iter().map(|(_, n)| n).sum();
    let mut m: Map<String, Value> = out.into_iter().map(|(k, n)| (k.to_string(), json!(n))).collect();
    m.insert("total".into(), json!(total));
    m
}

fn plan_of(r: &Map<String, Value>) -> &Value {
    r.get("plan").unwrap_or(&NULL)
}

/// `r.plan["config"].get(k)`.
fn cfg_get<'a>(plan: &'a Value, k: &str) -> Res<&'a Value> {
    match key(plan, "config")? {
        Value::Object(m) => Ok(m.get(k).unwrap_or(&NULL)),
        _ => Err(Fail::Unhandled),
    }
}

fn targets(r: &Map<String, Value>, hosts: usize) -> Res<String> {
    let plan = plan_of(r);
    let t = g(plan, "targets");
    let t_empty = !truthy(t);
    let findings = truthy(g(t, "findings")) || (t_empty && cfg_get(plan, "scope")? == &json!("findings"));
    if findings {
        return Ok(format!("From findings {MIDDOT} {hosts} hosts"));
    }
    let mut parts: Vec<String> = list_or_empty(g(t, "group_names")).iter().map(s_of).collect();
    parts.extend(list_or_empty(g(t, "tag_selectors")).iter().map(|x| format!("tag {}", s_of(x))));
    if parts.is_empty() {
        return Ok(format!("{hosts} hosts"));
    }
    let mut label = parts.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if parts.len() > 3 {
        label.push_str(&format!(" +{}", parts.len() - 3));
    }
    if truthy(g(t, "hosts")) {
        label.push_str(&format!(" + {} hosts", s_of(g(t, "hosts"))));
    }
    Ok(label)
}

fn plan_hosts(plan: &Value) -> Vec<Value> {
    list_or_empty(g(plan, "hosts"))
}

/// `_rollout_out(r, counts, allowed)`.
fn rollout_out(r: &Map<String, Value>, counts: Option<&Vec<(String, i64)>>, allowed: Option<&BTreeSet<String>>) -> Res<Map<String, Value>> {
    let plan = plan_of(r);
    let mut mine = vec![];
    for h in plan_hosts(plan) {
        let hid = s_of(key(&h, "host_id")?);
        if allowed.map(|a| a.contains(&hid)).unwrap_or(true) {
            mine.push(h);
        }
    }
    let waves = list_or_empty(g(plan, "waves")).len();
    let mut packages = 0usize;
    for h in &mine {
        packages += pu::len_of(key(h, "packages")?)?;
    }
    let empty = vec![];
    let counts = counts.unwrap_or(&empty);
    let tg = targets(r, mine.len())?;
    let scope = cfg_get(plan, "scope")?.clone();
    let cnt: Map<String, Value> = counts.iter().map(|(k, n)| (k.clone(), json!(n))).collect();
    let v = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
    let mut m = Map::new();
    m.insert("id".into(), v("id"));
    m.insert("name".into(), v("name"));
    m.insert("status".into(), v("status"));
    m.insert("status_reason".into(), v("status_reason"));
    m.insert("waiting".into(), v("waiting"));
    m.insert("baseline_id".into(), v("baseline_id"));
    m.insert("plan_hash".into(), v("plan_hash"));
    m.insert("current_wave".into(), v("current_wave"));
    m.insert("waves".into(), json!(waves));
    m.insert("wave_count".into(), json!(waves));
    m.insert("hosts".into(), json!(mine.len()));
    m.insert("packages".into(), json!(packages));
    m.insert("progress".into(), Value::Object(progress(counts)));
    m.insert("targets".into(), json!(tg));
    m.insert("scope".into(), scope);
    m.insert("window".into(), g(plan, "window").clone());
    m.insert("soak_until".into(), v("soak_until"));
    m.insert("feed_version".into(), v("feed_version"));
    m.insert("created_by".into(), v("created_by"));
    m.insert("created_by_name".into(), v("created_by_name"));
    m.insert("approved_by".into(), v("approved_by"));
    m.insert("approved_by_name".into(), v("approved_by_name"));
    m.insert("approved_at".into(), v("approved_at"));
    m.insert("approval".into(), json!(engine::approval_note(r)));
    m.insert("created_at".into(), v("created_at"));
    m.insert("change_id".into(), g(plan, "change_id").clone());
    m.insert("started_at".into(), v("started_at"));
    m.insert("finished_at".into(), v("finished_at"));
    m.insert("counts".into(), Value::Object(cnt));
    Ok(m)
}

fn host_out(h: &Map<String, Value>) -> Map<String, Value> {
    let d = h.get("data").cloned().unwrap_or(Value::Null);
    let or_list = |v: &Value| if truthy(v) { v.clone() } else { json!([]) };
    let runs: Map<String, Value> = match h.get("runs") {
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), g(v, "run_id").clone())).collect(),
        _ => Map::new(),
    };
    let v = |k: &str| h.get(k).cloned().unwrap_or(Value::Null);
    let mut m = Map::new();
    m.insert("host_id".into(), v("host_id"));
    m.insert("hostname".into(), v("hostname"));
    m.insert("wave".into(), v("wave"));
    m.insert("status".into(), v("status"));
    m.insert("step".into(), v("step"));
    m.insert("attempt".into(), v("attempt"));
    m.insert("error".into(), v("error"));
    m.insert("drained".into(), json!(truthy(&v("drained"))));
    m.insert("in_maintenance".into(), json!(truthy(&v("maintenance_id"))));
    m.insert("changed".into(), json!(truthy(&v("changed"))));
    m.insert("changes".into(), or_list(g(&d, "changes")));
    m.insert("held".into(), or_list(g(&d, "held")));
    m.insert("reboot".into(), g(&d, "reboot").clone());
    m.insert("checks".into(), Value::Array(list_or_empty(&v("checks"))));
    m.insert("runs".into(), Value::Object(runs));
    m.insert("started_at".into(), v("started_at"));
    m.insert("finished_at".into(), v("finished_at"));
    m
}

// ── building a plan ──────────────────────────────────────────────────────────

pub struct Built {
    pub plan: Map<String, Value>,
    pub accountable: Vec<String>,
    pub skipped: Vec<(String, String, String)>,
    pub kev: BTreeSet<String>,
}

async fn hook_ref(c: &Ctx, template_id: &Value, what: &str, accountable: &mut Vec<String>) -> Res<Value> {
    if !truthy(template_id) {
        return Ok(Value::Null);
    }
    let t = match pu::hook_template(&c.s, &py_str(template_id)).await {
        Ok(t) => t,
        Err(e) => return bad(format!("{what} template: {}", e.detail)),
    };
    if !truthy(key(&t, "enabled")?) {
        return bad(format!("{what} template {} must be enabled", py_repr(key(&t, "name")?)));
    }
    accountable.extend(list_or_empty(g(&t, "editor_ids")).iter().map(s_of));
    Ok(json!({"id": key(&t, "id")?, "name": key(&t, "name")?, "updated_at": key(&t, "updated_at")?}))
}

async fn find_rows(c: &Ctx, sql: &str, ids: &[String]) -> Res<Vec<Map<String, Value>>> {
    let mut q = sqlx::query(sql);
    for i in ids {
        q = q.bind(i.clone());
    }
    Ok(db::rows(&q.fetch_all(&c.s.db).await.db()?))
}

async fn build_plan(c: &Ctx, p: &RolloutIn, caller: &Caller) -> Res<Built> {
    let mut accountable = vec![caller.user_id.clone()];
    let mut base: Option<Map<String, Value>> = None;
    if let Some(bid) = p.baseline_id.as_deref().filter(|b| !b.is_empty()) {
        let b = get(c, "posture_patch_baselines", bid, "baseline").await?;
        accountable.extend(str_list(b.get("editor_ids").unwrap_or(&NULL)));
        base = Some(b);
    }
    let mut raw: Map<String, Value> = match base.as_ref().and_then(|b| b.get("config")) {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    for (k, v) in &p.config {
        raw.insert(k.clone(), v.clone());
    }
    let mut cfg = config(&raw)?;
    if !p.finding_ids.is_empty() && cfg.get("scope") != Some(&json!("findings")) {
        let mut x = cfg.clone();
        x.insert("scope".into(), json!("findings"));
        cfg = config(&x)?;
    }
    if cfg.get("scope") == Some(&json!("findings")) && p.finding_ids.is_empty() {
        return bad("scope 'findings' needs at least one finding");
    }
    let mut window = Value::Null;
    if let Some(wid) = p.window_id.as_deref().filter(|w| !w.is_empty()) {
        let w = get(c, "posture_patch_windows", wid, "window").await?;
        window = win_dict(&w);
        accountable.extend(str_list(w.get("editor_ids").unwrap_or(&NULL)));
    } else if !p.ignore_window {
        return bad("choose a maintenance window, or set ignore_window to run as soon as it is approved");
    }
    let selectors = pu::dedupe(p.tag_selectors.iter().map(|x| crate::pyval::py_strip(x).to_string()).filter(|x| !x.is_empty()).collect());
    if selectors.iter().any(|x| x.chars().count() > 500) {
        return bad("a tag selector is too long");
    }

    let visible = crate::clients::visible_hosts(&c.s, caller).await?;
    let mut inventory: Vec<(String, Value)> = vec![];
    for h in visible {
        let id = s_of(key(&h, "id")?);
        if let Some(e) = inventory.iter_mut().find(|(i, _)| *i == id) {
            e.1 = h;
        } else {
            inventory.push((id, h));
        }
    }
    let inv_get = |id: &str| inventory.iter().find(|(i, _)| i == id).map(|(_, h)| h);
    let explicit = !p.host_ids.is_empty() || !p.group_ids.is_empty() || !selectors.is_empty();
    let groups: BTreeSet<String> = if !p.group_ids.is_empty() {
        p.group_ids.iter().cloned().collect()
    } else if let (Some(b), false) = (base.as_ref(), explicit) {
        str_list(b.get("group_ids").unwrap_or(&NULL)).into_iter().collect()
    } else {
        BTreeSet::new()
    };
    let mut wanted = pu::dedupe(p.host_ids.clone());
    let members = crate::clients::hosts_in_groups(&c.s, &groups).await?;
    for (hid, _) in &inventory {
        if members.contains(hid) && !wanted.contains(hid) {
            wanted.push(hid.clone());
        }
    }
    let tagged = crate::clients::hosts_with_tags(&c.s, &selectors).await?;
    for (hid, _) in &inventory {
        if tagged.contains(hid) && !wanted.contains(hid) {
            wanted.push(hid.clone());
        }
    }
    let mut by_host: Vec<(String, Vec<Map<String, Value>>)> = vec![];
    if !p.finding_ids.is_empty() {
        let sql = format!("SELECT * FROM posture_findings WHERE id IN ({}) AND status = ${}", pu::ph(1, p.finding_ids.len()), p.finding_ids.len() + 1);
        let mut ids = p.finding_ids.clone();
        ids.push("open".into());
        for f in find_rows(c, &sql, &ids).await? {
            let h = db::s(&f, "host_id");
            match by_host.iter_mut().find(|(x, _)| *x == h) {
                Some(e) => e.1.push(f),
                None => by_host.push((h, vec![f])),
            }
        }
        if !wanted.is_empty() || explicit {
            wanted.retain(|h| by_host.iter().any(|(x, _)| x == h));
        } else {
            let mut ks: Vec<String> = by_host.iter().map(|(k, _)| k.clone()).collect();
            ks.sort();
            wanted = ks;
        }
    }
    let unknown = wanted.iter().filter(|h| inv_get(h).is_none()).count();
    if unknown > 0 {
        return http(404, format!("{unknown} host(s) not found"));
    }
    if wanted.is_empty() {
        return bad("no hosts selected");
    }
    if wanted.len() > MAX_ROLLOUT_HOSTS {
        return bad(format!("at most {MAX_ROLLOUT_HOSTS} hosts per rollout"));
    }

    let clusters: BTreeSet<String> = str_list(cfg.get("cluster_group_ids").unwrap_or(&NULL)).into_iter().collect();
    let mut hosts: Vec<Value> = vec![];
    let mut skipped: Vec<(String, String, String)> = vec![];
    let mut kev: BTreeSet<String> = BTreeSet::new();
    for hid in &wanted {
        let inv = inv_get(hid).unwrap().clone();
        let name = or_str(g(&inv, "name"), hid);
        let row = pu::posture_host(&c.s, hid).await?;
        if crate::clients::os_family(g(&inv, "os_type").as_str()) != "linux" || g(&inv, "enabled") == &Value::Bool(false) {
            skipped.push((hid.clone(), name, "not an enabled Linux host".into()));
            continue;
        }
        let Some(row) = row.filter(|r| !r.get("collected_at").unwrap_or(&NULL).is_null()) else {
            skipped.push((hid.clone(), name, "no facts collected yet".into()));
            continue;
        };
        if !crate::facts::updates_known(&list_or_empty(row.get("warnings").unwrap_or(&NULL))) {
            skipped.push((hid.clone(), name, "the last scan could not list its updates; rescan the host".into()));
            continue;
        }
        let pend = find_rows(c, "SELECT * FROM posture_pending_updates WHERE host_id = $1", &[hid.clone()]).await?;
        let inst = find_rows(c, "SELECT * FROM posture_installed_packages WHERE host_id = $1", &[hid.clone()]).await?;
        let found: Vec<Map<String, Value>> = if !p.finding_ids.is_empty() {
            by_host.iter().find(|(x, _)| x == hid).map(|(_, v)| v.clone()).unwrap_or_default()
        } else {
            find_rows(c, "SELECT * FROM posture_findings WHERE host_id = $1 AND status = $2", &[hid.clone(), "open".into()]).await?
        };
        let pend_d: Vec<Value> = pend
            .iter()
            .map(|x| json!({"name": x.get("name"), "arch": x.get("arch"), "current": x.get("current"), "available": x.get("available"), "security": x.get("security")}))
            .collect();
        let inst_d: Vec<Value> = inst.iter().map(|x| json!({"name": x.get("name"), "arch": x.get("arch"), "source": x.get("source")})).collect();
        let fd: Vec<Value> = found.iter().map(|f| json!({"package": f.get("package")})).collect();
        let pkgs: Vec<Value> = core::select_packages(&pend_d, &inst_d, &fd, &cfg)
            .into_iter()
            .filter(|x| name_rx().is_match(&s_of(g(x, "name"))))
            .collect();
        if pkgs.is_empty() {
            skipped.push((hid.clone(), name, "nothing to patch".into()));
            continue;
        }
        let mut src: BTreeMap<String, String> = BTreeMap::new();
        for x in &inst_d {
            let n = s_of(g(x, "name"));
            src.insert(n.clone(), or_str(g(x, "source"), &n));
        }
        let mut covered: BTreeSet<String> = BTreeSet::new();
        for x in &pkgs {
            let n = s_of(g(x, "name"));
            covered.insert(src.get(&n).cloned().unwrap_or_else(|| n.clone()));
            covered.insert(n);
        }
        let (repos, editors) = pu::repos_for(&c.s, &inv, Some(&row)).await?;
        accountable.extend(editors);
        for f in &found {
            if covered.contains(&db::s(f, "package")) && truthy(f.get("kev").unwrap_or(&NULL)) {
                kev.insert(db::s(f, "cve_id"));
            }
        }
        let inv_groups: BTreeSet<String> = str_list(g(&inv, "group_ids")).into_iter().collect();
        let cl: Vec<String> = clusters.intersection(&inv_groups).cloned().collect();
        let fl: Vec<Value> = found
            .iter()
            .filter(|f| covered.contains(&db::s(f, "package")))
            .map(|f| json!({"id": f.get("id"), "cve": f.get("cve_id"), "package": f.get("package"), "installed": f.get("installed_version"), "fixed": f.get("fixed_version")}))
            .collect();
        let hostname = or_str(row.get("hostname").unwrap_or(&NULL), &name);
        let family = match row.get("distro_family") {
            Some(v) if truthy(v) => v.clone(),
            _ => row.get("pkg_manager").cloned().unwrap_or(Value::Null),
        };
        hosts.push(json!({"host_id": hid, "hostname": hostname, "family": family, "production": truthy(g(&inv, "is_production")),
            "clusters": cl, "packages": pkgs, "repos": repos, "findings": fl}));
    }
    if hosts.is_empty() {
        let parts: Vec<String> = skipped.iter().take(5).map(|(_, n, w)| format!("{n}: {w}")).collect();
        return bad(format!("no host to patch: {}", parts.join("; ")));
    }
    // freeze_proxies
    let want = s_of(cfg.get("proxy").unwrap_or(&NULL));
    let any_proxy = sqlx::query("SELECT id FROM posture_patch_proxies LIMIT 1").fetch_optional(&c.s.db).await.db()?.is_some();
    if !((want == "host" || want == "none") && !any_proxy) {
        let ids: Vec<String> = hosts.iter().map(|h| s_of(g(h, "host_id"))).collect();
        let rp = match pu::rollout_proxies(&c.s, &cfg, &ids).await? {
            Ok(r) => r,
            Err(m) => return bad(m),
        };
        for h in hosts.iter_mut() {
            let hid = s_of(g(h, "host_id"));
            let pv = rp.chosen.iter().find(|(x, _)| *x == hid).map(|(_, p)| p.clone()).unwrap_or(Value::Null);
            h.as_object_mut().unwrap().insert("proxy".into(), pv);
        }
        accountable.extend(rp.editors);
    }
    let sorted_groups: Vec<String> = groups.iter().cloned().collect();
    let mut gnames: Vec<String> = sorted_groups.clone();
    if !groups.is_empty() {
        if let Some(gs) = soft(crate::clients::host_groups(&c.s).await)? {
            let idx = GroupIndex::new(&gs);
            gnames = sorted_groups.iter().map(|x| py_str(g(&idx.reference(x), "name"))).collect();
        }
    }
    let waves = core::plan_waves(&hosts, &cfg);
    let mut plan = Map::new();
    plan.insert("config".into(), Value::Object(cfg.clone()));
    plan.insert("window".into(), window);
    plan.insert("hosts".into(), Value::Array(hosts));
    plan.insert("waves".into(), json!(waves));
    plan.insert(
        "targets".into(),
        json!({"group_ids": sorted_groups, "group_names": gnames, "tag_selectors": selectors, "hosts": p.host_ids.len(), "findings": !p.finding_ids.is_empty()}),
    );
    let dh = hook_ref(c, cfg.get("drain_template_id").unwrap_or(&NULL), "drain", &mut accountable).await?;
    plan.insert("drain_hook".into(), dh);
    let uh = hook_ref(c, cfg.get("undrain_template_id").unwrap_or(&NULL), "undrain", &mut accountable).await?;
    plan.insert("undrain_hook".into(), uh);
    let pre_id = cfg.get("pre_playbook_id").cloned().unwrap_or(Value::Null);
    let post_id = if cfg.get("post_playbook_id") == Some(&json!("same")) { pre_id.clone() } else { cfg.get("post_playbook_id").cloned().unwrap_or(Value::Null) };
    let pre_checks = truthy(cfg.get("pre_checks").unwrap_or(&NULL));
    let post_checks = truthy(cfg.get("post_checks").unwrap_or(&NULL));
    let pre = if pre_checks || (post_checks && post_id == pre_id) {
        hook_ref(c, &pre_id, "pre-check playbook", &mut accountable).await?
    } else {
        Value::Null
    };
    plan.insert("pre_playbook".into(), if pre_checks { pre.clone() } else { Value::Null });
    let post = if post_checks && truthy(&post_id) {
        if post_id == pre_id && truthy(&pre) {
            pre.clone()
        } else {
            hook_ref(c, &post_id, "post-check playbook", &mut accountable).await?
        }
    } else {
        Value::Null
    };
    plan.insert("post_playbook".into(), post);
    Ok(Built { plan, accountable: pu::dedupe(accountable), skipped, kev })
}

// ── preview / create ─────────────────────────────────────────────────────────

pub async fn preview_rollout(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = rollout_in(body)?;
    let b = build_plan(c, &p, &caller).await?;
    let plan = Value::Object(b.plan.clone());
    let hosts = plan_hosts(&plan);
    let mut packages = 0;
    let mut security = 0;
    for h in &hosts {
        let ps = list_or_empty(g(h, "packages"));
        packages += ps.len();
        security += ps.iter().filter(|x| truthy(g(x, "security"))).count();
    }
    let waves: Vec<Value> = list_or_empty(g(&plan, "waves")).iter().enumerate().map(|(i, w)| json!({"index": i, "hosts": list_or_empty(w).len()})).collect();
    let w = g(&plan, "window");
    let window = if truthy(w) {
        let st = win_state(w);
        json!({"id": g(w, "id"), "name": g(w, "name"), "next_open": st["next_open"], "open_now": st["open_now"]})
    } else {
        Value::Null
    };
    let mut out = Map::new();
    out.insert("hosts".into(), json!(hosts.len()));
    out.insert("packages".into(), json!(packages));
    out.insert("security_updates".into(), json!(security));
    out.insert("kev".into(), json!(b.kev.len()));
    out.insert("waves".into(), Value::Array(waves));
    out.insert(
        "skipped".into(),
        Value::Array(b.skipped.iter().map(|(h, n, w)| json!({"host_id": h, "hostname": n, "reason": w})).collect()),
    );
    out.insert("proxy".into(), Value::Null);
    out.insert("window".into(), window);
    out.insert("config".into(), g(&plan, "config").clone());
    let ids: Vec<String> = hosts.iter().map(|h| s_of(g(h, "host_id"))).collect();
    let names: BTreeMap<String, String> = hosts.iter().map(|h| (s_of(g(h, "host_id")), s_of(g(h, "hostname")))).collect();
    let cfg = g(&plan, "config").as_object().cloned().unwrap_or_default();
    let rp = match pu::rollout_proxies(&c.s, &cfg, &ids).await? {
        Ok(r) => r,
        Err(m) => return bad(m),
    };
    out.insert("proxy".into(), pu::proxy_summary(&rp, &names));
    let mut conn = c.s.db.acquire().await.db()?;
    let policy = crate::changes_core::match_policy(&c.s, &mut conn, "patching", &ids).await?;
    out.insert(
        "change".into(),
        json!({"required": policy.as_ref().map(|p| db::b(p, "required")).unwrap_or(false),
            "policy": policy.as_ref().map(|p| p.get("name").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null), "host_ids": ids}),
    );
    Ok(json_response(200, &Value::Object(out)))
}

fn lower(s: &str) -> String {
    s.to_lowercase()
}

/// `_change_for_rollout`: the CR row (locked in `tx`), or None.
async fn change_for_rollout(c: &Ctx, tx: &mut sqlx::PgConnection, p: &RolloutIn, plan: &mut Map<String, Value>) -> Res<Option<Map<String, Value>>> {
    let pv = Value::Object(plan.clone());
    let hosts = plan_hosts(&pv);
    let host_ids: Vec<String> = hosts.iter().map(|h| s_of(g(h, "host_id"))).collect();
    if !crate::clients::module_enabled(&c.s, "changes").await {
        if p.change_id.is_some() {
            return http(409, "Change management is switched off: create the rollout without a change request");
        }
        return Ok(None);
    }
    let Some(cid) = p.change_id else {
        let policy = crate::changes_core::match_policy(&c.s, tx, "patching", &host_ids).await?;
        if let Some(pol) = policy {
            if db::b(&pol, "required") {
                return http(
                    409,
                    format!("CR policy {} needs a change request for these hosts: raise one from this plan or link an approved one", db::s(&pol, "name")),
                );
            }
        }
        return Ok(None);
    };
    let cid64 = i64::try_from(cid).map_err(|_| Fail::Unhandled)?;
    let cr = sqlx::query("SELECT * FROM posture_change_requests WHERE id = $1 FOR UPDATE").bind(cid64).fetch_optional(&mut *tx).await.db()?.map(|r| row_map(&r));
    let Some(cr) = cr else { return http(404, "change request not found") };
    let crid = db::i(&cr, "id");
    let act = db::s(&cr, "activity");
    if act != "patching" {
        let n = crate::changes_core::activity_name(&act).map(String::from).unwrap_or(act.clone());
        return bad(format!("CR #{crid} is for {}, not patching", lower(&n)));
    }
    let st = db::s(&cr, "status");
    if !["draft", "review", "approval", "scheduled"].contains(&st.as_str()) {
        let n = crate::changes_core::status_name(&st).map(String::from).unwrap_or(st.clone());
        return http(409, format!("CR #{crid} is {}", lower(&n)));
    }
    if let Some(lr) = db::so(&cr, "linked_rollout_id").filter(|x| !x.is_empty()) {
        let other = sqlx::query("SELECT * FROM posture_rollouts WHERE id = $1").bind(&lr).fetch_optional(&mut *tx).await.db()?.map(|r| row_map(&r));
        if let Some(o) = other {
            if !["completed", "cancelled", "rejected"].contains(&db::s(&o, "status").as_str()) {
                return http(409, format!("CR #{crid} already belongs to rollout {}", db::s(&o, "name")));
            }
        }
    }
    let cr_hosts: BTreeSet<String> = str_list(cr.get("host_ids").unwrap_or(&NULL)).into_iter().collect();
    let outside: Vec<String> = hosts.iter().filter(|h| !cr_hosts.contains(&s_of(g(h, "host_id")))).map(|h| s_of(g(h, "hostname"))).collect();
    if !outside.is_empty() {
        let more = if outside.len() > 5 { format!(" and {} more", outside.len() - 5) } else { String::new() };
        return http(
            409,
            format!(
                "CR #{crid} does not cover {}{more}: add them to the CR or raise one for this plan",
                outside.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }
    let policy = crate::changes_core::match_policy(&c.s, tx, "patching", &host_ids).await?;
    if let Some(pol) = policy {
        if db::so(&cr, "policy_id") != Some(db::s(&pol, "id")) {
            return http(
                409,
                format!(
                    "CR #{crid} was not raised under CR policy {}, which governs these hosts: edit the CR so the policy applies, or raise one for this plan",
                    db::s(&pol, "name")
                ),
            );
        }
    }
    plan.insert("change_id".into(), json!(crid));
    Ok(Some(cr))
}

pub async fn create_rollout(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = rollout_in(body)?;
    let built = build_plan(c, &p, &caller).await?;
    let mut plan = built.plan;
    let accountable = built.accountable;
    let skipped = built.skipped;
    let want = s_of(cfg_get(&Value::Object(plan.clone()), "proxy")?);
    if want != "host" && want != "none" {
        if let Some(px) = db::get_row(&c.s.db, "posture_patch_proxies", "id", &want).await? {
            if let Some(cid) = db::so(&px, "credential_id").filter(|x| !x.is_empty()) {
                crate::proxies::require_use(c, &caller, &cid).await?;
            }
        }
    }
    let mut waived = caller.is_admin();
    let mut tx = c.s.db.begin().await.db()?;
    let cr = change_for_rollout(c, &mut tx, &p, &mut plan).await?;
    if cr.is_some() {
        waived = false;
    }
    let needs = !waived && !cr.as_ref().is_some_and(|x| db::s(x, "status") == "scheduled");
    let snap = crate::scanning::active_snapshot(&mut tx).await?;
    let feed_version = snap.as_ref().map(|s| db::s(s, "version")).unwrap_or_default();
    let planv = Value::Object(plan.clone());
    let plan_hash = core::plan_hash(&planv);
    let id = new_id();
    let now = now_utc();
    let crid = cr.as_ref().map(|x| db::i(x, "id"));
    let approved_by_name = if waived {
        caller.username.clone()
    } else if let (Some(n), false) = (crid, needs) {
        format!("CR #{n}")
    } else {
        String::new()
    };
    let hosts = plan_hosts(&planv);
    let mut details = Map::new();
    details.insert("name".into(), json!(p.name));
    details.insert("hosts".into(), json!(hosts.len()));
    details.insert("plan_hash".into(), json!(plan_hash));
    details.insert("needs_approval".into(), json!(needs));
    if waived {
        details.insert("approval".into(), json!(engine::NOT_REQUIRED));
    }
    audit_critical(c, &caller, "posture.patch.create", "patch_rollout", &id, Value::Object(details)).await?;
    let res: Result<(), sqlx::Error> = async {
        sqlx::query(
            "INSERT INTO posture_rollouts (id, name, baseline_id, status, status_reason, plan, plan_hash, current_wave, soak_until, waiting, \
             created_by, created_by_name, accountable_ids, approved_by, approved_by_name, approved_at, feed_version, created_at, started_at, finished_at) \
             VALUES ($1,$2,$3,$4,'',$5::text::json,$6,0,NULL,'',$7,$8,$9::text::json,$10,$11,$12,$13,$14,NULL,NULL)",
        )
        .bind(&id)
        .bind(&p.name)
        .bind(&p.baseline_id)
        .bind(if needs { "pending_approval" } else { "approved" })
        .bind(crate::pyval::dumps_db(&planv))
        .bind(&plan_hash)
        .bind(&caller.user_id)
        .bind(&caller.username)
        .bind(crate::pyval::dumps_db(&json!(accountable)))
        .bind(if waived { Some(caller.user_id.clone()) } else { None })
        .bind(&approved_by_name)
        .bind(if waived || !needs { Some(now) } else { None })
        .bind(&feed_version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let waves = list_or_empty(g(&planv, "waves"));
        for h in &hosts {
            let hid = s_of(g(h, "host_id"));
            let wave = waves.iter().position(|w| list_or_empty(w).iter().any(|x| s_of(x) == hid)).unwrap_or(0) as i32;
            let hn: String = s_of(g(h, "hostname")).chars().take(255).collect();
            sqlx::query(
                "INSERT INTO posture_rollout_hosts (id, rollout_id, host_id, active_host_id, hostname, wave, status, step, step_started_at, attempt, error, \
                 drained, maintenance_id, changed, runs, data, checks, started_at, finished_at) \
                 VALUES ($1,$2,$3,$3,$4,$5,'pending','',NULL,1,'',false,NULL,false,'{}','{}','[]',NULL,NULL)",
            )
            .bind(new_id())
            .bind(&id)
            .bind(&hid)
            .bind(hn)
            .bind(wave)
            .execute(&mut *tx)
            .await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        if db::is_unique_violation(&e) && cr.is_none() {
            return http(409, "a live rollout for one of these hosts already exists");
        }
        return Err(db::dberr(e));
    }
    engine::add_event(&mut tx, &id, "created", None, &caller.username, "").await?;
    if waived {
        engine::add_event(&mut tx, &id, "approved", None, &caller.username, &format!("{}; plan {}", engine::NOT_REQUIRED, &plan_hash[..12])).await?;
    }
    if let Some(cr) = &cr {
        let crid = db::i(cr, "id");
        let mut sql = String::from("UPDATE posture_change_requests SET linked_rollout_id = $1, updated_at = $2");
        let ids: Vec<String> = hosts.iter().map(|h| s_of(g(h, "host_id"))).collect();
        let set_hosts = !truthy(cr.get("host_ids").unwrap_or(&NULL));
        if set_hosts {
            sql.push_str(", host_ids = $4::text::json");
        }
        sql.push_str(" WHERE id = $3");
        let mut q = sqlx::query(&sql).bind(&id).bind(now_utc()).bind(crid);
        if set_hosts {
            q = q.bind(crate::pyval::dumps_db(&json!(ids)));
        }
        q.execute(&mut *tx).await.db()?;
        crate::changes_core::add_event(&mut tx, crid, "rollout_linked", &caller.username, &format!("patch rollout {}: {} hosts", p.name, hosts.len()), None).await?;
        let tail = if !needs { "; approved" } else { "; waits for the CR's approval" };
        engine::add_event(&mut tx, &id, "change_linked", None, &caller.username, &format!("CR #{crid}{tail}")).await?;
        if !needs {
            engine::add_event(&mut tx, &id, "approved", None, &format!("CR #{crid}"), "approved through its change request").await?;
        }
    }
    for (hid, _, why) in &skipped {
        engine::add_event(&mut tx, &id, "host_left_out", Some(hid), &caller.username, why).await?;
    }
    tx.commit().await.db()?;
    let row = get(c, "posture_rollouts", &id, "rollout").await?;
    let mut out = rollout_out(&row, None, None)?;
    out.insert("skipped".into(), json!(skipped.iter().map(|(_, n, w)| format!("{n}: {w}")).collect::<Vec<_>>()));
    Ok(json_response(201, &Value::Object(out)))
}

// ── reading ──────────────────────────────────────────────────────────────────

type Counts = BTreeMap<String, Vec<(String, i64)>>;

async fn counts(c: &Ctx, ids: &[String], allowed: Option<&BTreeSet<String>>) -> Res<Counts> {
    let mut out: Counts = ids.iter().map(|i| (i.clone(), vec![])).collect();
    if ids.is_empty() {
        return Ok(out);
    }
    let mut binds: Vec<String> = ids.to_vec();
    let mut sql = format!("SELECT rollout_id, status, count(*) AS count_1 FROM posture_rollout_hosts WHERE rollout_id IN ({})", pu::ph(1, ids.len()));
    if let Some(a) = allowed {
        let mut al: Vec<String> = a.iter().cloned().collect();
        if al.is_empty() {
            al.push(String::new());
        }
        sql.push_str(&format!(" AND host_id IN ({})", pu::ph(binds.len() + 1, al.len())));
        binds.extend(al);
    }
    sql.push_str(" GROUP BY rollout_id, status");
    let mut q = sqlx::query_as::<_, (String, String, i64)>(&sql);
    for b in binds {
        q = q.bind(b);
    }
    for (rid, st, n) in q.fetch_all(&c.s.db).await.db()? {
        let e = out.entry(rid).or_default();
        match e.iter_mut().find(|(s, _)| *s == st) {
            Some(x) => x.1 = n,
            None => e.push((st, n)),
        }
    }
    Ok(out)
}

/// `_visible_rollout`: host ids to show (None for all); 404 when the caller may see none.
async fn visible_rollout(c: &Ctx, caller: &Caller, r: &Map<String, Value>) -> Res<Option<BTreeSet<String>>> {
    let allowed = crate::clients::visible_host_ids(&c.s, caller).await?;
    if let Some(a) = &allowed {
        let mut any = false;
        for h in pu::list_or_empty(key(plan_of(r), "hosts")?) {
            if a.contains(&s_of(key(&h, "host_id")?)) {
                any = true;
            }
        }
        if !any {
            return http(404, "rollout not found");
        }
    }
    Ok(allowed)
}

pub async fn list_rollouts(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut errs: Vec<VErr> = vec![];
    let status = c.query_last("status");
    if let Some(s) = &status {
        if let Err(e) = check_str_len(s, vec![json!("query"), json!("status")], None, Some(24)) {
            errs.push(e);
        }
    }
    let limit = crate::hosts::query_int(c, "limit", 50, Some(1), Some(200), &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let allowed = crate::clients::visible_host_ids(&c.s, &caller).await?;
    let mut wh = vec![];
    let mut binds: Vec<String> = vec![];
    if let Some(s) = status.filter(|s| !s.is_empty()) {
        binds.push(s);
        wh.push(format!("status = ${}", binds.len()));
    }
    if let Some(a) = &allowed {
        let mut al: Vec<String> = a.iter().cloned().collect();
        if al.is_empty() {
            al.push(String::new());
        }
        wh.push(format!("id IN (SELECT rollout_id FROM posture_rollout_hosts WHERE host_id IN ({}))", pu::ph(binds.len() + 1, al.len())));
        binds.extend(al);
    }
    let sql = format!(
        "SELECT * FROM posture_rollouts{} ORDER BY created_at DESC LIMIT {limit}",
        if wh.is_empty() { String::new() } else { format!(" WHERE {}", wh.join(" AND ")) }
    );
    let mut q = sqlx::query(&sql);
    for b in binds {
        q = q.bind(b);
    }
    let rows = db::rows(&q.fetch_all(&c.s.db).await.db()?);
    let ids: Vec<String> = rows.iter().map(|r| db::s(r, "id")).collect();
    let cn = counts(c, &ids, allowed.as_ref()).await?;
    let mut items = vec![];
    for r in &rows {
        items.push(Value::Object(rollout_out(r, cn.get(&db::s(r, "id")), allowed.as_ref())?));
    }
    Ok(json_response(200, &json!({"items": items})))
}

async fn rollout_hosts(c: &Ctx, rid: &str) -> Res<Vec<Map<String, Value>>> {
    Ok(db::rows(
        &sqlx::query("SELECT * FROM posture_rollout_hosts WHERE rollout_id = $1 ORDER BY wave, hostname")
            .bind(rid)
            .fetch_all(&c.s.db)
            .await
            .db()?,
    ))
}

fn plan_by(r: &Map<String, Value>) -> Res<Vec<(String, Value)>> {
    let mut out = vec![];
    for h in list_or_empty(key(plan_of(r), "hosts")?) {
        out.push((s_of(key(&h, "host_id")?), h));
    }
    Ok(out)
}

fn pb<'a>(plan_by: &'a [(String, Value)], hid: &str) -> Res<&'a Value> {
    // dict semantics: a later entry wins
    plan_by.iter().rev().find(|(h, _)| h == hid).map(|(_, v)| v).ok_or(Fail::Unhandled)
}

pub async fn get_rollout(c: &Ctx, rid: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    let allowed = visible_rollout(c, &caller, &r).await?;
    let hosts: Vec<Map<String, Value>> =
        rollout_hosts(c, rid).await?.into_iter().filter(|h| allowed.as_ref().map(|a| a.contains(&db::s(h, "host_id"))).unwrap_or(true)).collect();
    let plan_by = plan_by(&r)?;
    let events = db::rows(
        &sqlx::query("SELECT * FROM posture_rollout_events WHERE rollout_id = $1 ORDER BY id DESC LIMIT 300")
            .bind(rid)
            .fetch_all(&c.s.db)
            .await
            .db()?,
    );
    let events: Vec<Map<String, Value>> = events
        .into_iter()
        .filter(|e| match (&allowed, db::so(e, "host_id")) {
            (None, _) | (_, None) => true,
            (Some(a), Some(h)) => a.contains(&h),
        })
        .collect();
    let mut ids: Vec<String> = hosts.iter().map(|h| db::s(h, "host_id")).collect();
    for e in &events {
        if let Some(h) = db::so(e, "host_id").filter(|h| !h.is_empty()) {
            ids.push(h);
        }
    }
    let ids = pu::dedupe(ids);
    // _host_facts
    let mut inv: Vec<(String, Value)> = vec![];
    let mut index = GroupIndex::new(&[]);
    if !ids.is_empty() {
        let want: BTreeSet<&String> = ids.iter().collect();
        match soft(crate::clients::inventory_hosts(&c.s).await)? {
            None => {}
            Some(all) => {
                for h in all {
                    let hid = s_of(key(&h, "id")?);
                    if want.contains(&hid) {
                        match inv.iter_mut().find(|(x, _)| *x == hid) {
                            Some(e) => e.1 = h,
                            None => inv.push((hid, h)),
                        }
                    }
                }
                if let Some(gs) = soft(crate::clients::host_groups(&c.s).await)? {
                    index = GroupIndex::new(&gs);
                }
            }
        }
    }
    let mut prow: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    {
        let q_ids = if ids.is_empty() { vec![String::new()] } else { ids.clone() };
        let sql = format!("SELECT * FROM posture_hosts WHERE host_id IN ({})", pu::ph(1, q_ids.len()));
        for row in find_rows(c, &sql, &q_ids).await? {
            prow.insert(db::s(&row, "host_id"), row);
        }
    }
    let gname = |x: &str| py_str(g(&index.reference(x), "name"));
    let groups_of: BTreeMap<String, Vec<String>> = inv
        .iter()
        .map(|(hid, x)| {
            let mut gs = str_list(g(x, "group_ids"));
            gs.sort();
            (hid.clone(), gs.iter().map(|y| gname(y)).collect())
        })
        .collect();
    let name_of: BTreeMap<String, String> = inv.iter().map(|(hid, x)| (hid.clone(), or_str(g(x, "name"), ""))).collect();
    let blocked = str_list(r.get("accountable_ids").unwrap_or(&NULL)).contains(&caller.user_id);
    let cn = counts(c, &[rid.to_string()], allowed.as_ref()).await?;
    let mut out = rollout_out(&r, cn.get(rid), allowed.as_ref())?;
    let plan = plan_of(&r);
    out.insert("config".into(), key(plan, "config")?.clone());
    let cfgm = key(plan, "config")?.as_object().cloned().ok_or(Fail::Unhandled)?;
    out.insert("effective_config".into(), Value::Object(core::effective_config(&cfgm)));
    // waves
    let mut waves = vec![];
    for i in 0..list_or_empty(g(plan, "waves")).len() {
        let mine: Vec<&Map<String, Value>> = hosts.iter().filter(|h| db::i(h, "wave") == i as i64).collect();
        let mut sts: Vec<(String, i64)> = vec![];
        for h in &mine {
            let st = db::s(h, "status");
            match sts.iter_mut().find(|(s, _)| *s == st) {
                Some(e) => e.1 += 1,
                None => sts.push((st, 1)),
            }
        }
        let p = progress(&sts);
        let names: BTreeSet<String> = mine.iter().flat_map(|h| groups_of.get(&db::s(h, "host_id")).cloned().unwrap_or_default()).collect();
        waves.push(json!({"index": i, "total": p["total"], "done": p["done"], "running": p["running"], "failed": p["failed"],
            "pending": p["pending"], "skipped": p["skipped"], "groups": names}));
    }
    out.insert("waves".into(), Value::Array(waves));
    let hook_name = |k: &str| g(g(plan, k), "name").clone();
    out.insert("drain_hook".into(), hook_name("drain_hook"));
    out.insert("undrain_hook".into(), hook_name("undrain_hook"));
    out.insert("pre_playbook".into(), hook_name("pre_playbook"));
    out.insert("post_playbook".into(), hook_name("post_playbook"));
    let can = caller.is_admin()
        && caller.kiosk_host_id.is_none()
        && db::s(&r, "status") == "pending_approval"
        && !blocked
        && !truthy(g(plan, "change_id"));
    out.insert("can_approve".into(), json!(can));
    out.insert(
        "approve_blocked_reason".into(),
        json!(if blocked { "you created this rollout or edited something it uses" } else { "" }),
    );
    let mut rows = vec![];
    for h in &hosts {
        let hid = db::s(h, "host_id");
        let ph = pb(&plan_by, &hid)?;
        let mut m = host_out(h);
        m.insert("production".into(), key(ph, "production")?.clone());
        let nm = name_of.get(&hid).filter(|x| !x.is_empty()).cloned().unwrap_or_else(|| db::s(h, "hostname"));
        m.insert("name".into(), json!(nm));
        let fq = prow.get(&hid).map(|p| db::s(p, "hostname")).filter(|x| !x.is_empty()).unwrap_or_else(|| db::s(h, "hostname"));
        m.insert("fqdn".into(), json!(fq));
        let ip = inv.iter().find(|(x, _)| *x == hid).map(|(_, v)| g(v, "ip").clone()).unwrap_or(Value::Null);
        m.insert("ip".into(), if truthy(&ip) { ip } else { json!("") });
        m.insert("group_names".into(), json!(groups_of.get(&hid).cloned().unwrap_or_default()));
        m.insert("packages".into(), key(ph, "packages")?.clone());
        m.insert("findings".into(), key(ph, "findings")?.clone());
        let mut slugs = vec![];
        for x in list_or_empty(key(ph, "repos")?) {
            slugs.push(key(&x, "slug")?.clone());
        }
        m.insert("repos".into(), Value::Array(slugs));
        rows.push(Value::Object(m));
    }
    out.insert("host_rows".into(), Value::Array(rows));
    let evs: Vec<Value> = events
        .iter()
        .map(|e| {
            let hid = db::so(e, "host_id");
            let hn = match &hid {
                Some(h) if !h.is_empty() => name_of.get(h).cloned().unwrap_or_default(),
                _ => String::new(),
            };
            json!({"at": e.get("at"), "event": e.get("event"), "host_id": e.get("host_id"), "host_name": hn, "by": e.get("by"), "detail": e.get("detail")})
        })
        .collect();
    out.insert("events".into(), Value::Array(evs));
    Ok(json_response(200, &Value::Object(out)))
}

// ── decisions ────────────────────────────────────────────────────────────────

pub async fn approve_rollout(c: &Ctx, rid: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let obj = model_obj(body)?;
    let mut f = Fields::new(&obj);
    let ph = f.req_str("plan_hash", Some(64), Some(64));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let ph = ph.unwrap();
    let _g = engine::lock(rid).await;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    let st = db::s(&r, "status");
    if st != "pending_approval" {
        return http(409, format!("the rollout is {st}"));
    }
    let plan = plan_of(&r).clone();
    let via_cr = g(&plan, "change_id").clone();
    let on = crate::clients::module_enabled(&c.s, "changes").await;
    if truthy(&via_cr) && on {
        return http(409, format!("this rollout is approved through change request #{}", py_str(&via_cr)));
    }
    let mut who: BTreeSet<String> = str_list(r.get("accountable_ids").unwrap_or(&NULL)).into_iter().collect();
    who.insert(db::s(&r, "created_by"));
    if who.contains(&caller.user_id) {
        return http(403, "a different admin must approve this: you created it or edited something it uses");
    }
    let stored = db::s(&r, "plan_hash");
    if ph != stored || core::plan_hash(&plan) != stored {
        return http(409, "the plan is not the one you reviewed; reload and review it again");
    }
    audit_critical(
        c,
        &caller,
        "posture.patch.approve",
        "patch_rollout",
        rid,
        json!({"plan_hash": stored, "requested_by": r.get("created_by"), "hosts": pu::len_of(key(&plan, "hosts")?)?}),
    )
    .await?;
    let mut tx = c.s.db.begin().await.db()?;
    sqlx::query("UPDATE posture_rollouts SET status='approved', approved_by=$1, approved_by_name=$2, approved_at=$3 WHERE id=$4")
        .bind(&caller.user_id)
        .bind(&caller.username)
        .bind(now_utc())
        .bind(rid)
        .execute(&mut *tx)
        .await
        .db()?;
    let mut detail = format!("plan {}", stored.chars().take(12).collect::<String>());
    if truthy(&via_cr) {
        detail.push_str(&format!("; change request #{} could not be used: Change management is switched off", py_str(&via_cr)));
    }
    engine::add_event(&mut tx, rid, "approved", None, &caller.username, &detail).await?;
    tx.commit().await.db()?;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    Ok(json_response(200, &Value::Object(rollout_out(&r, None, None)?)))
}

async fn decide(c: &Ctx, caller: &Caller, rid: &str, action: &str, allowed_from: &[&str], reason: &str, new_status: &str) -> Res<Response> {
    let _g = engine::lock(rid).await;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    let st = db::s(&r, "status");
    if !allowed_from.contains(&st.as_str()) {
        return http(409, format!("the rollout is {st}"));
    }
    audit_critical(c, caller, &format!("posture.patch.{action}"), "patch_rollout", rid, json!({"reason": reason, "from": st})).await?;
    let full = format!("{}: {reason}", caller.username);
    let mut tx = c.s.db.begin().await.db()?;
    if new_status == "rejected" || new_status == "cancelled" {
        engine::close_rollout(&mut tx, rid, new_status, &full).await?;
    } else {
        sqlx::query("UPDATE posture_rollouts SET status=$1, status_reason=$2, waiting='' WHERE id=$3")
            .bind(new_status)
            .bind(full.chars().take(2000).collect::<String>())
            .bind(rid)
            .execute(&mut *tx)
            .await
            .db()?;
        engine::add_event(&mut tx, rid, action, None, &caller.username, reason).await?;
    }
    tx.commit().await.db()?;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    Ok(json_response(200, &Value::Object(rollout_out(&r, None, None)?)))
}

pub async fn decision(c: &Ctx, rid: &str, action: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let reason = reason_in(body)?;
    match action {
        "reject" => decide(c, &caller, rid, "reject", &["pending_approval"], &reason, "rejected").await,
        "pause" => decide(c, &caller, rid, "pause", &["approved", "running"], &reason, "paused").await,
        "cancel" => decide(c, &caller, rid, "cancel", &["pending_approval", "approved", "running", "paused", "halted"], &reason, "cancelled").await,
        _ => {
            // resume
            let row = get(c, "posture_rollouts", rid, "rollout").await?;
            let limit = crate::pyval::py_int(key(key(plan_of(&row), "config")?, "max_failures")?).map_err(|_| Fail::Unhandled)?;
            let bad_n = rollout_hosts(c, rid).await?.iter().filter(|h| matches!(db::s(h, "status").as_str(), "failed" | "rolled_back")).count() as i128;
            if bad_n > limit {
                return http(409, format!("{bad_n} host(s) are still failed (limit {limit}): retry or skip them first"));
            }
            let ns = if row.get("started_at").map(truthy).unwrap_or(false) { "running" } else { "approved" };
            decide(c, &caller, rid, "resume", &["paused", "halted"], &reason, ns).await
        }
    }
}

// ── per-host actions ─────────────────────────────────────────────────────────

fn host_action_spec(a: &str) -> Option<&'static [&'static str]> {
    Some(match a {
        "retry" => &["failed"],
        "skip" => &["pending", "failed", "rolled_back"],
        "rollback" => &["failed", "done"],
        "release" | "force_release" => &["failed", "rolled_back", "skipped", "cancelled"],
        _ => return None,
    })
}

pub async fn host_action(c: &Ctx, rid: &str, host_id: &str, action: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let reason = reason_in(body)?;
    let Some(from) = host_action_spec(action) else { return http(404, "unknown action") };
    let _g = engine::lock(rid).await;
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    let allowed = visible_rollout(c, &caller, &r).await?;
    let found = db::rows(
        &sqlx::query("SELECT * FROM posture_rollout_hosts WHERE rollout_id = $1 AND host_id = $2")
            .bind(rid)
            .bind(host_id)
            .fetch_all(&c.s.db)
            .await
            .db()?,
    );
    if found.len() > 1 {
        return Err(Fail::Unhandled);
    }
    let Some(rh0) = found.into_iter().next().filter(|_| allowed.as_ref().map(|a| a.contains(host_id)).unwrap_or(true)) else {
        return http(404, "host is not in this rollout");
    };
    let rh_id = db::s(&rh0, "id");
    let _g2 = engine::lock(&rh_id).await;
    let rh = get(c, "posture_rollout_hosts", &rh_id, "host").await?;
    let was = db::s(&rh, "status");
    if !from.contains(&was.as_str()) {
        return http(409, format!("cannot {action} a host that is {was}"));
    }
    let rst = db::s(&r, "status");
    if (action == "retry" || action == "rollback") && !["running", "paused", "halted"].contains(&rst.as_str()) {
        return http(409, format!("the rollout is {rst}; its approval no longer covers changes to a host"));
    }
    let data = match rh.get("data") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    if action == "rollback" {
        let mut any = false;
        for ch in list_or_empty(data.get("changes").unwrap_or(&NULL)) {
            if truthy(key(&ch, "old")?) && truthy(key(&ch, "new")?) {
                any = true;
                break;
            }
        }
        if !any {
            return http(409, "there is no recorded package change to roll back");
        }
    }
    if (action == "rollback" || action == "release") && !r.get("started_at").map(truthy).unwrap_or(false) {
        return http(409, "the rollout never started");
    }
    audit_critical(c, &caller, &format!("posture.patch.host_{action}"), "patch_rollout", rid, json!({"host_id": host_id, "reason": reason, "from": was})).await?;
    let drained = truthy(rh.get("drained").unwrap_or(&NULL));
    let in_maint = truthy(rh.get("maintenance_id").unwrap_or(&NULL));
    if action == "skip" && (drained || in_maint) {
        return http(409, "release this host first: it is still drained or in maintenance");
    }
    let now = now_utc();
    let runs = match rh.get("runs") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    let mut tx = c.s.db.begin().await.db()?;
    engine::add_event(&mut tx, rid, &format!("host_{action}_requested"), Some(host_id), &caller.username, &reason).await?;
    let res: Result<_, sqlx::Error> = match action {
        "force_release" => {
            let release = was != "failed" || !engine::LIVE_ROLLOUT.contains(&rst.as_str());
            let sql = if release {
                "UPDATE posture_rollout_hosts SET drained=false, maintenance_id=NULL, active_host_id=NULL WHERE id=$1"
            } else {
                "UPDATE posture_rollout_hosts SET drained=false, maintenance_id=NULL WHERE id=$1"
            };
            sqlx::query(sql).bind(&rh_id).execute(&mut *tx).await
        }
        "skip" => {
            sqlx::query("UPDATE posture_rollout_hosts SET status='skipped', active_host_id=NULL, finished_at=$1 WHERE id=$2")
                .bind(now)
                .bind(&rh_id)
                .execute(&mut *tx)
                .await
        }
        _ => {
            let failed_with = db::s(&rh, "error");
            let attempt = db::i(&rh, "attempt") + 1;
            let (status, step, wave, new_runs, new_data, step_at): (&str, Option<&str>, i64, Map<String, Value>, Map<String, Value>, bool);
            if action == "retry" {
                let prior = match data.get("changes") {
                    Some(v) if truthy(v) => v.clone(),
                    _ => json!([]),
                };
                let mut keep = Map::new();
                keep.insert("prior_changes".into(), prior.clone());
                keep.insert("changes".into(), prior.clone());
                keep.insert("maintenance_until".into(), data.get("maintenance_until").cloned().unwrap_or(Value::Null));
                if truthy(&prior) || truthy(g(data.get("reboot").unwrap_or(&NULL), "needed")) {
                    let sf = match data.get("snapshot_first") {
                        Some(v) if truthy(v) => v.clone(),
                        _ => data.get("snapshot_before").cloned().unwrap_or(Value::Null),
                    };
                    keep.insert("snapshot_first".into(), sf);
                }
                status = "pending";
                step = Some("");
                wave = db::i(&rh, "wave").min(db::i(&r, "current_wave"));
                new_runs = Map::new();
                new_data = keep;
                step_at = false;
            } else if action == "rollback" {
                let mut d = data.clone();
                d.remove("final_status");
                d.remove("final_error");
                status = "running";
                step = Some("rollback");
                wave = db::i(&rh, "wave");
                new_runs = runs.iter().filter(|(k, _)| k.as_str() != "rollback").map(|(k, v)| (k.clone(), v.clone())).collect();
                new_data = d;
                step_at = true;
            } else {
                let mut d = data.clone();
                d.insert("final_status".into(), json!(was));
                if !d.contains_key("final_error") {
                    d.insert("final_error".into(), json!(failed_with));
                }
                status = "running";
                step = Some("undrain");
                wave = db::i(&rh, "wave");
                new_runs = runs.iter().filter(|(k, _)| k.as_str() != "undrain").map(|(k, v)| (k.clone(), v.clone())).collect();
                new_data = d;
                step_at = true;
            }
            let mut sql = String::from(
                "UPDATE posture_rollout_hosts SET active_host_id=$1, attempt=$2, status=$3, error='', finished_at=NULL, wave=$4, runs=$5::text::json, data=$6::text::json, step=$7",
            );
            if step_at {
                sql.push_str(", step_started_at=$9");
            }
            sql.push_str(" WHERE id=$8");
            let mut q = sqlx::query(&sql)
                .bind(host_id)
                .bind(attempt as i32)
                .bind(status)
                .bind(wave as i32)
                .bind(crate::pyval::dumps_db(&Value::Object(new_runs)))
                .bind(crate::pyval::dumps_db(&Value::Object(new_data)))
                .bind(step.unwrap_or(""))
                .bind(&rh_id);
            if step_at {
                q = q.bind(now);
            }
            q.execute(&mut *tx).await
        }
    };
    if let Err(e) = res {
        if db::is_unique_violation(&e) {
            return http(409, "another live rollout for this host already exists");
        }
        return Err(db::dberr(e));
    }
    tx.commit().await.db()?;
    let rh = get(c, "posture_rollout_hosts", &rh_id, "host").await?;
    Ok(json_response(200, &Value::Object(host_out(&rh))))
}

// ── evidence ─────────────────────────────────────────────────────────────────

fn csv_field(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => s.clone(),
        other => py_str(other),
    };
    if s.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub async fn evidence(c: &Ctx, rid: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let fmt = c.query_last("format").unwrap_or_else(|| "json".into());
    if fmt != "json" && fmt != "csv" {
        let pat = "^(json|csv)$";
        return Err(Fail::Validation(vec![VErr::new(
            "string_pattern_mismatch",
            vec![json!("query"), json!("format")],
            format!("String should match pattern '{pat}'"),
            json!(fmt),
        )
        .with_ctx(json!({"pattern": pat}))]));
    }
    let r = get(c, "posture_rollouts", rid, "rollout").await?;
    let allowed = visible_rollout(c, &caller, &r).await?;
    let hosts: Vec<Map<String, Value>> =
        rollout_hosts(c, rid).await?.into_iter().filter(|h| allowed.as_ref().map(|a| a.contains(&db::s(h, "host_id"))).unwrap_or(true)).collect();
    let plan_by = plan_by(&r)?;
    let mut ids: Vec<String> = vec![];
    for h in &hosts {
        for f in list_or_empty(key(pb(&plan_by, &db::s(h, "host_id"))?, "findings")?) {
            ids.push(s_of(key(&f, "id")?));
        }
    }
    let mut state: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for chunk in ids.chunks(500) {
        let sql = format!("SELECT * FROM posture_findings WHERE id IN ({})", pu::ph(1, chunk.len()));
        for f in find_rows(c, &sql, chunk).await? {
            state.insert(db::s(&f, "id"), f);
        }
    }
    let mut rows: Vec<Map<String, Value>> = vec![];
    for h in &hosts {
        let hid = db::s(h, "host_id");
        let ph = pb(&plan_by, &hid)?;
        let data = h.get("data").cloned().unwrap_or(Value::Null);
        let mut ch: Vec<(String, Value)> = vec![];
        for x in list_or_empty(g(&data, "changes")) {
            let n = s_of(key(&x, "name")?);
            match ch.iter_mut().find(|(k, _)| *k == n) {
                Some(e) => e.1 = x,
                None => ch.push((n, x)),
            }
        }
        let runs = h.get("runs").cloned().unwrap_or(Value::Null);
        let run_id = |k: &str| or_str(g(g(&runs, k), "run_id"), "");
        let hstatus = db::s(h, "status");
        for p in list_or_empty(key(ph, "packages")?) {
            let pname = s_of(key(&p, "name")?);
            let cc = ch.iter().find(|(k, _)| *k == pname).map(|(_, v)| v.clone());
            let cves: Vec<Value> = list_or_empty(key(ph, "findings")?).into_iter().filter(|f| g(f, "package") == &json!(pname)).collect();
            let fl: Vec<Option<Value>> = if cves.is_empty() { vec![None] } else { cves.into_iter().map(Some).collect() };
            for f in fl {
                let cur = f.as_ref().and_then(|f| state.get(&s_of(g(f, "id"))));
                let before = match &cc {
                    Some(c0) => key(c0, "old")?.clone(),
                    None => key(&p, "current")?.clone(),
                };
                let after = match &cc {
                    Some(c0) => {
                        if hstatus == "rolled_back" { key(c0, "old")?.clone() } else { key(c0, "new")?.clone() }
                    }
                    None => json!(""),
                };
                let mut m = Map::new();
                m.insert("host".into(), json!(db::s(h, "hostname")));
                m.insert("host_status".into(), json!(hstatus));
                m.insert("package".into(), json!(pname));
                m.insert("planned".into(), key(&p, "target")?.clone());
                m.insert("before".into(), before);
                m.insert("after".into(), after);
                m.insert("cve".into(), match &f { Some(f) => key(f, "cve")?.clone(), None => json!("") });
                m.insert("finding_status".into(), cur.map(|x| x.get("status").cloned().unwrap_or(Value::Null)).unwrap_or(json!("")));
                m.insert("fixed_at".into(), cur.map(|x| x.get("fixed_at").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null));
                m.insert("patch_run".into(), json!(run_id("patch")));
                m.insert("reboot_run".into(), json!(run_id("reboot")));
                rows.push(m);
            }
        }
    }
    let v = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
    let mut head = Map::new();
    head.insert("rollout".into(), v("name"));
    head.insert("rollout_id".into(), v("id"));
    head.insert("status".into(), v("status"));
    head.insert("plan_hash".into(), v("plan_hash"));
    head.insert("feed_version".into(), v("feed_version"));
    head.insert("requested_by".into(), v("created_by_name"));
    head.insert("approved_by".into(), v("approved_by_name"));
    head.insert("approved_at".into(), v("approved_at"));
    head.insert("approval".into(), json!(engine::approval_note(&r)));
    head.insert("started_at".into(), v("started_at"));
    head.insert("finished_at".into(), v("finished_at"));
    if fmt == "csv" {
        let mut cols: Vec<String> = ["rollout", "requested_by", "approved_by", "approved_at", "approval", "plan_hash", "feed_version"].iter().map(|s| s.to_string()).collect();
        if let Some(first) = rows.first() {
            cols.extend(first.keys().cloned());
        }
        let mut buf = String::new();
        buf.push_str(&cols.iter().map(|c0| csv_field(&json!(c0))).collect::<Vec<_>>().join(","));
        buf.push_str("\r\n");
        for row in &rows {
            let mut merged = head.clone();
            for (k, x) in row {
                merged.insert(k.clone(), x.clone());
            }
            let line: Vec<String> = cols
                .iter()
                .map(|k| {
                    let x = merged.get(k).cloned().unwrap_or(Value::Null);
                    let x = match &x {
                        Value::String(s) if s.starts_with(['=', '+', '-', '@', '\t']) => json!(format!("'{s}")),
                        _ => x,
                    };
                    csv_field(&x)
                })
                .collect();
            buf.push_str(&line.join(","));
            buf.push_str("\r\n");
        }
        let mut resp = Response::new(Body::from(buf));
        resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
        let short: String = db::s(&r, "id").chars().take(8).collect();
        if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"patch-evidence-{short}.csv\"")) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
        }
        return Ok(resp);
    }
    let mut out = head;
    out.insert("rows".into(), Value::Array(rows.into_iter().map(Value::Object).collect()));
    let hs: Vec<Value> = hosts
        .iter()
        .map(|h| {
            let data = h.get("data").cloned().unwrap_or(Value::Null);
            let mut pbk = Map::new();
            for ph in ["pre", "post"] {
                let o = g(&data, &format!("{ph}_playbook_output"));
                if truthy(o) {
                    pbk.insert(ph.into(), o.clone());
                }
            }
            json!({"host": h.get("hostname"), "status": h.get("status"), "error": h.get("error"),
                "checks": list_or_empty(h.get("checks").unwrap_or(&NULL)), "reboot": g(&data, "reboot"), "playbooks": pbk})
        })
        .collect();
    out.insert("hosts".into(), Value::Array(hs));
    Ok(json_response(200, &Value::Object(out)))
}
