//! GET/POST posture/hosts..., POST posture/collect, GET posture/summary (app/api/hosts.py).

use crate::clients;
use crate::collector;
use crate::db::{self, Dbx};
use crate::deps::{self, Caller};
use crate::facts;
use crate::fapi::{check_bounds, check_int_query, http, json_response, Fail, Res, VErr};
use crate::pyval::{py_str, truthy};
use crate::state::{iso, now_utc, S};
use crate::Ctx;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

pub const PATH_SEP: &str = " › ";
pub const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];

/// A query int with `ge`/`le`; errors are collected like FastAPI does.
pub fn query_int(c: &Ctx, name: &str, default: i128, ge: Option<i128>, le: Option<i128>, errs: &mut Vec<VErr>) -> i128 {
    match c.query_last(name) {
        None => default,
        Some(v) => match check_int_query(&v, name) {
            Err(e) => {
                errs.push(e);
                default
            }
            Ok(n) => {
                if let Err(e) = check_bounds(n, ge, le, vec![json!("query"), json!(name)], json!(v)) {
                    errs.push(e);
                }
                n
            }
        },
    }
}

fn or_empty(v: Option<&Value>) -> Value {
    match v {
        Some(x) if truthy(x) => x.clone(),
        _ => json!(""),
    }
}

pub fn host_status(row: Option<&Map<String, Value>>, stale_hours: i64, now: DateTime<Utc>) -> &'static str {
    let Some(r) = row else { return "never" };
    if db::s(r, "last_result") == "failed" {
        return "failed";
    }
    let Some(col) = db::so(r, "collected_at") else { return "never" };
    let collected = DateTime::parse_from_rfc3339(&col).map(|d| d.with_timezone(&Utc)).unwrap_or(now);
    if now - collected > Duration::hours(stale_hours) {
        return "stale";
    }
    "ok"
}

fn host_out(inv: &Value, row: Option<&Map<String, Value>>, stale_hours: i64) -> Map<String, Value> {
    let os_family = clients::os_family(inv.get("os_type").and_then(|v| v.as_str()));
    let g = |k: &str| row.map(|r| db::s(r, k)).unwrap_or_default();
    let n = |k: &str| row.map(|r| db::i(r, k)).unwrap_or(0);
    let hostname = match row {
        Some(r) if !db::s(r, "hostname").is_empty() => json!(db::s(r, "hostname")),
        _ => or_empty(inv.get("name")),
    };
    let warnings = row.map(|r| db::arr(r, "warnings")).unwrap_or_default();
    let collected = row.and_then(|r| r.get("collected_at").cloned()).unwrap_or(Value::Null);
    let rr = row.and_then(|r| r.get("reboot_required"));
    let mut m = Map::new();
    m.insert("host_id".into(), inv.get("id").cloned().unwrap_or(Value::Null));
    m.insert("hostname".into(), hostname);
    m.insert("os_family".into(), json!(os_family));
    m.insert("distro".into(), json!(g("distro")));
    m.insert("distro_version".into(), json!(g("distro_version")));
    m.insert("kernel".into(), json!(g("kernel")));
    m.insert("arch".into(), json!(g("arch")));
    m.insert("packages_installed".into(), json!(n("packages_installed")));
    m.insert("pending_updates".into(), json!(n("pending_updates")));
    m.insert("security_updates".into(), json!(n("security_updates")));
    m.insert("reboot_required".into(), json!(row.is_some() && matches!(rr, Some(Value::Bool(true)))));
    m.insert("collected_at".into(), collected.clone());
    m.insert("status".into(), json!("PLACEHOLDER"));
    m.insert("last_error".into(), row.map(|r| r.get("last_error").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null));
    m.insert("name".into(), or_empty(inv.get("name")));
    m.insert("distro_id".into(), json!(g("distro_id")));
    m.insert("distro_family".into(), json!(g("distro_family")));
    m.insert("reboot_required_known".into(), json!(row.is_some() && matches!(rr, Some(Value::Bool(_)))));
    m.insert("reboot_method".into(), json!(g("reboot_method")));
    m.insert("collect_state".into(), json!(row.map(|r| db::s(r, "collect_state")).unwrap_or_else(|| "idle".into())));
    m.insert("last_job_run_id".into(), row.map(|r| r.get("last_job_run_id").cloned().unwrap_or(Value::Null)).unwrap_or(Value::Null));
    m.insert("warnings".into(), Value::Array(warnings.clone()));
    m.insert(
        "pending_updates_known".into(),
        json!(row.is_some() && !matches!(collected, Value::Null) && facts::updates_known(&warnings)),
    );
    m
}

fn stale_status(row: Option<&Map<String, Value>>, c: &Ctx) -> &'static str {
    host_status(row, c.s.cfg.posture_stale_hours, now_utc())
}

async fn host_rows(s: &S, ids: &[String]) -> Res<BTreeMap<String, Map<String, Value>>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rs = sqlx::query("SELECT * FROM posture_hosts WHERE host_id = ANY($1)").bind(ids).fetch_all(&s.db).await.db()?;
    Ok(db::rows(&rs).into_iter().map(|m| (db::s(&m, "host_id"), m)).collect())
}

// ── host tree (group names and paths) ────────────────────────────────────────

pub struct GroupIndex {
    names: BTreeMap<String, String>,
    parents: BTreeMap<String, Option<String>>,
}

impl GroupIndex {
    pub fn new(groups: &[Value]) -> Self {
        let mut names = BTreeMap::new();
        let mut parents = BTreeMap::new();
        for g in groups {
            let id = py_str(g.get("id").unwrap_or(&Value::Null));
            let n = match g.get("name") {
                Some(v) if truthy(v) => py_str(v),
                _ => id.clone(),
            };
            names.insert(id.clone(), n);
            parents.insert(id, g.get("parent_id").and_then(|p| if p.is_null() { None } else { Some(py_str(p)) }));
        }
        GroupIndex { names, parents }
    }
    pub fn path(&self, gid: &str) -> String {
        let mut chain: Vec<&str> = vec![];
        let mut seen = BTreeSet::new();
        let mut g = Some(gid.to_string());
        while let Some(cur) = g.clone() {
            if !self.names.contains_key(&cur) || seen.contains(&cur) {
                break;
            }
            chain.push(self.names.get(&cur).unwrap());
            seen.insert(cur.clone());
            g = self.parents.get(&cur).cloned().flatten();
        }
        chain.reverse();
        let p = chain.join(PATH_SEP);
        if p.is_empty() {
            gid.to_string()
        } else {
            p
        }
    }
    pub fn reference(&self, gid: &str) -> Value {
        json!({"id": gid, "name": self.names.get(gid).cloned().unwrap_or_else(|| gid.to_string()), "path": self.path(gid)})
    }
    pub fn descendants(&self, ids: &[String]) -> BTreeSet<String> {
        let mut children: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
        for (g, p) in &self.parents {
            children.entry(p.clone()).or_default().push(g.clone());
        }
        let mut out = BTreeSet::new();
        let mut todo: Vec<String> = ids.iter().filter(|i| !i.is_empty()).cloned().collect();
        while let Some(g) = todo.pop() {
            if out.contains(&g) {
                continue;
            }
            out.insert(g.clone());
            if let Some(ch) = children.get(&Some(g)) {
                todo.extend(ch.iter().cloned());
            }
        }
        out
    }
}

pub fn window_members(windows: &[Map<String, Value>], index: &GroupIndex) -> BTreeMap<String, BTreeSet<String>> {
    windows
        .iter()
        .map(|w| {
            let gids: Vec<String> = db::arr(w, "group_ids").iter().map(py_str).collect();
            (db::s(w, "id"), index.descendants(&gids))
        })
        .collect()
}

pub fn window_of(host_groups: &[String], members: &BTreeMap<String, BTreeSet<String>>) -> Option<String> {
    members.iter().find(|(_, m)| host_groups.iter().any(|g| m.contains(g))).map(|(k, _)| k.clone())
}

/// The patching fields of the hosts list, in a fixed number of queries.
pub async fn enrich(s: &S, hosts: &[Value]) -> Res<BTreeMap<String, Map<String, Value>>> {
    let ids: Vec<String> = hosts.iter().map(|h| py_str(h.get("id").unwrap_or(&Value::Null))).collect();
    let index = GroupIndex::new(&clients::host_groups(s).await?);
    let mut out: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for h in hosts {
        let id = py_str(h.get("id").unwrap_or(&Value::Null));
        let mut gids: Vec<String> = match h.get("group_ids") {
            Some(Value::Array(a)) => a.iter().map(py_str).collect(),
            _ => vec![],
        };
        gids.sort();
        let ip = ["ip", "ip_address"].iter().filter_map(|k| h.get(*k)).find(|v| truthy(v)).cloned().unwrap_or(json!(""));
        let tags = ["effective_tags", "tags"].iter().filter_map(|k| h.get(*k)).find(|v| truthy(v)).cloned().unwrap_or(json!({}));
        let mut m = Map::new();
        m.insert("ip".into(), ip);
        m.insert("group_ids".into(), json!(gids));
        m.insert("groups".into(), Value::Array(gids.iter().map(|g| index.reference(g)).collect()));
        m.insert("tags".into(), tags);
        m.insert("production".into(), json!(h.get("is_production").map(truthy).unwrap_or(false)));
        m.insert("findings".into(), json!({"critical": 0, "high": 0, "medium": 0, "low": 0}));
        m.insert("kev".into(), json!(false));
        m.insert("last_patched".into(), Value::Null);
        m.insert("rollout".into(), Value::Null);
        m.insert("window".into(), Value::Null);
        out.insert(id, m);
    }
    if ids.is_empty() {
        return Ok(out);
    }
    for part in ids.chunks(1000) {
        let rs = sqlx::query(
            "SELECT host_id, severity, count(*) AS n, max(CASE WHEN kev IS true THEN 1 ELSE 0 END) AS kev FROM posture_findings \
             WHERE status='open' AND host_id = ANY($1) GROUP BY host_id, severity",
        )
        .bind(part)
        .fetch_all(&s.db)
        .await
        .db()?;
        for r in rs {
            let hid: String = r.get("host_id");
            let sev: String = r.get("severity");
            let n: i64 = r.get("n");
            let kev: Option<i32> = r.get("kev");
            if let Some(m) = out.get_mut(&hid) {
                if SEVERITIES.contains(&sev.as_str()) {
                    let f = m.get_mut("findings").and_then(|f| f.as_object_mut()).unwrap();
                    let cur = f.get(&sev).and_then(|v| v.as_i64()).unwrap_or(0);
                    f.insert(sev, json!(cur + n));
                }
                if kev.unwrap_or(0) != 0 {
                    m.insert("kev".into(), json!(true));
                }
            }
        }
        let rs = sqlx::query(
            "SELECT t.host_id, t.rollout_id, t.finished_at, r.name FROM (SELECT host_id, rollout_id, finished_at, \
             row_number() OVER (PARTITION BY host_id ORDER BY finished_at DESC) AS n FROM posture_rollout_hosts \
             WHERE host_id = ANY($1) AND status='done' AND changed IS true) t JOIN posture_rollouts r ON r.id = t.rollout_id WHERE t.n = 1",
        )
        .bind(part)
        .fetch_all(&s.db)
        .await
        .db()?;
        for r in rs {
            let hid: String = r.get("host_id");
            let at: Option<DateTime<Utc>> = r.get("finished_at");
            if let Some(m) = out.get_mut(&hid) {
                m.insert(
                    "last_patched".into(),
                    json!({"rollout_id": r.get::<String, _>("rollout_id"), "name": r.get::<String, _>("name"), "at": at.map(|a| iso(&a))}),
                );
            }
        }
        let rs = sqlx::query(
            "SELECT h.active_host_id, r.id, r.name, r.status FROM posture_rollout_hosts h JOIN posture_rollouts r ON r.id = h.rollout_id \
             WHERE h.active_host_id = ANY($1)",
        )
        .bind(part)
        .fetch_all(&s.db)
        .await
        .db()?;
        for r in rs {
            let hid: String = r.get("active_host_id");
            if let Some(m) = out.get_mut(&hid) {
                m.insert("rollout".into(), json!({"id": r.get::<String, _>("id"), "name": r.get::<String, _>("name"), "status": r.get::<String, _>("status")}));
            }
        }
    }
    let wrows = db::rows(&sqlx::query("SELECT * FROM posture_patch_windows").fetch_all(&s.db).await.db()?);
    let members = window_members(&wrows, &index);
    let names: BTreeMap<String, String> = wrows.iter().map(|w| (db::s(w, "id"), db::s(w, "name"))).collect();
    for h in hosts {
        let gids: Vec<String> = match h.get("group_ids") {
            Some(Value::Array(a)) => a.iter().map(py_str).collect(),
            _ => vec![],
        };
        if let Some(wid) = window_of(&gids, &members) {
            let id = py_str(h.get("id").unwrap_or(&Value::Null));
            if let Some(m) = out.get_mut(&id) {
                m.insert("window".into(), json!({"id": wid, "name": names.get(&wid).cloned().unwrap_or_default()}));
            }
        }
    }
    Ok(out)
}

async fn list_hosts(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let hosts = clients::visible_hosts(&c.s, &caller).await?;
    let ids: Vec<String> = hosts.iter().map(|h| py_str(h.get("id").unwrap_or(&Value::Null))).collect();
    let rows = host_rows(&c.s, &ids).await?;
    let extra = enrich(&c.s, &hosts).await?;
    let mut out = vec![];
    for (h, id) in hosts.iter().zip(ids.iter()) {
        let row = rows.get(id);
        let mut m = host_out(h, row, c.s.cfg.posture_stale_hours);
        m.insert("status".into(), json!(stale_status(row, c)));
        for (k, v) in extra.get(id).cloned().unwrap_or_default() {
            m.insert(k, v);
        }
        out.push(Value::Object(m));
    }
    c.set_details(json!({"count": out.len()}));
    Ok(json_response(200, &Value::Array(out)))
}

/// 404 both for an unknown host and for one the caller may not see.
pub async fn visible_inventory_host(s: &S, caller: &Caller, host_id: &str) -> Res<Value> {
    let allowed = clients::visible_host_ids(s, caller).await?;
    if let Some(a) = &allowed {
        if !a.contains(host_id) {
            return http(404, "host not found");
        }
    }
    match clients::inventory_host(s, host_id).await? {
        Some(v) => Ok(v),
        None => http(404, "host not found"),
    }
}

async fn get_host(c: &Ctx, host_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let limit = query_int(c, "limit", 1000, Some(1), Some(5000), &mut errs);
    let offset = query_int(c, "offset", 0, Some(0), None, &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let inv = visible_inventory_host(&c.s, &caller, host_id).await?;
    let row = sqlx::query("SELECT * FROM posture_hosts WHERE host_id=$1").bind(host_id).fetch_optional(&c.s.db).await.db()?.map(|r| db::row_map(&r));
    let mut out = host_out(&inv, row.as_ref(), c.s.cfg.posture_stale_hours);
    out.insert("status".into(), json!(stale_status(row.as_ref(), c)));
    let mut full = inv.as_object().cloned().unwrap_or_default();
    if let Some(Value::Object(f)) = clients::inventory_host_full(&c.s, host_id).await? {
        for (k, v) in f {
            full.insert(k, v);
        }
    }
    let fullv = Value::Object(full.clone());
    let enr = enrich(&c.s, std::slice::from_ref(&fullv)).await?;
    let key = py_str(fullv.get("id").unwrap_or(&Value::Null));
    for (k, v) in enr.get(&key).cloned().unwrap_or_default() {
        out.insert(k, v);
    }
    let mut ips: Vec<Value> = vec![];
    let mut cand = vec![full.get("ip").cloned().unwrap_or(Value::Null)];
    if let Some(Value::Array(a)) = full.get("ips") {
        if !a.is_empty() {
            cand.extend(a.iter().cloned());
        }
    }
    for x in cand {
        if truthy(&x) && !ips.contains(&x) {
            ips.push(x);
        }
    }
    if ips.len() > 1 {
        out.insert("ips".into(), Value::Array(ips));
    }
    let pend = sqlx::query("SELECT * FROM posture_pending_updates WHERE host_id=$1 ORDER BY security DESC, name")
        .bind(host_id)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    out.insert(
        "packages_pending".into(),
        Value::Array(
            db::rows(&pend)
                .iter()
                .map(|p| json!({"name": db::s(p, "name"), "current": db::s(p, "current"), "available": db::s(p, "available"), "security": db::b(p, "security"), "arch": db::s(p, "arch"), "source": db::s(p, "source")}))
                .collect(),
        ),
    );
    let inst = sqlx::query("SELECT * FROM posture_installed_packages WHERE host_id=$1 ORDER BY name, arch LIMIT $2 OFFSET $3")
        .bind(host_id)
        .bind(limit as i64)
        .bind(offset as i64)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    out.insert(
        "packages_installed_list".into(),
        Value::Array(db::rows(&inst).iter().map(|p| json!({"name": db::s(p, "name"), "version": db::s(p, "version"), "arch": db::s(p, "arch")})).collect()),
    );
    out.insert("packages_installed_limit".into(), json!(limit as i64));
    out.insert("packages_installed_offset".into(), json!(offset as i64));
    Ok(json_response(200, &Value::Object(out)))
}

async fn patch_history(c: &Ctx, host_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    visible_inventory_host(&c.s, &caller, host_id).await?;
    let rs = sqlx::query(
        "SELECT rh.data, rh.changed, rh.finished_at, rh.started_at, rh.status AS host_status, r.id, r.name, r.status, r.created_at, r.plan \
         FROM posture_rollout_hosts rh JOIN posture_rollouts r ON r.id = rh.rollout_id WHERE rh.host_id=$1 \
         ORDER BY coalesce(rh.finished_at, rh.started_at, r.created_at) DESC, r.id LIMIT 50",
    )
    .bind(host_id)
    .fetch_all(&c.s.db)
    .await
    .db()?;
    let mut out = vec![];
    for m in db::rows(&rs) {
        let changes = m.get("data").and_then(|d| d.get("changes")).filter(|v| truthy(v)).and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let planned = m
            .get("plan")
            .and_then(|p| p.get("hosts"))
            .and_then(|h| h.as_array())
            .and_then(|a| a.iter().find(|h| h.get("host_id").and_then(|x| x.as_str()) == Some(host_id)).cloned());
        let packages = if db::b(&m, "changed") || !changes.is_empty() {
            changes.len()
        } else {
            planned.as_ref().and_then(|p| p.get("packages")).and_then(|p| p.as_array()).map(|a| a.len()).unwrap_or(0)
        };
        let at = ["finished_at", "started_at", "created_at"].iter().filter_map(|k| m.get(*k)).find(|v| !v.is_null()).cloned().unwrap_or(Value::Null);
        out.push(json!({"rollout_id": db::s(&m, "id"), "name": db::s(&m, "name"), "status": db::s(&m, "status"), "at": at, "packages": packages, "host_status": db::s(&m, "host_status")}));
    }
    Ok(json_response(200, &Value::Array(out)))
}

fn collectable(inv: &Value) -> Option<&'static str> {
    if clients::os_family(inv.get("os_type").and_then(|v| v.as_str())) != "linux" {
        return Some("Windows facts collection is not available yet");
    }
    if matches!(inv.get("enabled"), Some(Value::Bool(false))) {
        return Some("host is disabled in inventory");
    }
    None
}

async fn collect_host(c: &Ctx, host_id: &str) -> Res<Response> {
    let caller = deps::admin(c)?;
    let inv = visible_inventory_host(&c.s, &caller, host_id).await?;
    if let Some(reason) = collectable(&inv) {
        return http(400, reason);
    }
    let runs = collector::request_collection(&c.s, std::slice::from_ref(&inv), &caller.user_id, None).await?;
    if runs.is_empty() {
        return http(502, "automation-service returned no run");
    }
    let rid = runs[0].get("run_id").cloned().ok_or(Fail::Unhandled)?;
    let st = runs[0].get("status").cloned().unwrap_or(Value::Null);
    c.set_details(json!({"job_run_id": rid, "job_status": st}));
    Ok(json_response(202, &json!({"job_run_id": rid, "status": st})))
}

async fn collect_all(c: &Ctx) -> Res<Response> {
    let caller = deps::admin(c)?;
    let hosts = clients::visible_hosts(&c.s, &caller).await?;
    let mut targets = vec![];
    let mut skipped = vec![];
    for h in hosts {
        match collectable(&h) {
            Some(r) => skipped.push(json!({"host_id": h.get("id").cloned().ok_or(Fail::Unhandled)?, "reason": r})),
            None => targets.push(h),
        }
    }
    let mut runs: Vec<Value> = vec![];
    for chunk in targets.chunks(500) {
        runs.extend(collector::request_collection(&c.s, chunk, &caller.user_id, None).await?);
    }
    let mut ids = vec![];
    for r in &runs {
        ids.push(r.get("run_id").cloned().ok_or(Fail::Unhandled)?);
    }
    c.set_details(json!({"hosts": targets.len(), "skipped": skipped.len(), "job_run_ids": ids.iter().take(200).collect::<Vec<_>>()}));
    Ok(json_response(202, &json!({"job_run_ids": ids, "skipped": skipped})))
}

async fn summary(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let hosts = clients::visible_hosts(&c.s, &caller).await?;
    let ids: Vec<String> = hosts.iter().map(|h| py_str(h.get("id").unwrap_or(&Value::Null))).collect();
    let rows = host_rows(&c.s, &ids).await?;
    let now = now_utc();
    let (mut reporting, mut reboot, mut security) = (0i64, 0i64, 0i64);
    for id in &ids {
        let r = rows.get(id);
        if host_status(r, c.s.cfg.posture_stale_hours, now) == "ok" {
            reporting += 1;
        }
        if let Some(r) = r {
            if !matches!(r.get("collected_at"), Some(Value::Null) | None) {
                if db::b(r, "reboot_required") {
                    reboot += 1;
                }
                security += db::i(r, "security_updates");
            }
        }
    }
    let active = sqlx::query("SELECT version, generated_at FROM posture_feed_snapshots WHERE active IS true LIMIT 1").fetch_optional(&c.s.db).await.db()?;
    let (mut version, mut age) = (Value::Null, Value::Null);
    if let Some(a) = active {
        version = json!(a.get::<String, _>("version"));
        if let Some(g) = a.get::<Option<DateTime<Utc>>, _>("generated_at") {
            age = json!(std::cmp::max(0, (now - g).num_days()));
        }
    }
    let scoped = !caller.sees_all_hosts();
    let (open, kev): (i64, i64) = if scoped {
        let mut hs = ids.clone();
        if hs.is_empty() {
            hs.push(String::new());
        }
        (
            sqlx::query_scalar("SELECT count(*) FROM posture_findings WHERE status='open' AND host_id = ANY($1)").bind(&hs).fetch_one(&c.s.db).await.db()?,
            sqlx::query_scalar("SELECT count(*) FROM posture_findings WHERE status='open' AND host_id = ANY($1) AND kev IS true").bind(&hs).fetch_one(&c.s.db).await.db()?,
        )
    } else {
        (
            sqlx::query_scalar("SELECT count(*) FROM posture_findings WHERE status='open'").fetch_one(&c.s.db).await.db()?,
            sqlx::query_scalar("SELECT count(*) FROM posture_findings WHERE status='open' AND kev IS true").fetch_one(&c.s.db).await.db()?,
        )
    };
    let snaps: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_feed_snapshots").fetch_one(&c.s.db).await.db()?;
    Ok(json_response(
        200,
        &json!({"hosts_total": hosts.len(), "hosts_reporting": reporting, "reboot_required": reboot, "security_updates": security,
            "active_feed_version": version, "feed_age_days": age, "feed_snapshots": snaps, "findings_open": open, "kev_open": kev}),
    ))
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], _raw: &[u8]) -> Option<Res<Response>> {
    let p = "/api/v1/posture";
    Some(match (m, t.strip_prefix(p).unwrap_or("")) {
        ("GET", "/hosts") => list_hosts(c).await,
        ("GET", "/hosts/{host_id}") => get_host(c, &cap[0]).await,
        ("GET", "/hosts/{host_id}/patch-history") => patch_history(c, &cap[0]).await,
        ("POST", "/hosts/{host_id}/collect") => collect_host(c, &cap[0]).await,
        ("POST", "/collect") => collect_all(c).await,
        ("GET", "/summary") => summary(c).await,
        _ => return None,
    })
}
