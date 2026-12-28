//! Findings API (app/api/findings.py): findings, unmatched queue, scanners, native run, result
//! import; plus GET /api/v1/internal/plugins (app/main.py).
//!
//! KNOWN-DIFF: POST scans/import reads at most 32 MiB of body (main.rs); Python streams up to
//! POSTURE_SCAN_MAX_BYTES. A larger file is a 413 "Request body too large" here.

use crate::db::{row_map, Dbx};
use crate::deps::{self, Caller};
use crate::fapi::{check_bool, check_str, http, json_response, Fail, Fields, Res, VErr};
use crate::risk::SEVERITIES;
use crate::scanning::{self, multipart};
use crate::state::iso;
use crate::Ctx;
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeSet, HashMap, HashSet};

const STATUSES: [&str; 3] = ["open", "fixed", "accepted"];

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn ts(m: &Map<String, Value>, k: &str) -> Value {
    m.get(k).cloned().unwrap_or(Value::Null)
}

/// `finding_out` from a `row_map` of posture_findings.
fn finding_out(f: &Map<String, Value>, hostname: &str) -> Value {
    let sev = crate::db::s(f, "severity");
    let sev = if SEVERITIES.contains(&sev.as_str()) { sev } else { "unknown".into() };
    let sources = match f.get("sources") {
        Some(Value::Array(a)) => Value::Array(a.clone()),
        _ => json!([]),
    };
    json!({
        "id": ts(f, "id"), "host_id": ts(f, "host_id"), "hostname": hostname, "cve_id": ts(f, "cve_id"),
        "package": ts(f, "package"), "installed_version": ts(f, "installed_version"),
        "fixed_version": ts(f, "fixed_version"), "severity": sev,
        "cvss": ts(f, "cvss"), "epss": ts(f, "epss"), "epss_percentile": ts(f, "epss_percentile"),
        "kev": crate::db::b(f, "kev"), "risk_score": crate::db::i(f, "risk_score"), "sources": sources,
        "first_seen": ts(f, "first_seen"), "last_seen": ts(f, "last_seen"), "status": ts(f, "status"),
        "summary": ts(f, "summary"),
    })
}

/// `_scope`: (allowed host ids or None = all, host id -> display name).
async fn scope(c: &Ctx, caller: &Caller) -> Res<(Option<BTreeSet<String>>, Vec<(String, String)>)> {
    let hosts = crate::clients::visible_hosts(&c.s, caller).await?;
    let mut names: Vec<(String, String)> = vec![];
    for h in &hosts {
        let id = h.get("id").map(crate::pyval::py_str).unwrap_or_default();
        let n = h.get("name").filter(|v| crate::pyval::truthy(v)).map(crate::pyval::py_str).unwrap_or_default();
        match names.iter_mut().find(|(k, _)| *k == id) {
            Some(e) => e.1 = n,
            None => names.push((id, n)),
        }
    }
    let allowed = crate::clients::visible_host_ids(&c.s, caller).await?;
    Ok((allowed, names))
}

fn query_errs(c: &Ctx) -> (Vec<VErr>, Option<bool>, Option<String>, String, i128, i128) {
    let mut errs = vec![];
    let mut kev = None;
    if let Some(v) = c.query_last("kev") {
        match check_bool(&json!(v), vec![json!("query"), json!("kev")]) {
            Ok(b) => kev = Some(b),
            Err(e) => errs.push(e),
        }
    }
    let mut q = None;
    if let Some(v) = c.query_last("q") {
        match check_str(&json!(v), vec![json!("query"), json!("q")], None, Some(200)) {
            Ok(s) => q = Some(s),
            Err(e) => errs.push(e),
        }
    }
    let mut sort = "risk".to_string();
    if let Some(v) = c.query_last("sort") {
        if v == "risk" || v == "last_seen" {
            sort = v;
        } else {
            errs.push(crate::bodyv::pattern_err(vec![json!("query"), json!("sort")], "^(risk|last_seen)$", &json!(v)));
        }
    }
    let limit = crate::hosts::query_int(c, "limit", 50, Some(1), Some(500), &mut errs);
    let offset = crate::hosts::query_int(c, "offset", 0, Some(0), None, &mut errs);
    (errs, kev, q, sort, limit, offset)
}

/// Placeholders binder: we build SQL with numbered params and bind everything as text arrays/strings.
enum P {
    S(String),
    A(Vec<String>),
    B(bool),
}

fn bind_all<'q>(mut q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>, ps: &'q [P]) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for p in ps {
        q = match p {
            P::S(s) => q.bind(s),
            P::A(a) => q.bind(a),
            P::B(b) => q.bind(*b),
        };
    }
    q
}

async fn fill_hostnames(c: &Ctx, names: &mut Vec<(String, String)>, host_ids: &HashSet<String>) -> Res<()> {
    let missing: Vec<String> = host_ids
        .iter()
        .filter(|h| names.iter().find(|(k, _)| k == *h).map(|(_, n)| n.is_empty()).unwrap_or(true))
        .cloned()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query("SELECT host_id, hostname FROM posture_hosts WHERE host_id = ANY($1)").bind(&missing).fetch_all(&c.s.db).await.db()?;
    for r in rows {
        let hid: String = r.try_get("host_id").unwrap_or_default();
        let hn: Option<String> = r.try_get("hostname").ok().flatten();
        let cur = names.iter().find(|(k, _)| *k == hid).map(|(_, n)| n.clone()).unwrap_or_default();
        let v = hn.filter(|x| !x.is_empty()).unwrap_or(cur);
        match names.iter_mut().find(|(k, _)| *k == hid) {
            Some(e) => e.1 = v,
            None => names.push((hid, v)),
        }
    }
    Ok(())
}

fn name_of(names: &[(String, String)], h: &str) -> String {
    names.iter().find(|(k, _)| k == h).map(|(_, n)| n.clone()).unwrap_or_default()
}

async fn list_findings(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let (errs, kev, q, sort, limit, offset) = query_errs(c);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let host_id = c.query_last("host_id");
    let severity = c.query_last("severity");
    let status = c.query_last("status");
    if let Some(s) = &severity {
        if !SEVERITIES.contains(&s.as_str()) {
            return http(400, format!("severity must be one of {}", SEVERITIES.join(", ")));
        }
    }
    if let Some(s) = &status {
        if !STATUSES.contains(&s.as_str()) {
            return http(400, format!("status must be one of {}", STATUSES.join(", ")));
        }
    }
    let (allowed, mut names) = scope(c, &caller).await?;
    let mut conds: Vec<String> = vec![];
    let mut ps: Vec<P> = vec![];
    if let Some(a) = &allowed {
        if a.is_empty() {
            c.set_details(json!({"count": 0}));
            return Ok(json_response(200, &json!({"items": [], "total": 0})));
        }
        ps.push(P::A(a.iter().cloned().collect()));
        conds.push(format!("host_id = ANY(${})", ps.len()));
    }
    if let Some(h) = host_id.as_deref().filter(|h| !h.is_empty()) {
        if allowed.as_ref().is_some_and(|a| !a.contains(h)) {
            return Ok(json_response(200, &json!({"items": [], "total": 0})));
        }
        ps.push(P::S(h.to_string()));
        conds.push(format!("host_id = ${}", ps.len()));
    }
    if let Some(s) = severity.filter(|s| !s.is_empty()) {
        ps.push(P::S(s));
        conds.push(format!("severity = ${}", ps.len()));
    }
    if let Some(k) = kev {
        conds.push(if k { "kev IS true".into() } else { "kev IS false".into() });
    }
    if let Some(s) = status.filter(|s| !s.is_empty()) {
        ps.push(P::S(s));
        conds.push(format!("status = ${}", ps.len()));
    }
    if let Some(qq) = q.as_deref() {
        let st = crate::pyval::py_strip(qq);
        if !st.is_empty() {
            let low = st.to_lowercase();
            ps.push(P::S(format!("%{low}%")));
            let n = ps.len();
            let mut ors = vec![format!("lower(cve_id) LIKE ${n}"), format!("lower(package) LIKE ${n}")];
            let hits: Vec<String> = names.iter().filter(|(_, nm)| nm.to_lowercase().contains(&low)).map(|(h, _)| h.clone()).collect();
            if !hits.is_empty() {
                ps.push(P::A(hits));
                ors.push(format!("host_id = ANY(${})", ps.len()));
            }
            conds.push(format!("({})", ors.join(" OR ")));
        }
    }
    let wh = if conds.is_empty() { "true".to_string() } else { conds.join(" AND ") };
    let total: i64 = {
        let sql = format!("SELECT count(*) FROM posture_findings WHERE {wh}");
        let r = bind_all(sqlx::query(&sql), &ps).fetch_one(&c.s.db).await.db()?;
        r.try_get(0).unwrap_or(0)
    };
    let order = if sort == "risk" { "risk_score DESC, last_seen DESC, id" } else { "last_seen DESC, id" };
    let sql = format!("SELECT * FROM posture_findings WHERE {wh} ORDER BY {order} LIMIT {limit} OFFSET {offset}");
    let rows: Vec<Map<String, Value>> = bind_all(sqlx::query(&sql), &ps).fetch_all(&c.s.db).await.db()?.iter().map(row_map).collect();
    let hids: HashSet<String> = rows.iter().map(|r| crate::db::s(r, "host_id")).collect();
    fill_hostnames(c, &mut names, &hids).await?;
    c.set_details(json!({"count": rows.len(), "total": total}));
    let items: Vec<Value> = rows.iter().map(|r| finding_out(r, &name_of(&names, &crate::db::s(r, "host_id")))).collect();
    Ok(json_response(200, &json!({"items": items, "total": total})))
}

async fn summary(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let (allowed, _) = scope(c, &caller).await?;
    let stale_after = c.s.cfg.posture_feed_stale_days;
    let gen: Option<Option<DateTime<Utc>>> = sqlx::query_scalar("SELECT generated_at FROM posture_feed_snapshots WHERE active IS true LIMIT 1")
        .fetch_optional(&c.s.db)
        .await
        .db()?;
    let age = gen.and_then(|g| crate::risk::feed_age_days(g, crate::state::now_utc()));
    let mut by = Map::new();
    for s in SEVERITIES {
        by.insert(s.to_string(), json!(0));
    }
    let mut out = json!({"open_total": 0, "by_severity": by, "kev_open": 0, "hosts_affected": 0,
        "feed_stale": crate::risk::feed_stale(age, stale_after), "feed_age_days": age, "stale_after_days": stale_after});
    if allowed.as_ref().is_some_and(|a| a.is_empty()) {
        return Ok(json_response(200, &out));
    }
    let mut ps: Vec<P> = vec![];
    let mut wh = "status = 'open'".to_string();
    if let Some(a) = &allowed {
        ps.push(P::A(a.iter().cloned().collect()));
        wh.push_str(" AND host_id = ANY($1)");
    }
    let sql = format!("SELECT severity, count(*) AS n FROM posture_findings WHERE {wh} GROUP BY severity");
    let rows = bind_all(sqlx::query(&sql), &ps).fetch_all(&c.s.db).await.db()?;
    let mut total = 0i64;
    for r in rows {
        let sev: Option<String> = r.try_get("severity").ok().flatten();
        let n: i64 = r.try_get("n").unwrap_or(0);
        let key = sev.filter(|s| SEVERITIES.contains(&s.as_str())).unwrap_or_else(|| "unknown".into());
        let cur = out["by_severity"][&key].as_i64().unwrap_or(0);
        out["by_severity"][&key] = json!(cur + n);
        total += n;
    }
    out["open_total"] = json!(total);
    let sql = format!("SELECT count(*) FROM posture_findings WHERE {wh} AND kev IS true");
    let kev: i64 = bind_all(sqlx::query(&sql), &ps).fetch_one(&c.s.db).await.db()?.try_get(0).unwrap_or(0);
    out["kev_open"] = json!(kev);
    let sql = format!("SELECT count(DISTINCT host_id) FROM posture_findings WHERE {wh}");
    let hosts: i64 = bind_all(sqlx::query(&sql), &ps).fetch_one(&c.s.db).await.db()?.try_get(0).unwrap_or(0);
    out["hosts_affected"] = json!(hosts);
    Ok(json_response(200, &out))
}

async fn visible_finding(c: &Ctx, caller: &Caller, finding_id: &str) -> Res<Map<String, Value>> {
    let f = sqlx::query("SELECT * FROM posture_findings WHERE id=$1").bind(finding_id).fetch_optional(&c.s.db).await.db()?.map(|r| row_map(&r));
    let Some(f) = f else { return http(404, "finding not found") };
    let allowed = crate::clients::visible_host_ids(&c.s, caller).await?;
    if allowed.is_some_and(|a| !a.contains(&crate::db::s(&f, "host_id"))) {
        return http(404, "finding not found");
    }
    Ok(f)
}

async fn one_hostname(c: &Ctx, host_id: &str) -> Res<String> {
    let hn: Option<Option<String>> = sqlx::query_scalar("SELECT hostname FROM posture_hosts WHERE host_id=$1").bind(host_id).fetch_optional(&c.s.db).await.db()?;
    if let Some(Some(h)) = hn.filter(|h| h.as_deref().is_some_and(|x| !x.is_empty())) {
        return Ok(h);
    }
    let inv = crate::clients::inventory_host(&c.s, host_id).await?;
    Ok(inv.and_then(|i| i.get("name").filter(|v| crate::pyval::truthy(v)).map(crate::pyval::py_str)).unwrap_or_default())
}

async fn get_finding(c: &Ctx, finding_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let f = visible_finding(c, &caller, finding_id).await?;
    let mut out = finding_out(&f, &one_hostname(c, &crate::db::s(&f, "host_id")).await?);
    let refs = crate::refs::safe_urls_json(crate::db::arr(&f, "references").iter());
    out["references"] = json!(refs);
    let evs = sqlx::query("SELECT * FROM posture_finding_events WHERE finding_id=$1 ORDER BY at, id LIMIT 500")
        .bind(finding_id)
        .fetch_all(&c.s.db)
        .await
        .db()?;
    let hist: Vec<Value> = evs
        .iter()
        .map(row_map)
        .map(|e| {
            let d = match e.get("details") {
                Some(v) if crate::pyval::truthy(v) => v.clone(),
                _ => json!({}),
            };
            json!({"at": ts(&e, "at"), "event": ts(&e, "event"), "by": ts(&e, "by"), "details": d})
        })
        .collect();
    out["history"] = json!(hist);
    out["status_reason"] = ts(&f, "status_reason");
    out["fixed_at"] = ts(&f, "fixed_at");
    Ok(json_response(200, &out))
}

async fn set_status(c: &Ctx, finding_id: &str, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let obj = crate::bodyv::model_obj(b)?;
    let mut fl = Fields::new(&obj);
    let rx = regex::Regex::new("^(open|accepted)$").expect("rx");
    use crate::bodyv::FieldsExt;
    let st = fl.req_str_pat("status", "^(open|accepted)$", &rx, None, None);
    let reason = fl.def_str("reason", "", Some(1000));
    if !fl.errs.is_empty() {
        return Err(Fail::Validation(fl.errs));
    }
    let (st, reason) = (st.unwrap_or_default(), reason.unwrap_or_default());
    let f = visible_finding(c, &caller, finding_id).await?;
    let reason = crate::pyval::py_strip(&reason).to_string();
    if st == "accepted" && reason.is_empty() {
        return http(400, "a reason is required to accept a finding's risk");
    }
    let previous = ts(&f, "status");
    let details = json!({"from": previous, "to": st, "cve_id": ts(&f, "cve_id"), "host_id": ts(&f, "host_id")});
    c.set_details(details.clone());
    let t = scanning::now();
    let mut tx = c.s.db.begin().await.db()?;
    let reason_db = if reason.is_empty() { None } else { Some(reason.clone()) };
    let changed = previous != json!(st) || ts(&f, "status_reason") != json!(reason_db) || (st == "open" && !ts(&f, "fixed_at").is_null());
    if changed {
        let sql = if st == "open" {
            "UPDATE posture_findings SET status=$1, status_reason=$2, fixed_at=NULL, updated_at=$3 WHERE id=$4"
        } else {
            "UPDATE posture_findings SET status=$1, status_reason=$2, updated_at=$3 WHERE id=$4"
        };
        sqlx::query(sql).bind(&st).bind(&reason_db).bind(t).bind(finding_id).execute(&mut *tx).await.db()?;
    }
    let by = clip(if caller.username.is_empty() { &caller.user_id } else { &caller.username }, 200);
    scanning::add_events(
        &mut tx,
        &[crate::findings_core::FindingEvent {
            finding_id: finding_id.to_string(),
            at: t,
            event: format!("status:{st}"),
            by,
            details: json!({"from": previous, "reason": clip(&reason, 1000)}),
        }],
    )
    .await?;
    let mut ad = details.as_object().cloned().unwrap_or_default();
    ad.insert("reason".into(), json!(clip(&reason, 500)));
    let a = crate::audit::log_action(&c.s, Some(&caller.user_id), &caller.username, "posture.finding.status", "finding", finding_id, Value::Object(ad), &caller.ip, Some("success"), true).await;
    if a.is_err() {
        drop(tx);
        return http(503, "audit log unavailable; status change refused");
    }
    tx.commit().await.db()?;
    let f = sqlx::query("SELECT * FROM posture_findings WHERE id=$1").bind(finding_id).fetch_one(&c.s.db).await.db()?;
    let f = row_map(&f);
    c.mark_audited();
    let hn = one_hostname(c, &crate::db::s(&f, "host_id")).await?;
    Ok(json_response(200, &finding_out(&f, &hn)))
}

async fn list_unmatched(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let limit = crate::hosts::query_int(c, "limit", 50, Some(1), Some(500), &mut errs);
    let offset = crate::hosts::query_int(c, "offset", 0, Some(0), None, &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    if !caller.sees_all_hosts() {
        return Ok(json_response(200, &json!({"items": [], "total": 0})));
    }
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_unmatched WHERE status='pending'").fetch_one(&c.s.db).await.db()?;
    let rows = sqlx::query(&format!("SELECT * FROM posture_unmatched WHERE status='pending' ORDER BY received_at DESC, id LIMIT {limit} OFFSET {offset}"))
        .fetch_all(&c.s.db)
        .await
        .db()?;
    let items: Vec<Value> = rows
        .iter()
        .map(row_map)
        .map(|u| {
            json!({"id": ts(&u, "id"), "scanner": ts(&u, "scanner"), "reported_host": ts(&u, "reported_host"),
                "reported_ip": ts(&u, "reported_ip"), "cve_count": ts(&u, "cve_count"),
                "received_at": ts(&u, "received_at"), "scan_id": ts(&u, "scan_id")})
        })
        .collect();
    c.set_details(json!({"count": items.len(), "total": total}));
    Ok(json_response(200, &json!({"items": items, "total": total})))
}

async fn assign(c: &Ctx, unmatched_id: &str, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let obj = crate::bodyv::model_obj(b)?;
    let mut fl = Fields::new(&obj);
    let host_id = fl.req_str("host_id", Some(1), Some(36));
    if !fl.errs.is_empty() {
        return Err(Fail::Validation(fl.errs));
    }
    let host_id = host_id.unwrap_or_default();
    let u = sqlx::query("SELECT * FROM posture_unmatched WHERE id=$1").bind(unmatched_id).fetch_optional(&c.s.db).await.db()?.map(|r| row_map(&r));
    let Some(u) = u else { return http(404, "unmatched result not found") };
    if crate::db::s(&u, "status") != "pending" {
        let a = match u.get("assigned_host_id") {
            Some(Value::String(s)) => s.clone(),
            _ => "None".into(),
        };
        return http(409, format!("already assigned to host {a}"));
    }
    if crate::clients::inventory_host(&c.s, &host_id).await?.is_none() {
        return http(404, "host not found");
    }
    let details = json!({"host_id": host_id, "scanner": ts(&u, "scanner"), "reported_host": ts(&u, "reported_host"), "cve_count": ts(&u, "cve_count")});
    c.set_details(details.clone());
    let a = crate::audit::log_action(&c.s, Some(&caller.user_id), &caller.username, "posture.unmatched.assign", "unmatched", unmatched_id, details.clone(), &caller.ip, Some("accepted"), true).await;
    if a.is_err() {
        return http(503, "audit log unavailable; assignment refused");
    }
    let created = scanning::assign_unmatched(&c.s, unmatched_id, &host_id, &caller.user_id, &caller.username).await?;
    let mut d = details.as_object().cloned().unwrap_or_default();
    d.insert("created_findings".into(), json!(created));
    c.set_details(Value::Object(d));
    Ok(json_response(200, &json!({"created_findings": created})))
}

async fn list_scanners(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let disabled = crate::clients::disabled_scanners(&c.s).await;
    let runs = scanning::last_runs(&c.s).await?;
    let mut out = vec![];
    for s in scanning::registry().listing() {
        let (at, st) = runs.get(s.name()).cloned().unwrap_or((Value::Null, Value::Null));
        let kind = if s.kind() == "builtin" || s.kind() == "plugin" { s.kind() } else { "plugin" };
        out.push(json!({"name": s.name(), "kind": kind, "accepts_upload": s.accepts_upload(), "formats": s.formats(),
            "enabled": !disabled.contains(s.name()), "last_run_at": at, "last_status": st}));
    }
    c.set_details(json!({"count": out.len()}));
    Ok(json_response(200, &Value::Array(out)))
}

async fn native_run(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let b = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let wanted_in: Option<Vec<String>> = match b {
        crate::fapi::Body_::Missing => None,
        other => {
            let obj = crate::bodyv::model_obj(other)?;
            match obj.get("host_ids") {
                None | Some(Value::Null) => None,
                Some(_) => {
                    let mut fl = Fields::new(&obj);
                    use crate::bodyv::FieldsExt;
                    let v = fl.list_str("host_ids", false, None, Some(5000));
                    if !fl.errs.is_empty() {
                        return Err(Fail::Validation(fl.errs));
                    }
                    v
                }
            }
        }
    };
    if scanning::registry().get("native").is_none() {
        return http(400, "native scanner is not installed");
    }
    if crate::clients::disabled_scanners(&c.s).await.contains("native") {
        return http(400, "the native scanner is disabled on the Integration page");
    }
    let allowed = crate::clients::visible_host_ids(&c.s, &caller).await?;
    let facts = scanning::hosts_with_facts(&c.s).await?;
    let with_facts: HashSet<&str> = facts.iter().map(String::as_str).collect();
    let wanted: Vec<String> = match wanted_in.filter(|w| !w.is_empty()) {
        Some(w) => {
            let mut seen = HashSet::new();
            w.into_iter().filter(|h| seen.insert(h.clone())).collect()
        }
        None => {
            let mut v = facts.clone();
            v.sort();
            v
        }
    };
    let targets: Vec<String> = wanted.iter().filter(|h| with_facts.contains(h.as_str()) && allowed.as_ref().is_none_or(|a| a.contains(*h))).cloned().collect();
    let tset: HashSet<&String> = targets.iter().collect();
    let skipped: Vec<String> = wanted.iter().filter(|h| !tset.contains(h)).cloned().collect();
    scanning::enqueue_native(&c.s, targets.clone(), Some(&caller.user_id), &caller.username);
    c.set_details(json!({"queued": targets.len(), "skipped": skipped.len(), "host_ids": targets.iter().take(200).collect::<Vec<_>>()}));
    Ok(json_response(202, &json!({"queued": targets.len(), "skipped_no_facts": skipped.iter().take(200).collect::<Vec<_>>()})))
}

async fn import_scan(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let mut form = multipart::read_form(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let mut errs = vec![];
    let file = multipart::file_field(&mut form, "file", &mut errs);
    let scanner = multipart::text_field(&form, "scanner", true, &mut errs);
    let host_id = multipart::text_field(&form, "host_id", false, &mut errs);
    if !errs.is_empty() {
        return Err(Fail::Validation(errs));
    }
    let (Some((filename, data)), Some(Some(scanner)), Some(host_id)) = (file, scanner, host_id) else {
        return Err(Fail::Unhandled);
    };
    let s = &c.s;
    let mut ad = Map::new();
    ad.insert("scanner".into(), json!(clip(&scanner, 64)));
    ad.insert("filename".into(), json!(clip(&filename, 200)));
    if let Some(h) = host_id.as_ref().filter(|h| !h.is_empty()) {
        ad.insert("host_id".into(), json!(clip(h, 36)));
    }
    c.set_details(Value::Object(ad.clone()));
    let reg = scanning::registry();
    let plugin = match reg.get(&scanner) {
        Some(p) if p.accepts_upload() => p,
        _ => return http(400, format!("scanner must be one of: {}", reg.upload_names().join(", "))),
    };
    if crate::clients::disabled_scanners(s).await.contains(scanner.as_str()) {
        return http(400, format!("scanner '{scanner}' is disabled on the Integration page"));
    }
    let host_id = host_id.map(|h| crate::pyval::py_strip(&h).to_string()).filter(|h| !h.is_empty());
    if let Some(h) = &host_id {
        if crate::clients::inventory_host(s, h).await?.is_none() {
            return http(400, format!("host_id {h} is not an inventory host"));
        }
    }
    let work = scanning::new_work_dir(s)?;
    let mut up = work.as_os_str().to_owned();
    up.push(".scan");
    let upload = std::path::PathBuf::from(up);
    let mut scan_id: Option<String> = None;
    let r = async {
        let max = s.cfg.posture_scan_max_bytes;
        let (sha, size) = scanning::save_upload(&data, &upload, max, &format!("file exceeds POSTURE_SCAN_MAX_BYTES ({max} bytes)"))?;
        ad.insert("sha256".into(), json!(sha));
        ad.insert("size".into(), json!(size));
        c.set_details(Value::Object(ad.clone()));
        let sid = scanning::start_scan(s, &scanner, "import", host_id.as_deref(), &filename, &sha, Some(&caller.user_id), &caller.username).await?;
        scan_id = Some(sid.clone());
        ad.insert("scan_id".into(), json!(sid));
        c.set_details(Value::Object(ad.clone()));
        let name = plugin.name();
        let (path, maxr) = (upload.clone(), s.cfg.posture_scan_max_records);
        let parsed = tokio::task::spawn_blocking(move || {
            let p = scanning::registry().get(name).expect("scanner");
            scanning::spool_records(p, &path, maxr)
        })
        .await
        .map_err(|_| Fail::Unhandled)?;
        let _ = std::fs::remove_file(&upload);
        let records = match parsed {
            Ok(r) => r,
            Err(scanning::SpoolErr::Parse(msg)) => {
                ad.insert("reason".into(), json!(clip(&msg, 500)));
                c.set_details(Value::Object(ad.clone()));
                scanning::finish_scan(s, &sid, "failed", Some(&msg), &[]).await?;
                return http(400, msg);
            }
            Err(scanning::SpoolErr::Unhandled(msg)) => {
                scanning::finish_scan(s, &sid, "failed", Some(&msg), &[]).await?;
                return Err(Fail::Unhandled);
            }
        };
        ad.insert("records".into(), json!(records.len()));
        c.set_details(Value::Object(ad.clone()));
        let a = crate::audit::log_action(s, Some(&caller.user_id), &caller.username, "posture.scan.import", "scan", &sid, Value::Object(ad.clone()), &caller.ip, Some("accepted"), true).await;
        if a.is_err() {
            scanning::finish_scan(s, &sid, "failed", Some("audit log unavailable"), &[]).await?;
            return http(503, "audit log unavailable; import refused");
        }
        let actor = if caller.username.is_empty() { caller.user_id.clone() } else { caller.username.clone() };
        let (cr, up_n, un) = scanning::apply_import(s, &sid, &scanner, records, host_id.as_deref(), &actor).await?;
        scanning::finish_scan(s, &sid, "ok", None, &[("findings_created", cr as i64), ("findings_updated", up_n as i64), ("unmatched", un as i64)]).await?;
        ad.insert("findings_created".into(), json!(cr));
        ad.insert("findings_updated".into(), json!(up_n));
        ad.insert("unmatched".into(), json!(un));
        c.set_details(Value::Object(ad.clone()));
        Ok(json_response(201, &json!({"scan_id": sid, "findings_created": cr, "findings_updated": up_n, "unmatched": un})))
    }
    .await;
    if let (Err(Fail::Unhandled), Some(_sid)) = (&r, &scan_id) {
        // Python: finish_scan(failed, "Type: msg") then re-raise (500); the DB failure text is not portable.
    }
    let _ = std::fs::remove_file(&upload);
    crate::feedbundle::remove_tree(&work);
    r
}

async fn internal_plugins(c: &Ctx) -> Res<Response> {
    deps::service_token(c)?;
    Ok(json_response(200, &json!({"plugins": scanning::registry().describe()})))
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    if (m, t) == ("GET", "/api/v1/internal/plugins") {
        return Some(internal_plugins(c).await);
    }
    Some(match (m, t.strip_prefix("/api/v1/posture").unwrap_or("")) {
        ("GET", "/findings") => list_findings(c).await,
        ("GET", "/findings/summary") => summary(c).await,
        ("GET", "/findings/{finding_id}") => get_finding(c, &cap[0]).await,
        ("POST", "/findings/{finding_id}/status") => set_status(c, &cap[0], raw).await,
        ("GET", "/unmatched") => list_unmatched(c).await,
        ("POST", "/unmatched/{unmatched_id}/assign") => assign(c, &cap[0], raw).await,
        ("GET", "/scanners") => list_scanners(c).await,
        ("POST", "/scanners/native/run") => native_run(c, raw).await,
        ("POST", "/scans/import") => import_scan(c, raw).await,
        _ => return None,
    })
}

#[allow(dead_code)]
fn _unused(_: HashMap<(), ()>, _: &dyn Fn() -> String) {
    let _ = iso;
}
