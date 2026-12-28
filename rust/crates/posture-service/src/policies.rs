//! M5 API (app/api/policies.py): server policies, versions, assignments, compliance,
//! check/apply/fix, approvals.
//!
//! Reads: any caller the gateway let through; host rows narrowed to the hosts the caller may
//! see. Writes: admin only, on the REAL role; anything that covers more than one host needs a
//! non-kiosk admin. Every create, edit, assignment, check, apply, fix and decision writes a
//! critical audit row first, so an unrecordable change is refused.

#[path = "pol_difflib.rs"]
mod pol_difflib;

use crate::bodyv::{model_obj, FieldsExt};
use crate::clients;
use crate::db::{self, Dbx, Val};
use crate::deps::{self, Caller};
use crate::fapi::{check_bounds, check_int, check_str_len, http, json_response, Fail, Fields, Res, VErr};
use crate::hosts::{query_int, visible_inventory_host};
use crate::patchutil::audit_critical;
use crate::policy_engine::{self as engine, pol_db, Cover, Row, NOT_REQUIRED};
use crate::policy_pure as pure;
use crate::pystr::clip;
use crate::pyval::{py_str, py_strip, truthy};
use crate::serverpolicy as sp;
use crate::Ctx;
use axum::response::Response;
use pol_db::{all, now, one, strs};
use regex::Regex;
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use std::collections::BTreeSet;
use std::sync::OnceLock;

const DRIFT_ACTIONS: [&str; 2] = ["report", "auto_fix"];

fn st(m: &Row, k: &str) -> String {
    db::s(m, k)
}

fn tsv(m: &Row, k: &str) -> Value {
    m.get(k).cloned().unwrap_or(Value::Null)
}

fn content(raw: &Value) -> Res<Value> {
    match sp::normalize(raw) {
        Ok(c) => Ok(c),
        Err(sp::NormError::Policy(e)) => http(400, format!("policy: {}", e.0)),
        Err(sp::NormError::Crash(_)) => Err(Fail::Unhandled),
    }
}

async fn policy(conn: &mut PgConnection, id: &str) -> Res<Row> {
    match engine::get_policy(conn, id).await? {
        Some(p) => Ok(p),
        None => http(404, "policy not found"),
    }
}

async fn current(conn: &mut PgConnection, p: &Row) -> Res<Row> {
    match engine::version_row(conn, &st(p, "id"), db::i(p, "current_version")).await? {
        Some(v) => Ok(v),
        None => http(500, "the policy has no current version"),
    }
}

fn diff(expected: &str, actual: &str, name: &str) -> String {
    if !expected.contains('\n') && !actual.contains('\n') {
        return String::new();
    }
    let a = pol_difflib::splitlines_keepends(actual);
    let b = pol_difflib::splitlines_keepends(expected);
    clip(&pol_difflib::unified_diff(&a, &b, &format!("{name} (on the host)"), &format!("{name} (policy)")), 20000)
}

fn or_str(v: Option<&Value>) -> String {
    match v {
        Some(x) if truthy(x) => py_str(x),
        _ => String::new(),
    }
}

fn item_out(i: &Value) -> Value {
    let mut m = i.as_object().cloned().unwrap_or_default();
    let d = diff(&or_str(i.get("expected")), &or_str(i.get("actual")), &or_str(i.get("key")));
    m.insert("diff".into(), json!(d));
    Value::Object(m)
}

fn counts(rows: &[Row], covered: &BTreeSet<String>) -> Value {
    let mut out = [("compliant", 0i64), ("drift", 0), ("error", 0), ("unknown", 0)];
    let mut seen = BTreeSet::new();
    for r in rows {
        let hid = st(r, "host_id");
        if covered.contains(&hid) {
            let s = st(r, "status");
            let k = if out.iter().any(|(n, _)| *n == s) { s } else { "unknown".into() };
            for e in out.iter_mut() {
                if e.0 == k {
                    e.1 += 1;
                }
            }
            seen.insert(hid);
        }
    }
    out[3].1 += covered.difference(&seen).count() as i64;
    let mut m = Map::new();
    for (k, v) in out {
        m.insert(k.into(), json!(v));
    }
    Value::Object(m)
}

fn policy_out(p: &Row, v: &Row, assignments: &[Row], cnt: Option<Value>, pending: i64) -> Map<String, Value> {
    let c = v.get("content").cloned().unwrap_or(Value::Null);
    let mut m = Map::new();
    m.insert("id".into(), tsv(p, "id"));
    m.insert("name".into(), tsv(p, "name"));
    m.insert("description".into(), tsv(p, "description"));
    m.insert("drift_action".into(), tsv(p, "drift_action"));
    m.insert("current_version".into(), tsv(p, "current_version"));
    m.insert("content_hash".into(), tsv(v, "content_hash"));
    m.insert("sections".into(), json!(sp::managed_sections(&c)));
    m.insert("created_by_name".into(), tsv(p, "created_by_name"));
    m.insert("updated_at".into(), tsv(p, "updated_at"));
    m.insert("group_ids".into(), Value::Array(assignments.iter().map(|a| tsv(a, "group_id")).collect()));
    m.insert(
        "assignments".into(),
        Value::Array(
            assignments
                .iter()
                .map(|a| json!({"id": tsv(a, "id"), "group_id": tsv(a, "group_id"), "created_by_name": tsv(a, "created_by_name"), "created_at": tsv(a, "created_at")}))
                .collect(),
        ),
    );
    m.insert("counts".into(), cnt.filter(truthy).unwrap_or(json!({})));
    m.insert("pending_requests".into(), json!(pending));
    m
}

async fn assignments(conn: &mut PgConnection, pid: &str) -> Res<Vec<Row>> {
    all(conn, "SELECT * FROM posture_policy_assignments WHERE policy_id=$1 ORDER BY created_at", &[pid]).await
}

/// (covered host ids the caller may see, inventory by id).
async fn covered_visible(c: &Ctx, conn: &mut PgConnection, caller: &Caller, pid: &str) -> Res<(BTreeSet<String>, Map<String, Value>)> {
    let mut covered = engine::coverage(&c.s, conn, Some(&[pid.to_string()])).await?.remove(pid).unwrap_or_default();
    if let Some(allowed) = clients::visible_host_ids(&c.s, caller).await? {
        covered = covered.intersection(&allowed).cloned().collect();
    }
    let mut inv = Map::new();
    if !covered.is_empty() {
        for h in clients::inventory_hosts(&c.s).await? {
            inv.insert(py_str(h.get("id").unwrap_or(&Value::Null)), h);
        }
    }
    Ok((covered, inv))
}

fn validation(errs: Vec<VErr>) -> Res<()> {
    if errs.is_empty() {
        Ok(())
    } else {
        Err(Fail::Validation(errs))
    }
}

async fn audit(c: &Ctx, caller: &Caller, action: &str, rid: &str, details: Value) -> Res<()> {
    audit_critical(c, caller, action, "server_policy", rid, details).await
}

async fn conn(c: &Ctx) -> Res<sqlx::pool::PoolConnection<sqlx::Postgres>> {
    c.s.db.acquire().await.db()
}

// ── schema, validation ───────────────────────────────────────────────────────

async fn policy_schema(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let mut sshd = Map::new();
    for (k, spec) in sp::SSHD_KEYS.iter() {
        let v = match spec {
            sp::SshdSpec::Enum(vals) => json!({"kind": "enum", "values": vals}),
            sp::SshdSpec::Int(lo, hi) => json!({"kind": "int", "min": lo, "max": hi}),
            sp::SshdSpec::Names => json!({"kind": "names"}),
            sp::SshdSpec::Algos => json!({"kind": "algos"}),
        };
        sshd.insert(k.to_string(), v);
    }
    let mut password = Map::new();
    for (part, keys) in sp::PASSWORD_FILES.iter() {
        let mut m = Map::new();
        for (k, lo, hi) in keys.iter() {
            m.insert(k.to_string(), json!({"min": lo, "max": hi}));
        }
        password.insert(part.to_string(), Value::Object(m));
    }
    let cfg = &c.s.cfg;
    Ok(json_response(
        200,
        &json!({
            "sections": sp::SECTIONS, "sshd": sshd, "password": password,
            "file_roots": ["/etc", "/opt", "/srv", "/var/lib/<app>"], "sudoers_path": sp::SUDOERS_PATH,
            "sshd_dropin": sp::SSHD_DROPIN, "drift_actions": DRIFT_ACTIONS,
            "nightly": {"time": cfg.posture_policy_check_time, "timezone": cfg.posture_policy_check_timezone,
                        "stagger_seconds": cfg.posture_policy_check_stagger_seconds}
        }),
    ))
}

async fn validate_policy(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    deps::admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let cont = f.req_dict("content");
    validation(f.errs)?;
    let cc = content(&Value::Object(cont.unwrap_or_default()))?;
    Ok(json_response(200, &json!({"content": cc, "content_hash": sp::content_hash(&cc), "sections": sp::managed_sections(&cc)})))
}

// ── policies ─────────────────────────────────────────────────────────────────

struct PolicyIn {
    name: String,
    description: String,
    drift_action: String,
    content: Value,
    note: String,
    expect_version: i64,
}

fn drift_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new("^(report|auto_fix)$").unwrap())
}

fn policy_in(o: &Map<String, Value>, edit: bool) -> Res<PolicyIn> {
    let mut f = Fields::new(o);
    let name = f.req_str("name", Some(1), Some(200));
    let description = f.def_str("description", "", Some(2000));
    let drift = f.def_str_pat("drift_action", "report", "^(report|auto_fix)$", drift_rx(), None);
    let cont = f.req_dict("content");
    let note = f.def_str("note", "", Some(1000));
    let mut ev = Some(1i128);
    if edit {
        ev = match o.get("expect_version") {
            None => {
                f.missing("expect_version");
                None
            }
            Some(v) => {
                let r = check_int(v, crate::fapi::body_loc("expect_version"))
                    .and_then(|n| check_bounds(n, Some(1), None, crate::fapi::body_loc("expect_version"), v.clone()).map(|_| n));
                f.take(r)
            }
        };
    }
    validation(f.errs)?;
    Ok(PolicyIn {
        name: name.unwrap_or_default(),
        description: description.unwrap_or_default(),
        drift_action: drift.unwrap_or_default(),
        content: Value::Object(cont.unwrap_or_default()),
        note: note.unwrap_or_default(),
        expect_version: ev.unwrap_or(1).clamp(i64::MIN as i128, i64::MAX as i128) as i64,
    })
}

async fn pending_count(conn: &mut PgConnection, pid: &str) -> Res<i64> {
    sqlx::query_scalar("SELECT count(*) FROM posture_policy_requests WHERE policy_id=$1 AND status='pending_approval'")
        .bind(pid)
        .fetch_one(conn)
        .await
        .db()
}

async fn list_policies(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut cn = conn(c).await?;
    let policies = all(&mut cn, "SELECT * FROM posture_policies ORDER BY name", &[]).await?;
    let ids: Vec<String> = policies.iter().map(|p| st(p, "id")).collect();
    let cover: Cover = if policies.is_empty() { Cover::new() } else { engine::coverage(&c.s, &mut cn, Some(&ids)).await? };
    let allowed = clients::visible_host_ids(&c.s, &caller).await?;
    let mut out = vec![];
    for p in &policies {
        let pid = st(p, "id");
        let v = current(&mut cn, p).await?;
        let mut covered = cover.get(&pid).cloned().unwrap_or_default();
        if let Some(a) = &allowed {
            covered = covered.intersection(a).cloned().collect();
        }
        let rows = all(&mut cn, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1", &[&pid]).await?;
        let pending = pending_count(&mut cn, &pid).await?;
        let asg = assignments(&mut cn, &pid).await?;
        out.push(Value::Object(policy_out(p, &v, &asg, Some(counts(&rows, &covered)), pending)));
    }
    Ok(json_response(200, &json!({"items": out})))
}

async fn create_policy(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let pl = policy_in(&o, false)?;
    let cc = content(&pl.content)?;
    let mut tx = c.s.db.begin().await.db()?;
    let pid = uuid::Uuid::new_v4().to_string();
    let t = now();
    let name = py_strip(&pl.name).to_string();
    pol_db::insert(
        &mut tx,
        "posture_policies",
        &[
            ("id", Val::S(pid.clone())),
            ("name", Val::S(name.clone())),
            ("description", Val::S(pl.description.clone())),
            ("drift_action", Val::S(pl.drift_action.clone())),
            ("current_version", Val::I(1)),
            ("created_by", Val::S(caller.user_id.clone())),
            ("created_by_name", Val::S(caller.username.clone())),
            ("editor_ids", Val::J(json!([caller.user_id]))),
            ("created_at", Val::T(t)),
            ("updated_at", Val::T(t)),
        ],
    )
    .await
    .db()?;
    let h = sp::content_hash(&cc);
    audit(
        c,
        &caller,
        "posture.policy.create",
        &pid,
        json!({"name": name, "version": 1, "content_hash": h, "drift_action": pl.drift_action, "sections": sp::managed_sections(&cc)}),
    )
    .await?;
    pol_db::insert(
        &mut tx,
        "posture_policy_versions",
        &[
            ("id", Val::S(uuid::Uuid::new_v4().to_string())),
            ("policy_id", Val::S(pid.clone())),
            ("version", Val::I(1)),
            ("content", Val::J(cc.clone())),
            ("content_hash", Val::S(h.clone())),
            ("drift_action", Val::S(pl.drift_action.clone())),
            ("note", Val::S(pl.note.clone())),
            ("created_by", Val::S(caller.user_id.clone())),
            ("created_by_name", Val::S(caller.username.clone())),
            ("created_at", Val::T(now())),
        ],
    )
    .await
    .db()?;
    engine::add_event(&mut tx, &pid, "created", None, &caller.username, &format!("v1 {}", clip(&h, 12))).await?;
    tx.commit().await.db()?;
    let mut cn = conn(c).await?;
    let p = policy(&mut cn, &pid).await?;
    let v = current(&mut cn, &p).await?;
    Ok(json_response(201, &Value::Object(policy_out(&p, &v, &[], None, 0))))
}

async fn get_policy(c: &Ctx, policy_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut cn = conn(c).await?;
    let p = policy(&mut cn, policy_id).await?;
    let v = current(&mut cn, &p).await?;
    let pid = st(&p, "id");
    let versions = all(&mut cn, "SELECT * FROM posture_policy_versions WHERE policy_id=$1 ORDER BY version DESC LIMIT 200", &[&pid]).await?;
    let reqs = all(&mut cn, "SELECT * FROM posture_policy_requests WHERE policy_id=$1 ORDER BY created_at DESC LIMIT 50", &[&pid]).await?;
    let allowed = clients::visible_host_ids(&c.s, &caller).await?;
    let events = all(&mut cn, "SELECT * FROM posture_policy_events WHERE policy_id=$1 ORDER BY id DESC LIMIT 300", &[&pid]).await?;
    let asg = assignments(&mut cn, &pid).await?;
    let mut out = policy_out(&p, &v, &asg, None, 0);
    out.insert("content".into(), tsv(&v, "content"));
    out.insert("note".into(), tsv(&v, "note"));
    out.insert(
        "versions".into(),
        Value::Array(
            versions
                .iter()
                .map(|x| {
                    json!({"version": tsv(x, "version"), "content_hash": tsv(x, "content_hash"), "note": tsv(x, "note"),
                           "drift_action": tsv(x, "drift_action"), "created_by_name": tsv(x, "created_by_name"), "created_at": tsv(x, "created_at")})
                })
                .collect(),
        ),
    );
    out.insert(
        "requests".into(),
        Value::Array(
            reqs.iter()
                .filter(|r| allowed.as_ref().is_none_or(|a| strs(r.get("host_ids")).iter().any(|h| a.contains(h))))
                .map(|r| request_out(r, &caller, allowed.as_ref()))
                .collect(),
        ),
    );
    out.insert(
        "events".into(),
        Value::Array(
            events
                .iter()
                .filter(|e| allowed.as_ref().is_none_or(|a| db::so(e, "host_id").is_none_or(|h| a.contains(&h))))
                .map(|e| json!({"at": tsv(e, "at"), "event": tsv(e, "event"), "host_id": tsv(e, "host_id"), "by": tsv(e, "by"), "detail": tsv(e, "detail")}))
                .collect(),
        ),
    );
    Ok(json_response(200, &Value::Object(out)))
}

async fn get_version(c: &Ctx, policy_id: &str, version: &str) -> Res<Response> {
    deps::caller(c)?;
    let ver = match check_int(&json!(version), vec![json!("path"), json!("version")]) {
        Ok(n) => n,
        Err(e) => return Err(Fail::Validation(vec![e])),
    };
    let mut cn = conn(c).await?;
    policy(&mut cn, policy_id).await?;
    if ver < i32::MIN as i128 || ver > i32::MAX as i128 {
        return Err(Fail::Unhandled);
    }
    let Some(v) = engine::version_row(&mut cn, policy_id, ver as i64).await? else {
        return http(404, "version not found");
    };
    Ok(json_response(
        200,
        &json!({"version": tsv(&v, "version"), "content": tsv(&v, "content"), "content_hash": tsv(&v, "content_hash"), "note": tsv(&v, "note"),
                "drift_action": tsv(&v, "drift_action"), "created_by_name": tsv(&v, "created_by_name"), "created_at": tsv(&v, "created_at")}),
    ))
}

async fn edit_policy(c: &Ctx, policy_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let pl = policy_in(&o, true)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let mut p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    let cur_ver = db::i(&p, "current_version");
    if pl.expect_version != cur_ver {
        return http(409, format!("the policy is at version {cur_ver} now; reload it and edit again"));
    }
    let cur = current(&mut tx, &p).await?;
    let cc = content(&pl.content)?;
    let h = sp::content_hash(&cc);
    let new_version = h != st(&cur, "content_hash") || pl.drift_action != st(&p, "drift_action");
    audit(
        c,
        &caller,
        "posture.policy.update",
        &pid,
        json!({"name": pl.name, "from_version": cur_ver, "version": if new_version { cur_ver + 1 } else { cur_ver }, "content_hash": h,
               "drift_action": pl.drift_action, "note": clip(&pl.note, 300)}),
    )
    .await?;
    let name = py_strip(&pl.name).to_string();
    let mut cols = vec![("name", Val::S(name)), ("description", Val::S(pl.description.clone()))];
    if new_version {
        let nv = cur_ver + 1;
        cols.push(("current_version", Val::I(nv)));
        cols.push(("drift_action", Val::S(pl.drift_action.clone())));
        // autoflush before the requests query: a duplicate name is an unhandled IntegrityError here
        let old = p.clone();
        if pol_db::update(&mut tx, "posture_policies", &pid, &cols, &old, true).await.db()? {
            p = policy(&mut tx, &pid).await?;
        }
        cols.clear();
        pol_db::insert(
            &mut tx,
            "posture_policy_versions",
            &[
                ("id", Val::S(uuid::Uuid::new_v4().to_string())),
                ("policy_id", Val::S(pid.clone())),
                ("version", Val::I(nv)),
                ("content", Val::J(cc.clone())),
                ("content_hash", Val::S(h.clone())),
                ("drift_action", Val::S(pl.drift_action.clone())),
                ("note", Val::S(pl.note.clone())),
                ("created_by", Val::S(caller.user_id.clone())),
                ("created_by_name", Val::S(caller.username.clone())),
                ("created_at", Val::T(now())),
            ],
        )
        .await
        .db()?;
        let detail = format!("v{nv} {}{}", clip(&h, 12), if pl.note.is_empty() { String::new() } else { format!(": {}", pl.note) });
        engine::add_event(&mut tx, &pid, "edited", None, &caller.username, &detail).await?;
        sqlx::query("UPDATE posture_policy_requests SET status='cancelled', decided_reason=$1, finished_at=$2 WHERE policy_id=$3 AND status='pending_approval'")
            .bind(format!("superseded by v{nv}"))
            .bind(now())
            .bind(&pid)
            .execute(&mut *tx)
            .await
            .db()?;
    }
    let editors = strs(p.get("editor_ids"));
    if !editors.contains(&caller.user_id) {
        let mut e: Vec<Value> = match p.get("editor_ids") {
            Some(Value::Array(a)) => a.clone(),
            _ => vec![],
        };
        e.push(json!(caller.user_id));
        cols.push(("editor_ids", Val::J(Value::Array(e))));
    }
    if !cols.is_empty() {
        match pol_db::update(&mut tx, "posture_policies", &pid, &cols, &p, true).await {
            Ok(_) => {}
            Err(e) if db::is_unique_violation(&e) => return http(409, "a policy with this name already exists"),
            Err(e) => return Err(db::dberr(e)),
        }
    }
    tx.commit().await.db()?;
    let mut cn = conn(c).await?;
    let p = policy(&mut cn, &pid).await?;
    let v = current(&mut cn, &p).await?;
    let asg = assignments(&mut cn, &pid).await?;
    Ok(json_response(200, &Value::Object(policy_out(&p, &v, &asg, None, 0))))
}

async fn delete_policy(c: &Ctx, policy_id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    if !assignments(&mut tx, &pid).await?.is_empty() {
        return http(409, "remove the policy's group assignments first");
    }
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM posture_policy_runs WHERE policy_id=$1 AND status = ANY($2)")
        .bind(&pid)
        .bind(pure::LIVE.iter().map(|x| x.to_string()).collect::<Vec<_>>())
        .fetch_one(&mut *tx)
        .await
        .db()?;
    if live > 0 {
        return http(409, "the policy still has runs in progress");
    }
    audit(c, &caller, "posture.policy.delete", &pid, json!({"name": tsv(&p, "name"), "version": tsv(&p, "current_version")})).await?;
    for t in ["posture_policy_versions", "posture_policy_hosts", "posture_policy_requests", "posture_policy_runs", "posture_policy_events"] {
        sqlx::query(&format!("DELETE FROM {t} WHERE policy_id=$1")).bind(&pid).execute(&mut *tx).await.db()?;
    }
    sqlx::query("DELETE FROM posture_policies WHERE id=$1").bind(&pid).execute(&mut *tx).await.db()?;
    tx.commit().await.db()?;
    Ok(crate::proxies::no_content())
}

// ── assignments ──────────────────────────────────────────────────────────────

async fn assign(c: &Ctx, policy_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let gid = f.req_str("group_id", Some(1), Some(36));
    validation(f.errs)?;
    let gid = gid.unwrap_or_default();
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    let mine = current(&mut tx, &p).await?;
    let added = clients::hosts_in_groups(&c.s, &BTreeSet::from([gid.clone()])).await?;
    let cover = engine::coverage(&c.s, &mut tx, None).await?;
    let mut clashes = vec![];
    for o in all(&mut tx, "SELECT * FROM posture_policies WHERE id <> $1", &[&pid]).await? {
        let empty = BTreeSet::new();
        let shared: Vec<&String> = added.intersection(cover.get(&st(&o, "id")).unwrap_or(&empty)).collect();
        if shared.is_empty() {
            continue;
        }
        let theirs = current(&mut tx, &o).await?;
        let both = sp::conflicts(mine.get("content").unwrap_or(&Value::Null), theirs.get("content").unwrap_or(&Value::Null));
        if !both.is_empty() {
            let shown: Vec<String> = both.into_iter().take(6).collect();
            clashes.push(format!("{} ({} host(s)): {}", crate::pystr_repr(&st(&o, "name")), shared.len(), shown.join(", ")));
        }
    }
    if !clashes.is_empty() {
        return http(409, format!("hosts of this group already follow a policy that manages the same things: {}", clashes.join("; ")));
    }
    let aid = uuid::Uuid::new_v4().to_string();
    audit(c, &caller, "posture.policy.assign", &pid, json!({"group_id": gid, "version": tsv(&p, "current_version"), "hosts": added.len()})).await?;
    let r = pol_db::insert(
        &mut tx,
        "posture_policy_assignments",
        &[
            ("id", Val::S(aid.clone())),
            ("policy_id", Val::S(pid.clone())),
            ("group_id", Val::S(gid.clone())),
            ("created_by", Val::S(caller.user_id.clone())),
            ("created_by_name", Val::S(caller.username.clone())),
            ("created_at", Val::T(now())),
        ],
    )
    .await;
    match r {
        Ok(()) => {}
        Err(e) if db::is_unique_violation(&e) => return http(409, "the policy is already assigned to this group"),
        Err(e) => return Err(db::dberr(e)),
    }
    engine::add_event(&mut tx, &pid, "assigned", None, &caller.username, &format!("group {gid}")).await?;
    tx.commit().await.db()?;
    Ok(json_response(201, &json!({"id": aid, "group_id": gid, "hosts": added.len()})))
}

async fn unassign(c: &Ctx, policy_id: &str, assignment_id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    let a = one(&mut tx, "SELECT * FROM posture_policy_assignments WHERE id=$1", &[assignment_id]).await?;
    let Some(a) = a.filter(|a| st(a, "policy_id") == pid) else {
        return http(404, "assignment not found");
    };
    let gid = st(&a, "group_id");
    audit(c, &caller, "posture.policy.unassign", &pid, json!({"group_id": gid})).await?;
    sqlx::query("DELETE FROM posture_policy_assignments WHERE id=$1").bind(st(&a, "id")).execute(&mut *tx).await.db()?;
    let still = engine::coverage(&c.s, &mut tx, Some(&[pid.clone()])).await?.remove(&pid).unwrap_or_default();
    for row in all(&mut tx, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1", &[&pid]).await? {
        if !still.contains(&st(&row, "host_id")) {
            sqlx::query("DELETE FROM posture_policy_hosts WHERE id=$1").bind(st(&row, "id")).execute(&mut *tx).await.db()?;
        }
    }
    engine::add_event(&mut tx, &pid, "unassigned", None, &caller.username, &format!("group {gid}; the hosts keep their current settings")).await?;
    tx.commit().await.db()?;
    Ok(crate::proxies::no_content())
}

// ── compliance ───────────────────────────────────────────────────────────────

fn host_row(hid: &str, inv: &Value, row: Option<&Row>, p: &Row, live: &Map<String, Value>) -> Map<String, Value> {
    let items = row.map(|r| crate::db::arr(r, "items")).unwrap_or_default();
    let count = |s: &str| items.iter().filter(|i| i.get("status").and_then(|x| x.as_str()) == Some(s)).count();
    let hostname = match inv.get("name") {
        Some(n) if truthy(n) => n.clone(),
        _ => match row.map(|r| st(r, "hostname")).filter(|h| !h.is_empty()) {
            Some(h) => json!(h),
            None => json!(hid),
        },
    };
    let version = row.map(|r| tsv(r, "version")).unwrap_or(Value::Null);
    let stale = row.is_some_and(|r| r.get("version").is_some_and(|v| !v.is_null() && v.as_i64() != Some(db::i(p, "current_version"))));
    let mut m = Map::new();
    m.insert("host_id".into(), json!(hid));
    m.insert("hostname".into(), hostname);
    m.insert("status".into(), row.map(|r| tsv(r, "status")).unwrap_or(json!("unknown")));
    m.insert("version".into(), version);
    m.insert("stale_version".into(), json!(stale));
    m.insert("drift".into(), json!(count("drift")));
    m.insert("errors".into(), json!(count("error")));
    m.insert("warnings".into(), json!(count("warn")));
    m.insert("error".into(), row.map(|r| tsv(r, "error")).unwrap_or(json!("")));
    m.insert("unmanaged".into(), json!(row.map(|r| crate::db::arr(r, "unmanaged").len()).unwrap_or(0)));
    m.insert("checked_at".into(), row.map(|r| tsv(r, "checked_at")).unwrap_or(Value::Null));
    m.insert("applied_at".into(), row.map(|r| tsv(r, "applied_at")).unwrap_or(Value::Null));
    m.insert("running".into(), live.get(hid).cloned().unwrap_or(json!([])));
    m
}

async fn policy_hosts(c: &Ctx, policy_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut cn = conn(c).await?;
    let p = policy(&mut cn, policy_id).await?;
    let pid = st(&p, "id");
    let (covered, inventory) = covered_visible(c, &mut cn, &caller, &pid).await?;
    let rows_v = all(&mut cn, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1", &[&pid]).await?;
    let mut rows: Map<String, Value> = Map::new();
    for r in &rows_v {
        rows.insert(st(r, "host_id"), Value::Object(r.clone()));
    }
    let live = live_map(&mut cn, &pid, None).await?;
    let mut items: Vec<Map<String, Value>> = covered
        .iter()
        .map(|hid| host_row(hid, inventory.get(hid).unwrap_or(&json!({})), rows.get(hid).and_then(|v| v.as_object()), &p, &live))
        .collect();
    let rank = |s: &Value| match s.as_str() {
        Some("error") => 0,
        Some("drift") => 1,
        Some("unknown") => 2,
        Some("compliant") => 3,
        _ => 4,
    };
    items.sort_by(|a, b| (rank(&a["status"]), py_str(&a["hostname"])).cmp(&(rank(&b["status"]), py_str(&b["hostname"]))));
    let uniq: Vec<Row> = rows.values().filter_map(|v| v.as_object().cloned()).collect();
    Ok(json_response(200, &json!({"items": items, "counts": counts(&uniq, &covered)})))
}

/// host id -> ["kind:status", ...] of the policy's live runs (optionally one host).
async fn live_map(conn: &mut PgConnection, pid: &str, rows: Option<&[Row]>) -> Res<Map<String, Value>> {
    let runs = match rows {
        Some(r) => r.to_vec(),
        None => {
            let r = sqlx::query("SELECT * FROM posture_policy_runs WHERE policy_id=$1 AND status = ANY($2)")
                .bind(pid)
                .bind(pure::LIVE.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                .fetch_all(conn)
                .await
                .db()?;
            r.iter().map(db::row_map).collect()
        }
    };
    let mut live = Map::new();
    for r in runs {
        if !pure::LIVE.contains(&st(&r, "status").as_str()) {
            continue;
        }
        let e = live.entry(st(&r, "host_id")).or_insert_with(|| json!([]));
        if let Value::Array(a) = e {
            a.push(json!(format!("{}:{}", st(&r, "kind"), st(&r, "status"))));
        }
    }
    Ok(live)
}

async fn visible_covered_host(c: &Ctx, conn: &mut PgConnection, caller: &Caller, p: &Row, host_id: &str) -> Res<Value> {
    let inv = visible_inventory_host(&c.s, caller, host_id).await?;
    let pid = st(p, "id");
    if !engine::coverage(&c.s, conn, Some(&[pid.clone()])).await?.get(&pid).is_some_and(|x| x.contains(host_id)) {
        return http(404, "this host is not covered by the policy (not an enabled Linux host in an assigned group)");
    }
    Ok(inv)
}

async fn policy_host(c: &Ctx, policy_id: &str, host_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut cn = conn(c).await?;
    let p = policy(&mut cn, policy_id).await?;
    let pid = st(&p, "id");
    let inv = visible_inventory_host(&c.s, &caller, host_id).await?;
    let row = one(&mut cn, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1 AND host_id=$2", &[&pid, host_id]).await?;
    let runs = all(&mut cn, "SELECT * FROM posture_policy_runs WHERE policy_id=$1 AND host_id=$2 ORDER BY created_at DESC LIMIT 30", &[&pid, host_id]).await?;
    let mut live = Map::new();
    live.insert(
        host_id.to_string(),
        Value::Array(runs.iter().filter(|r| pure::LIVE.contains(&st(r, "status").as_str())).map(|r| json!(format!("{}:{}", st(r, "kind"), st(r, "status")))).collect()),
    );
    let mut out = host_row(host_id, &inv, row.as_ref(), &p, &live);
    let items = row.as_ref().map(|r| crate::db::arr(r, "items")).unwrap_or_default();
    out.insert("items".into(), Value::Array(items.iter().map(item_out).collect()));
    out.insert("unmanaged_accounts".into(), json!(row.as_ref().map(|r| crate::db::arr(r, "unmanaged")).unwrap_or_default()));
    out.insert(
        "runs".into(),
        Value::Array(
            runs.iter()
                .map(|r| {
                    let res = r.get("result").cloned().unwrap_or(Value::Null);
                    let changes = res.get("changes").filter(|x| truthy(x)).cloned().unwrap_or(json!([]));
                    let backup = res.get("backup").filter(|x| truthy(x)).cloned().unwrap_or(json!(""));
                    json!({"id": tsv(r, "id"), "kind": tsv(r, "kind"), "trigger": tsv(r, "trigger"), "status": tsv(r, "status"),
                           "version": tsv(r, "version"), "job_run_id": tsv(r, "job_run_id"), "requested_by_name": tsv(r, "requested_by_name"),
                           "error": tsv(r, "error"), "changes": changes, "backup": backup, "created_at": tsv(r, "created_at"),
                           "finished_at": tsv(r, "finished_at")})
                })
                .collect(),
        ),
    );
    Ok(json_response(200, &Value::Object(out)))
}

async fn host_policies(c: &Ctx, host_id: &str) -> Res<Response> {
    let caller = deps::caller(c)?;
    visible_inventory_host(&c.s, &caller, host_id).await?;
    let mut cn = conn(c).await?;
    let policies = all(&mut cn, "SELECT * FROM posture_policies ORDER BY name", &[]).await?;
    let ids: Vec<String> = policies.iter().map(|p| st(p, "id")).collect();
    let cover: Cover = if policies.is_empty() { Cover::new() } else { engine::coverage(&c.s, &mut cn, Some(&ids)).await? };
    let mut out = vec![];
    for p in &policies {
        let pid = st(p, "id");
        if !cover.get(&pid).is_some_and(|x| x.contains(host_id)) {
            continue;
        }
        let row = one(&mut cn, "SELECT * FROM posture_policy_hosts WHERE policy_id=$1 AND host_id=$2", &[&pid, host_id]).await?;
        let mut m = Map::new();
        m.insert("policy_id".into(), json!(pid));
        m.insert("name".into(), tsv(p, "name"));
        m.insert("current_version".into(), tsv(p, "current_version"));
        for (k, v) in host_row(host_id, &json!({}), row.as_ref(), p, &Map::new()) {
            if k != "hostname" {
                m.insert(k, v);
            }
        }
        out.push(Value::Object(m));
    }
    Ok(json_response(200, &json!({"items": out})))
}

// ── check now ────────────────────────────────────────────────────────────────

async fn check_policy(c: &Ctx, policy_id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    let (covered, _) = covered_visible(c, &mut tx, &caller, &pid).await?;
    if covered.is_empty() {
        return http(409, "no host is covered by this policy: assign it to a host group with Linux hosts");
    }
    audit(c, &caller, "posture.policy.check", &pid, json!({"hosts": covered.len(), "version": tsv(&p, "current_version")})).await?;
    let mut n = 0;
    for (i, hid) in covered.iter().enumerate() {
        let nb = now() + chrono::Duration::seconds(i as i64 * pure::MANUAL_STAGGER_SECS);
        if engine::enqueue_check(&mut tx, &p, hid, "manual", &caller.user_id, &caller.username, Some(nb)).await?.is_some() {
            n += 1;
        }
    }
    engine::add_event(&mut tx, &pid, "check_requested", None, &caller.username, &format!("{n} host(s)")).await?;
    tx.commit().await.db()?;
    Ok(json_response(202, &json!({"scheduled": n, "hosts": covered.len()})))
}

async fn check_host(c: &Ctx, policy_id: &str, host_id: &str) -> Res<Response> {
    let caller = deps::admin(c)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    visible_covered_host(c, &mut tx, &caller, &p, host_id).await?;
    audit(c, &caller, "posture.policy.check", &pid, json!({"host_id": host_id, "version": tsv(&p, "current_version")})).await?;
    let run = engine::enqueue_check(&mut tx, &p, host_id, "manual", &caller.user_id, &caller.username, None).await?;
    tx.commit().await.db()?;
    Ok(json_response(202, &json!({"scheduled": if run.is_some() { 1 } else { 0 }, "run_id": run})))
}

// ── apply / fix and their approval ───────────────────────────────────────────

fn request_out(r: &Row, caller: &Caller, allowed: Option<&BTreeSet<String>>) -> Value {
    let hosts: Vec<Value> = match r.get("host_ids") {
        Some(Value::Array(a)) => a.iter().filter(|h| allowed.is_none_or(|al| al.contains(&py_str(h)))).cloned().collect(),
        _ => vec![],
    };
    let blocked = strs(r.get("accountable_ids")).contains(&caller.user_id);
    let approved_by = db::so(r, "approved_by").filter(|x| !x.is_empty());
    let approval = match &approved_by {
        Some(a) if *a == st(r, "requested_by") => NOT_REQUIRED,
        Some(_) => "approved by a second admin",
        None => "",
    };
    json!({
        "id": tsv(r, "id"), "policy_id": tsv(r, "policy_id"), "version": tsv(r, "version"), "content_hash": tsv(r, "content_hash"),
        "kind": tsv(r, "kind"), "host_ids": hosts, "status": tsv(r, "status"), "reason": tsv(r, "reason"),
        "requested_by": tsv(r, "requested_by"), "requested_by_name": tsv(r, "requested_by_name"),
        "approved_by_name": tsv(r, "approved_by_name"), "approved_at": tsv(r, "approved_at"), "decided_reason": tsv(r, "decided_reason"),
        "approval": approval,
        "can_approve": caller.is_admin() && caller.kiosk_host_id.is_none() && st(r, "status") == "pending_approval" && !blocked,
        "approve_blocked_reason": if blocked { "you asked for it, or created or edited this policy" } else { "" },
        "created_at": tsv(r, "created_at"), "finished_at": tsv(r, "finished_at"),
    })
}

async fn make_request(
    c: &Ctx,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    caller: &Caller,
    p: &Row,
    kind: &str,
    host_ids: &[String],
    reason: &str,
) -> Res<Response> {
    let pid = st(p, "id");
    let v = current(&mut tx, p).await?;
    let open = sqlx::query("SELECT * FROM posture_policy_requests WHERE policy_id=$1 AND status = ANY($2)")
        .bind(&pid)
        .bind(pure::OPEN_REQUEST.iter().map(|x| x.to_string()).collect::<Vec<_>>())
        .fetch_all(&mut *tx)
        .await
        .db()?;
    let open_hosts: BTreeSet<String> = open.iter().map(db::row_map).flat_map(|r| strs(r.get("host_ids"))).collect();
    let want: BTreeSet<String> = host_ids.iter().cloned().collect();
    let busy = open_hosts.intersection(&want).count();
    if busy > 0 {
        return http(409, format!("{busy} of these host(s) already have an apply or fix waiting or in progress"));
    }
    let mut details = json!({"version": tsv(&v, "version"), "content_hash": tsv(&v, "content_hash"),
                             "hosts": host_ids.iter().take(200).collect::<Vec<_>>(), "reason": clip(reason, 500),
                             "needs_approval": !caller.is_admin()});
    if caller.is_admin() {
        details["approval"] = json!(NOT_REQUIRED);
    }
    audit(c, caller, &format!("posture.policy.{kind}"), &pid, details).await?;
    let req = engine::create_request(&mut tx, p, kind, host_ids, reason, &caller.user_id, &caller.username, caller.is_admin()).await?;
    tx.commit().await.db()?;
    if st(&req, "status") == "pending_approval" {
        engine::notify(&c.s, "A server policy change is waiting for approval", &pid).await;
    }
    Ok(json_response(202, &request_out(&req, caller, None)))
}

fn reason_in(o: &Map<String, Value>, with_hosts: bool) -> Res<(String, Vec<String>)> {
    let mut f = Fields::new(o);
    let reason = f.req_str("reason", Some(3), Some(1000));
    let hosts = if with_hosts { f.list_str("host_ids", false, None, Some(5000)) } else { Some(vec![]) };
    validation(f.errs)?;
    Ok((reason.unwrap_or_default(), hosts.unwrap_or_default()))
}

async fn apply_policy(c: &Ctx, policy_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let (reason, host_ids) = reason_in(&o, true)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    let pid = st(&p, "id");
    let (covered, _) = covered_visible(c, &mut tx, &caller, &pid).await?;
    let hosts: Vec<String> = if host_ids.is_empty() { covered.iter().cloned().collect() } else { pure::dedupe_hosts(&host_ids) };
    let outside = hosts.iter().filter(|h| !covered.contains(*h)).count();
    if outside > 0 {
        return http(404, format!("{outside} host(s) are not covered by this policy"));
    }
    if hosts.is_empty() {
        return http(409, "no host is covered by this policy: assign it to a host group with Linux hosts");
    }
    make_request(c, tx, &caller, &p, "apply", &hosts, &reason).await
}

async fn fix_host(c: &Ctx, policy_id: &str, host_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let o = model_obj(body)?;
    let (reason, _) = reason_in(&o, false)?;
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let p = policy(&mut tx, policy_id).await?;
    visible_covered_host(c, &mut tx, &caller, &p, host_id).await?;
    make_request(c, tx, &caller, &p, "fix", &[host_id.to_string()], &reason).await
}

async fn list_requests(c: &Ctx) -> Res<Response> {
    let caller = deps::caller(c)?;
    let mut errs = vec![];
    let status = c.query_last("status");
    if let Some(s) = &status {
        if let Err(e) = check_str_len(s, vec![json!("query"), json!("status")], None, Some(24)) {
            errs.push(e);
        }
    }
    let limit = query_int(c, "limit", 50, Some(1), Some(200), &mut errs);
    validation(errs)?;
    let allowed = clients::visible_host_ids(&c.s, &caller).await?;
    let mut cn = conn(c).await?;
    let mut names = Map::new();
    for p in all(&mut cn, "SELECT id, name FROM posture_policies", &[]).await? {
        names.insert(st(&p, "id"), tsv(&p, "name"));
    }
    let rows = match status.filter(|s| !s.is_empty()) {
        Some(s) => sqlx::query("SELECT * FROM posture_policy_requests WHERE status=$1 ORDER BY created_at DESC LIMIT $2").bind(s).bind(limit as i64).fetch_all(&mut *cn).await,
        None => sqlx::query("SELECT * FROM posture_policy_requests ORDER BY created_at DESC LIMIT $1").bind(limit as i64).fetch_all(&mut *cn).await,
    }
    .db()?;
    let mut items = vec![];
    for r in rows.iter().map(db::row_map) {
        if let Some(a) = &allowed {
            if !strs(r.get("host_ids")).iter().any(|h| a.contains(h)) {
                continue;
            }
        }
        let mut o = request_out(&r, &caller, allowed.as_ref());
        o["policy_name"] = names.get(&st(&r, "policy_id")).cloned().unwrap_or(json!(""));
        items.push(o);
    }
    Ok(json_response(200, &json!({"items": items})))
}

async fn approve_request(c: &Ctx, request_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let mut f = Fields::new(&o);
    let hash = f.req_str("content_hash", Some(64), Some(64));
    validation(f.errs)?;
    let hash = hash.unwrap_or_default();
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let Some(r) = engine::get_request(&mut tx, request_id).await? else {
        return http(404, "request not found");
    };
    if st(&r, "status") != "pending_approval" {
        return http(409, format!("the request is {}", st(&r, "status")));
    }
    let p = policy(&mut tx, &st(&r, "policy_id")).await?;
    let mut barred: BTreeSet<String> = BTreeSet::from([st(&r, "requested_by")]);
    barred.extend(strs(r.get("accountable_ids")));
    barred.extend(engine::accountable(&mut tx, &p, db::i(&r, "version"), &st(&r, "requested_by")).await?);
    if barred.contains(&caller.user_id) {
        return http(403, "a different admin must approve this: you asked for it, or created or edited this policy");
    }
    let v = engine::version_row(&mut tx, &st(&p, "id"), db::i(&r, "version")).await?;
    let rh = st(&r, "content_hash");
    let ok = hash == rh
        && v.as_ref().is_some_and(|v| st(v, "content_hash") == rh && sp::content_hash(v.get("content").unwrap_or(&Value::Null)) == rh)
        && db::i(&p, "current_version") == db::i(&r, "version");
    if !ok {
        return http(409, "the policy is not the version you reviewed; reload and review it again");
    }
    audit(
        c,
        &caller,
        "posture.policy.approve",
        &st(&p, "id"),
        json!({"request_id": tsv(&r, "id"), "kind": tsv(&r, "kind"), "version": tsv(&r, "version"), "content_hash": rh,
               "requested_by": tsv(&r, "requested_by"), "hosts": strs(r.get("host_ids")).len()}),
    )
    .await?;
    sqlx::query("UPDATE posture_policy_requests SET accountable_ids=$1::text::json, status='approved', approved_by=$2, approved_by_name=$3, approved_at=$4 WHERE id=$5")
        .bind(crate::pyval::dumps_db(&json!(barred.iter().collect::<Vec<_>>())))
        .bind(&caller.user_id)
        .bind(&caller.username)
        .bind(now())
        .bind(st(&r, "id"))
        .execute(&mut *tx)
        .await
        .db()?;
    engine::add_event(&mut tx, &st(&p, "id"), "approved", None, &caller.username, &format!("{} v{}", st(&r, "kind"), db::i(&r, "version"))).await?;
    let r = engine::get_request(&mut tx, request_id).await?.ok_or(Fail::Unhandled)?;
    engine::start_request(&mut tx, &r).await?;
    tx.commit().await.db()?;
    Ok(json_response(200, &request_out(&r, &caller, None)))
}

async fn close(c: &Ctx, request_id: &str, caller: &Caller, action: &str, reason: &str) -> Res<Response> {
    let _g = engine::API_LOCK.lock().await;
    let mut tx = c.s.db.begin().await.db()?;
    let Some(r) = engine::get_request(&mut tx, request_id).await? else {
        return http(404, "request not found");
    };
    if st(&r, "status") != "pending_approval" {
        return http(409, format!("the request is {}", st(&r, "status")));
    }
    audit(c, caller, &format!("posture.policy.{action}"), &st(&r, "policy_id"), json!({"request_id": tsv(&r, "id"), "reason": clip(reason, 500)})).await?;
    let status = if action == "reject" { "rejected" } else { "cancelled" };
    sqlx::query("UPDATE posture_policy_requests SET status=$1, decided_reason=$2, finished_at=$3 WHERE id=$4")
        .bind(status)
        .bind(clip(&format!("{}: {reason}", caller.username), 2000))
        .bind(now())
        .bind(st(&r, "id"))
        .execute(&mut *tx)
        .await
        .db()?;
    engine::add_event(&mut tx, &st(&r, "policy_id"), &format!("request_{status}"), None, &caller.username, reason).await?;
    let r = engine::get_request(&mut tx, request_id).await?.ok_or(Fail::Unhandled)?;
    tx.commit().await.db()?;
    Ok(json_response(200, &request_out(&r, caller, None)))
}

async fn reject_request(c: &Ctx, request_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let o = model_obj(body)?;
    let (reason, _) = reason_in(&o, false)?;
    close(c, request_id, &caller, "reject", &reason).await
}

async fn cancel_request(c: &Ctx, request_id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::admin(c)?;
    let o = model_obj(body)?;
    let (reason, _) = reason_in(&o, false)?;
    {
        let mut cn = conn(c).await?;
        if let Some(r) = engine::get_request(&mut cn, request_id).await? {
            if caller.kiosk_host_id.is_some() && st(&r, "requested_by") != caller.user_id {
                return http(403, "a kiosk session may cancel only its own requests");
            }
        }
    }
    close(c, request_id, &caller, "cancel", &reason).await
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    Some(match (m, t.strip_prefix("/api/v1/posture").unwrap_or("")) {
        ("GET", "/policies/schema") => policy_schema(c).await,
        ("POST", "/policies/validate") => validate_policy(c, raw).await,
        ("GET", "/policies") => list_policies(c).await,
        ("POST", "/policies") => create_policy(c, raw).await,
        ("GET", "/policies/{policy_id}") => get_policy(c, &cap[0]).await,
        ("GET", "/policies/{policy_id}/versions/{version}") => get_version(c, &cap[0], &cap[1]).await,
        ("PUT", "/policies/{policy_id}") => edit_policy(c, &cap[0], raw).await,
        ("DELETE", "/policies/{policy_id}") => delete_policy(c, &cap[0]).await,
        ("POST", "/policies/{policy_id}/assignments") => assign(c, &cap[0], raw).await,
        ("DELETE", "/policies/{policy_id}/assignments/{assignment_id}") => unassign(c, &cap[0], &cap[1]).await,
        ("GET", "/policies/{policy_id}/hosts") => policy_hosts(c, &cap[0]).await,
        ("GET", "/policies/{policy_id}/hosts/{host_id}") => policy_host(c, &cap[0], &cap[1]).await,
        ("GET", "/hosts/{host_id}/policies") => host_policies(c, &cap[0]).await,
        ("POST", "/policies/{policy_id}/check") => check_policy(c, &cap[0]).await,
        ("POST", "/policies/{policy_id}/hosts/{host_id}/check") => check_host(c, &cap[0], &cap[1]).await,
        ("POST", "/policies/{policy_id}/apply") => apply_policy(c, &cap[0], raw).await,
        ("POST", "/policies/{policy_id}/hosts/{host_id}/fix") => fix_host(c, &cap[0], &cap[1], raw).await,
        ("GET", "/policy-requests") => list_requests(c).await,
        ("POST", "/policy-requests/{request_id}/approve") => approve_request(c, &cap[0], raw).await,
        ("POST", "/policy-requests/{request_id}/reject") => reject_request(c, &cap[0], raw).await,
        ("POST", "/policy-requests/{request_id}/cancel") => cancel_request(c, &cap[0], raw).await,
        _ => return None,
    })
}
