//! Helpers of the patching routes (app/api/patching.py) that are not in patchutil: dict access
//! with Python's KeyError, the automation-service calls (host-runs, hook templates), the parts
//! of app/proxy_core.py a rollout or a host operation needs, and `repos_for`.

use crate::clients::{self, UpstreamError};
use crate::db::{self, Dbx};
use crate::fapi::{Fail, Res};
use crate::pyval::{py_str, truthy};
use crate::state::S;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub static NULL: Value = Value::Null;
pub const FAMILIES: [&str; 3] = ["apt", "dnf", "zypper"];

/// `d.get(k)` (None -> null).
pub fn g<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&NULL)
}

/// `d[k]`: a KeyError (or a non-dict) is an unhandled 500.
pub fn key<'a>(v: &'a Value, k: &str) -> Res<&'a Value> {
    match v {
        Value::Object(m) => m.get(k).ok_or(Fail::Unhandled),
        _ => Err(Fail::Unhandled),
    }
}

pub fn key_m<'a>(m: &'a Map<String, Value>, k: &str) -> Res<&'a Value> {
    m.get(k).ok_or(Fail::Unhandled)
}

/// `len(x)` of a list (anything else: TypeError, 500).
pub fn len_of(v: &Value) -> Res<usize> {
    match v {
        Value::Array(a) => Ok(a.len()),
        Value::Object(o) => Ok(o.len()),
        Value::String(s) => Ok(s.chars().count()),
        _ => Err(Fail::Unhandled),
    }
}

/// `x or []` iterated as a list.
pub fn list_or_empty(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        _ => vec![],
    }
}

pub fn str_list(v: &Value) -> Vec<String> {
    list_or_empty(v).iter().map(py_str).collect()
}

/// `list(dict.fromkeys(xs))`.
pub fn dedupe(xs: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    xs.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

/// An int as a JSON number (keeps i128 exactly).
pub fn num(n: i128) -> Value {
    serde_json::from_str(&n.to_string()).unwrap_or(Value::Null)
}

/// "$a,$a+1,..." for an `IN (...)` of n items starting at placeholder `start`.
pub fn ph(start: usize, n: usize) -> String {
    (start..start + n).map(|i| format!("${i}")).collect::<Vec<_>>().join(",")
}

/// The result of a call that Python wraps in `try: ... except HTTPException: ...`.
pub fn soft<T>(r: Res<T>) -> Res<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Fail::Http(..)) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn row_v(m: &Map<String, Value>) -> Value {
    Value::Object(m.clone())
}

// ── automation-service ──────────────────────────────────────────────────────

pub async fn host_op_run(
    s: &S,
    action: &str,
    op: &str,
    args: &Value,
    host_id: &str,
    token: &str,
    requested_by: &str,
    accountable: &[String],
) -> Result<Value, UpstreamError> {
    let body = json!({"action": action, "op": op, "args": args, "host_id": host_id, "token": token,
        "requested_by": requested_by, "approval": null, "accountable_user_ids": accountable});
    clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/posture/host-runs",
        Some(requested_by), Some(&body), &[], 30.0).await
}

pub async fn hook_template(s: &S, template_id: &str) -> Result<Value, UpstreamError> {
    clients::call(s, "GET", &s.cfg.automation_service_url, "automation-service",
        &format!("/api/v1/internal/posture/hook-templates/{template_id}"), None, None, &[], 30.0).await
}

// ── proxy_core ──────────────────────────────────────────────────────────────

fn removes_at_release(p: &Map<String, Value>, cfg: &Map<String, Value>) -> bool {
    db::s(p, "mode") == "rollout" || cfg.get("proxy_remove_after").map(truthy).unwrap_or(false)
}

/// `proxy_core.frozen(p, cfg)`.
pub fn frozen(d: &Map<String, Value>, cfg: &Map<String, Value>) -> Option<Value> {
    let allowed: Vec<String> = match cfg.get("proxy_families") {
        Some(v) if truthy(v) => str_list(v),
        _ => FAMILIES.iter().map(|s| s.to_string()).collect(),
    };
    let fams: Vec<Value> = list_or_empty(d.get("families").unwrap_or(&NULL))
        .into_iter()
        .filter(|f| f.as_str().is_some_and(|x| allowed.iter().any(|a| a == x)))
        .collect();
    if fams.is_empty() {
        return None;
    }
    let mode = match d.get("mode") {
        Some(v) if truthy(v) => v.clone(),
        _ => json!("keep"),
    };
    let mut out = Map::new();
    out.insert("id".into(), d.get("id").cloned().unwrap_or(Value::Null));
    out.insert("name".into(), d.get("name").cloned().unwrap_or(Value::Null));
    out.insert("url".into(), d.get("url").cloned().unwrap_or(Value::Null));
    out.insert("families".into(), Value::Array(fams));
    out.insert("no_proxy".into(), Value::Array(list_or_empty(d.get("no_proxy").unwrap_or(&NULL))));
    out.insert("credential_id".into(), d.get("credential_id").cloned().unwrap_or(Value::Null));
    out.insert("mode".into(), mode);
    let scope = if removes_at_release(&out, cfg) { "rollout" } else { "keep" };
    out.insert("scope".into(), json!(scope));
    Some(Value::Object(out))
}

/// `proxy_core.repo_proxy(p)`.
pub fn repo_proxy(p: Option<&Map<String, Value>>) -> Option<Value> {
    let d = p?;
    if d.get("enabled") == Some(&Value::Bool(false)) {
        return None;
    }
    Some(json!({"url": d.get("url").cloned().unwrap_or(Value::Null), "credential_id": d.get("credential_id").cloned().unwrap_or(Value::Null)}))
}

pub struct RolloutProxies {
    /// host id -> frozen proxy or null, in host order
    pub chosen: Vec<(String, Value)>,
    pub conflicts: BTreeMap<String, Vec<String>>,
    pub editors: Vec<String>,
}

/// `proxy_core.rollout_proxies`: Ok(Err(msg)) is a ProxyError (400 with msg).
pub async fn rollout_proxies(s: &S, cfg: &Map<String, Value>, host_ids: &[String]) -> Res<Result<RolloutProxies, String>> {
    let proxies = crate::proxies::all_proxies(s).await?;
    let want = match cfg.get("proxy") {
        Some(v) => py_str(v),
        None => "host".into(),
    };
    let (dflt, conflicts) = if want == "host" { crate::proxies::defaults(s, &proxies).await? } else { (BTreeMap::new(), BTreeMap::new()) };
    let mut chosen: Vec<(String, Value)> = vec![];
    if want == "none" {
        chosen = host_ids.iter().map(|h| (h.clone(), Value::Null)).collect();
    } else if want == "host" {
        for h in host_ids {
            let f = dflt.get(h).and_then(|p| frozen(p, cfg)).unwrap_or(Value::Null);
            chosen.push((h.clone(), f));
        }
    } else {
        let Some(one) = proxies.iter().find(|p| db::s(p, "id") == want) else {
            return Ok(Err("the rollout's package proxy does not exist".into()));
        };
        if one.get("enabled") == Some(&Value::Bool(false)) {
            return Ok(Err(format!("the package proxy {} is disabled", crate::pystr_repr(&db::s(one, "name")))));
        }
        let f = frozen(one, cfg).unwrap_or(Value::Null);
        chosen = host_ids.iter().map(|h| (h.clone(), f.clone())).collect();
    }
    // dict semantics: a repeated host id keeps its first position
    let mut seen = BTreeSet::new();
    chosen.retain(|(h, _)| seen.insert(h.clone()));
    let used: BTreeSet<String> = chosen.iter().filter(|(_, p)| !p.is_null()).map(|(_, p)| py_str(g(p, "id"))).collect();
    let editors: BTreeSet<String> = proxies
        .iter()
        .filter(|p| used.contains(&db::s(p, "id")))
        .flat_map(|p| str_list(p.get("editor_ids").unwrap_or(&NULL)))
        .collect();
    Ok(Ok(RolloutProxies { chosen, conflicts, editors: editors.into_iter().collect() }))
}

/// `proxy_core.proxy_summary`.
pub fn proxy_summary(rp: &RolloutProxies, names: &BTreeMap<String, String>) -> Value {
    let mut setting: BTreeMap<String, i64> = BTreeMap::new();
    for (_, p) in &rp.chosen {
        let k = if p.is_null() { "direct".to_string() } else { py_str(g(p, "name")) };
        *setting.entry(k).or_default() += 1;
    }
    let mut out = vec![];
    for (hid, ps) in &rp.conflicts {
        if let Some((_, c)) = rp.chosen.iter().find(|(h, _)| h == hid) {
            if !c.is_null() && Some(py_str(g(c, "name"))) == ps.first().cloned() {
                out.push(json!({"host_id": hid, "hostname": names.get(hid).cloned().unwrap_or_else(|| hid.clone()),
                    "proxies": ps, "chosen": ps[0]}));
            }
        }
    }
    let hs: Map<String, Value> = setting.into_iter().map(|(k, v)| (k, json!(v))).collect();
    json!({"host_setting": hs, "conflicts": out})
}

/// `repos_for(session, inv, host)`: (repo definitions for this host, ids of everyone who edited them).
pub async fn repos_for(s: &S, inv: &Value, host: Option<&Map<String, Value>>) -> Res<(Vec<Value>, Vec<String>)> {
    let fam = match host {
        Some(h) if db::s(h, "pkg_manager") == "dpkg" => "deb",
        Some(h) if db::s(h, "distro_family") == "suse" => "zypp",
        _ => "rpm",
    };
    let groups: BTreeSet<String> = str_list(g(inv, "group_ids")).into_iter().collect();
    let rows = db::rows(
        &sqlx::query("SELECT * FROM posture_patch_repos WHERE enabled IS true AND family = $1 ORDER BY slug")
            .bind(fam)
            .fetch_all(&s.db)
            .await
            .db()?,
    );
    let hit: Vec<&Map<String, Value>> =
        rows.iter().filter(|r| str_list(r.get("group_ids").unwrap_or(&NULL)).iter().any(|x| groups.contains(x))).collect();
    let pids: BTreeSet<String> = hit.iter().filter_map(|r| db::so(r, "proxy_id")).filter(|p| !p.is_empty()).collect();
    let mut px: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    if !pids.is_empty() {
        let ids: Vec<String> = pids.into_iter().collect();
        let q = format!("SELECT * FROM posture_patch_proxies WHERE id IN ({})", ph(1, ids.len()));
        let mut qq = sqlx::query(&q);
        for i in &ids {
            qq = qq.bind(i.clone());
        }
        for p in db::rows(&qq.fetch_all(&s.db).await.db()?) {
            px.insert(db::s(&p, "id"), p);
        }
    }
    let mut editors: BTreeSet<String> = hit.iter().flat_map(|r| str_list(r.get("editor_ids").unwrap_or(&NULL))).collect();
    let mut out = vec![];
    for r in hit {
        let mut d = Map::new();
        for k in ["slug", "family", "base_url", "suite", "components", "gpg_key"] {
            d.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
        }
        let pid = db::so(r, "proxy_id").filter(|p| !p.is_empty());
        if let Some(pid) = pid {
            if let Some(via) = repo_proxy(px.get(&pid)) {
                d.insert("proxy".into(), via);
                editors.extend(str_list(px[&pid].get("editor_ids").unwrap_or(&NULL)));
            }
        }
        out.push(Value::Object(d));
    }
    Ok((out, editors.into_iter().collect()))
}

/// The posture_hosts row of a host.
pub async fn posture_host(s: &S, host_id: &str) -> Res<Option<Map<String, Value>>> {
    db::get_row(&s.db, "posture_hosts", "host_id", host_id).await
}
