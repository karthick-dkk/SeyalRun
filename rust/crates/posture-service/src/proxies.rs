//! Package proxies (app/api/proxies.py + the validation of app/proxy_core.py): CRUD under
//! /posture/patch-proxies. Admin only, every change audited critically first.

use crate::bodyv::{model_obj, FieldsExt};
use crate::clients::{self, UpstreamError};
use crate::db::{self, Dbx, Val};
use crate::deps::{self, Caller};
use crate::fapi::{http, json_response, Fail, Fields, Res};
use crate::patchutil::{audit_critical, bad, editors, get, ip_address, ip_network, new_id, unique};
use crate::pyval::{py_str, truthy};
use crate::state::{now_utc, S};
use crate::Ctx;
use axum::{body::Body, response::Response};
use regex::Regex;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const FAMILIES: [&str; 3] = ["apt", "dnf", "zypper"];
pub const MODES: [&str; 2] = ["keep", "rollout"];
pub const MAX_NO_PROXY: usize = 50;
pub const MAX_SELECTORS: usize = 20;
pub const MAX_GROUPS: usize = 200;

fn rx(c: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    c.get_or_init(|| Regex::new(p).expect("regex"))
}
fn name_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^[a-z0-9][a-z0-9-]{0,39}$")
}
fn id_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^[A-Za-z0-9-]{1,36}$")
}
fn hostname_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    let l = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
    R.get_or_init(|| Regex::new(&format!(r"^{l}(?:\.{l})*$")).unwrap())
}
fn url_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?/?$")
}
fn digits_dots() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"^[0-9.]+$")
}

type PR<T> = Result<T, String>;

fn check_name(v: Option<&Value>) -> PR<String> {
    match v {
        Some(Value::String(s)) if name_rx().is_match(s) => Ok(s.clone()),
        _ => Err("name: lower-case letters, digits and hyphens, at most 40, starting with a letter or digit".into()),
    }
}

fn host_ok(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').unwrap_or(inner);
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if digits_dots().is_match(host) {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    host.len() <= 253 && hostname_rx().is_match(host)
}

pub fn check_url(v: Option<&Value>) -> PR<String> {
    let Some(Value::String(url)) = v else { return Err("url must be http(s)://host[:port]".into()) };
    if url.chars().count() > 300 {
        return Err("url must be http(s)://host[:port]".into());
    }
    if url.contains('@') {
        return Err("url must not contain a user or password; choose a vault credential for the login".into());
    }
    let m = url_rx().captures(url);
    let Some(m) = m.filter(|m| host_ok(m.get(2).unwrap().as_str())) else {
        return Err("url must be http(s)://host[:port] with no path".into());
    };
    if let Some(p) = m.get(3) {
        let n: u32 = p.as_str().parse().unwrap_or(0);
        if !(1..=65535).contains(&n) {
            return Err("url: the port must be 1-65535".into());
        }
    }
    Ok(url.trim_end_matches('/').to_string())
}

fn check_families(v: Option<&Value>) -> PR<Vec<String>> {
    let msg = "families must list at least one of apt, dnf, zypper";
    let Some(Value::Array(a)) = v else { return Err(msg.into()) };
    if a.is_empty() || !a.iter().all(|f| f.as_str().is_some_and(|s| FAMILIES.contains(&s))) {
        return Err(msg.into());
    }
    Ok(FAMILIES.iter().filter(|f| a.iter().any(|x| x.as_str() == Some(f))).map(|s| s.to_string()).collect())
}

fn check_no_proxy_entry(entry: &Value) -> PR<String> {
    let msg = "no_proxy: each entry is a hostname, domain, IP address or CIDR";
    let Value::String(s) = entry else { return Err(msg.into()) };
    if s.is_empty() || s.chars().count() > 253 {
        return Err(msg.into());
    }
    let e = crate::pyval::py_strip(s).to_lowercase();
    let short = || crate::pystr_repr(&crate::pystr::clip(s, 60));
    if e.contains('/') || e.contains(':') || digits_dots().is_match(&e) {
        let r = if e.contains('/') { ip_network(&e) } else { ip_address(&e) };
        return r.ok_or_else(|| format!("no_proxy: {} is not a valid IP address or CIDR", short()));
    }
    let probe = e.strip_prefix('.').unwrap_or(&e);
    if !hostname_rx().is_match(probe) {
        return Err(format!("no_proxy: {} is not a hostname, domain, IP address or CIDR", short()));
    }
    Ok(e)
}

fn dedupe(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for x in v {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

fn check_no_proxy(v: Option<&Value>) -> PR<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= MAX_NO_PROXY => Ok(dedupe(a.iter().map(check_no_proxy_entry).collect::<PR<Vec<_>>>()?)),
        _ => Err(format!("no_proxy must be a list of at most {MAX_NO_PROXY} entries")),
    }
}

fn check_selectors(v: Option<&Value>) -> PR<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= MAX_SELECTORS => {
            let mut out = vec![];
            for s in a {
                // items are validated as str by the model already
                let t = s.as_str().unwrap_or("");
                out.push(sr_hosttags::canonical_selector(t).map_err(|e| format!("tag_selectors: {e}"))?);
            }
            Ok(dedupe(out))
        }
        _ => Err(format!("tag_selectors must be a list of at most {MAX_SELECTORS}")),
    }
}

fn check_ids(v: Option<&Value>, what: &str, limit: usize) -> PR<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= limit && a.iter().all(|i| i.as_str().is_some_and(|s| id_rx().is_match(s))) => {
            Ok(dedupe(a.iter().map(|i| i.as_str().unwrap().to_string()).collect()))
        }
        _ => Err(format!("{what} must be a list of ids")),
    }
}

/// `proxy_core.validate`: the stored form of a proxy (Python dict order).
pub fn validate(b: &Map<String, Value>) -> PR<Map<String, Value>> {
    let cred = b.get("credential_id");
    if let Some(c) = cred {
        if !c.is_null() && !c.as_str().is_some_and(|s| id_rx().is_match(s)) {
            return Err("credential_id is invalid".into());
        }
    }
    if let Some(e) = b.get("enabled") {
        if !e.is_boolean() {
            return Err("enabled must be true or false".into());
        }
    }
    let mut m = Map::new();
    m.insert("name".into(), json!(check_name(b.get("name"))?));
    m.insert("url".into(), json!(check_url(b.get("url"))?));
    m.insert("families".into(), json!(check_families(b.get("families"))?));
    m.insert("no_proxy".into(), json!(check_no_proxy(b.get("no_proxy"))?));
    m.insert("credential_id".into(), match cred {
        Some(Value::String(s)) if !s.is_empty() => json!(s),
        _ => Value::Null,
    });
    let mode = match b.get("mode") {
        Some(Value::String(s)) if MODES.contains(&s.as_str()) => s.clone(),
        None => "keep".into(),
        _ => return Err("mode must be keep or rollout".into()),
    };
    m.insert("mode".into(), json!(mode));
    m.insert("group_ids".into(), json!(check_ids(b.get("group_ids"), "group_ids", MAX_GROUPS)?));
    m.insert("tag_selectors".into(), json!(check_selectors(b.get("tag_selectors"))?));
    m.insert("enabled".into(), b.get("enabled").cloned().unwrap_or(json!(true)));
    Ok(m)
}

/// The ProxyIn model (pydantic): returns `model_dump()`.
fn proxy_in(b: crate::fapi::Body_) -> Res<Map<String, Value>> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let name = f.req_str("name", None, Some(40));
    let url = f.req_str("url", None, Some(300));
    let families = f.list_str("families", false, None, Some(3));
    let no_proxy = f.list_str("no_proxy", false, None, Some(MAX_NO_PROXY));
    let cred = f.opt_str_max("credential_id", Some(36));
    let mode = f.def_str("mode", "keep", Some(16));
    let group_ids = f.list_str("group_ids", false, None, Some(MAX_GROUPS));
    let sel = f.list_str("tag_selectors", false, None, Some(MAX_SELECTORS));
    let enabled = f.def_bool("enabled", true);
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let fam_present = obj.contains_key("families");
    let mut m = Map::new();
    m.insert("name".into(), json!(name.unwrap()));
    m.insert("url".into(), json!(url.unwrap()));
    m.insert("families".into(), if fam_present { json!(families.unwrap()) } else { json!(FAMILIES) });
    m.insert("no_proxy".into(), json!(no_proxy.unwrap()));
    m.insert("credential_id".into(), json!(cred.unwrap()));
    m.insert("mode".into(), json!(mode.unwrap()));
    m.insert("group_ids".into(), json!(group_ids.unwrap()));
    m.insert("tag_selectors".into(), json!(sel.unwrap()));
    m.insert("enabled".into(), json!(enabled.unwrap()));
    Ok(m)
}

fn up_err(e: UpstreamError) -> (u16, String) {
    (e.status, e.detail)
}

async fn credential(s: &S, cred_id: &str) -> Result<Value, UpstreamError> {
    clients::call(s, "GET", &s.cfg.inventory_service_url, "inventory-service", &format!("/api/v1/internal/credentials/{cred_id}"), None, None, &[], 30.0).await
}

async fn check(c: &Ctx, payload: &Map<String, Value>) -> Res<Map<String, Value>> {
    let d = match validate(payload) {
        Ok(d) => d,
        Err(m) => return bad(m),
    };
    if let Some(cid) = d.get("credential_id").and_then(|v| v.as_str()) {
        match credential(&c.s, cid).await {
            Err(e) => {
                let (st, detail) = up_err(e);
                if st == 404 {
                    return bad("credential_id: no such credential in the vault");
                }
                return Err(Fail::Http(502, detail));
            }
            Ok(cred) => {
                let ok = cred.get("secret_type").and_then(|v| v.as_str()) == Some("password") && cred.get("username").is_some_and(truthy);
                if !ok {
                    return bad("credential_id must be a username/password credential");
                }
            }
        }
    }
    Ok(d)
}

async fn names(s: &S, ids: BTreeSet<String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for cid in ids {
        let n = match credential(s, &cid).await {
            Ok(v) => v.get("name").filter(|x| truthy(x)).map(py_str).unwrap_or_default(),
            Err(_) => String::new(),
        };
        out.insert(cid, n);
    }
    out
}

// ── which proxy a host uses by default (proxy_core.resolve_defaults & co) ────

async fn tag_members(s: &S, selectors: &[String]) -> Res<BTreeSet<String>> {
    if selectors.is_empty() {
        return Ok(BTreeSet::new());
    }
    let q: Vec<(&str, String)> = selectors.iter().map(|x| ("selectors", x.clone())).collect();
    let mut r = s.http.get(format!("{}/api/v1/internal/host-tag-members", s.cfg.inventory_service_url)).query(&q);
    for (k, v) in s.headers_for("inventory-service", None) {
        r = r.header(k, v);
    }
    let resp = match r.send().await {
        Ok(x) => x,
        Err(_) => return http(502, "inventory-service unreachable"),
    };
    if !resp.status().is_success() {
        return http(502, "inventory-service unreachable");
    }
    let b = resp.bytes().await.map_err(|_| Fail::Http(502, "inventory-service unreachable".into()))?;
    let v = crate::pyval::loads(&b).map_err(|_| Fail::Unhandled)?;
    Ok(match v.get("host_ids") {
        Some(Value::Array(a)) => a.iter().map(py_str).collect(),
        _ => BTreeSet::new(),
    })
}

pub async fn all_proxies(s: &S) -> Res<Vec<Map<String, Value>>> {
    Ok(db::rows(&sqlx::query("SELECT * FROM posture_patch_proxies ORDER BY name").fetch_all(&s.db).await.db()?))
}

async fn members_of(s: &S, proxies: &[Map<String, Value>]) -> Res<BTreeMap<String, BTreeSet<String>>> {
    let mut out = BTreeMap::new();
    for p in proxies {
        if p.get("enabled") == Some(&Value::Bool(false)) {
            continue;
        }
        let gids: BTreeSet<String> = db::arr(p, "group_ids").iter().map(py_str).collect();
        let mut hosts = clients::hosts_in_groups(s, &gids).await?;
        let sel: Vec<String> = db::arr(p, "tag_selectors").iter().map(py_str).collect();
        hosts.extend(tag_members(s, &sel).await?);
        out.insert(db::s(p, "id"), hosts);
    }
    Ok(out)
}

/// host id -> the proxy row it uses by default (alphabetically first enabled name wins).
pub async fn defaults(s: &S, proxies: &[Map<String, Value>]) -> Res<(BTreeMap<String, Map<String, Value>>, BTreeMap<String, Vec<String>>)> {
    let members = members_of(s, proxies).await?;
    let mut sorted: Vec<&Map<String, Value>> = proxies.iter().collect();
    sorted.sort_by_key(|p| db::s(p, "name"));
    let mut by_host: BTreeMap<String, Vec<&Map<String, Value>>> = BTreeMap::new();
    for p in sorted {
        if p.get("enabled") == Some(&Value::Bool(false)) {
            continue;
        }
        if let Some(m) = members.get(&db::s(p, "id")) {
            for hid in m {
                by_host.entry(hid.clone()).or_default().push(p);
            }
        }
    }
    let chosen = by_host.iter().map(|(h, ps)| (h.clone(), ps[0].clone())).collect();
    let conflicts = by_host.iter().filter(|(_, ps)| ps.len() > 1).map(|(h, ps)| (h.clone(), ps.iter().map(|p| db::s(p, "name")).collect())).collect();
    Ok((chosen, conflicts))
}

async fn outputs(c: &Ctx, caller: &Caller, rows: &[Map<String, Value>]) -> Res<Vec<Value>> {
    let repos = db::rows(&sqlx::query("SELECT slug, proxy_id FROM posture_patch_repos WHERE proxy_id IS NOT NULL ORDER BY slug").fetch_all(&c.s.db).await.db()?);
    let cids: BTreeSet<String> = rows.iter().filter_map(|r| db::so(r, "credential_id")).collect();
    let nm = names(&c.s, cids).await;
    let counts: Option<BTreeMap<String, i64>> = async {
        let all = all_proxies(&c.s).await?;
        let (chosen, _) = defaults(&c.s, &all).await?;
        let visible = clients::visible_host_ids(&c.s, caller).await?;
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        for (hid, p) in &chosen {
            if visible.as_ref().is_none_or(|v| v.contains(hid)) {
                *counts.entry(db::s(p, "id")).or_insert(0) += 1;
            }
        }
        Ok::<_, Fail>(counts)
    }
    .await
    .ok();
    // only HTTPException is swallowed in Python; an unhandled error would have propagated (same here for 5xx-unhandled)
    Ok(rows
        .iter()
        .map(|r| {
            let id = db::s(r, "id");
            let cred = db::so(r, "credential_id");
            json!({"id": id, "name": db::s(r, "name"), "url": db::s(r, "url"), "families": db::arr(r, "families"), "no_proxy": db::arr(r, "no_proxy"),
                "credential_id": cred, "credential_name": cred.as_ref().map(|c| nm.get(c).cloned().unwrap_or_default()).unwrap_or_default(),
                "mode": db::s(r, "mode"), "group_ids": db::arr(r, "group_ids"), "tag_selectors": db::arr(r, "tag_selectors"),
                "enabled": db::b(r, "enabled"), "hosts": counts.as_ref().map(|c| json!(c.get(&id).copied().unwrap_or(0))).unwrap_or(Value::Null),
                "mirrors": repos.iter().filter(|x| db::s(x, "proxy_id") == id).map(|x| json!(db::s(x, "slug"))).collect::<Vec<_>>(),
                "updated_at": r.get("updated_at").cloned().unwrap_or(Value::Null)})
        })
        .collect())
}

fn audit_details(d: &Map<String, Value>) -> Value {
    let mut m = Map::new();
    for k in ["name", "url", "families", "no_proxy", "credential_id", "mode", "group_ids", "tag_selectors", "enabled"] {
        m.insert(k.into(), d.get(k).cloned().unwrap_or(Value::Null));
    }
    Value::Object(m)
}

/// credgate.require_use: using a vault credential where the caller could read it.
pub async fn require_use(c: &Ctx, caller: &Caller, cred_id: &str) -> Res<()> {
    if caller.is_admin() {
        let eu = crate::fapi::header_str(&c.headers, "x-elevated-until").unwrap_or_default();
        match sr_elevation::elevation_active(&eu) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(_) => return Err(Fail::Unhandled),
        }
    }
    let r = clients::call(
        &c.s, "GET", &c.s.cfg.inventory_service_url, "inventory-service",
        &format!("/api/v1/internal/credentials/{cred_id}/reveal-authorized"), None, None, &[("user_id", caller.user_id.clone())], 30.0,
    )
    .await;
    match r {
        Err(e) if e.status == 404 => bad("the proxy's login credential is not in the vault"),
        Err(e) => http(502, e.detail),
        Ok(v) => {
            if v.get("authorized") == Some(&Value::Bool(true)) {
                Ok(())
            } else {
                http(403, "not authorized to use this proxy's login credential: it needs the same access as revealing it (request access in Admin → Authorizations, or elevate)")
            }
        }
    }
}

fn cols(d: &Map<String, Value>) -> Vec<(&'static str, Val)> {
    let s = |k: &str| db::s(d, k);
    vec![
        ("name", Val::S(s("name"))),
        ("url", Val::S(s("url"))),
        ("families", Val::J(d["families"].clone())),
        ("no_proxy", Val::J(d["no_proxy"].clone())),
        ("credential_id", Val::OS(db::so(d, "credential_id"))),
        ("mode", Val::S(s("mode"))),
        ("group_ids", Val::J(d["group_ids"].clone())),
        ("tag_selectors", Val::J(d["tag_selectors"].clone())),
        ("enabled", Val::B(db::b(d, "enabled"))),
    ]
}

async fn list_proxies(c: &Ctx) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let rows = all_proxies(&c.s).await?;
    Ok(json_response(200, &Value::Array(outputs(c, &caller, &rows).await?)))
}

async fn create_proxy(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let payload = proxy_in(body)?;
    let d = check(c, &payload).await?;
    if let Some(cid) = d.get("credential_id").and_then(|v| v.as_str()) {
        require_use(c, &caller, cid).await?;
    }
    let id = new_id();
    audit_critical(c, &caller, "posture.patch_proxy.create", "patch_proxy", &id, audit_details(&d)).await?;
    let now = now_utc();
    let mut cl = cols(&d);
    cl.insert(0, ("id", Val::S(id.clone())));
    cl.push(("editor_ids", Val::J(json!([caller.user_id]))));
    cl.push(("created_at", Val::T(now)));
    cl.push(("updated_at", Val::T(now)));
    unique(db::insert(&c.s.db, "posture_patch_proxies", &cl).await, "a proxy with this name")?;
    let row = get(c, "posture_patch_proxies", &id, "proxy").await?;
    Ok(json_response(201, &outputs(c, &caller, &[row]).await?.remove(0)))
}

async fn update_proxy(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let payload = proxy_in(body)?;
    let row = get(c, "posture_patch_proxies", id, "proxy").await?;
    let d = check(c, &payload).await?;
    if let Some(cid) = d.get("credential_id").and_then(|v| v.as_str()) {
        require_use(c, &caller, cid).await?;
    }
    audit_critical(c, &caller, "posture.patch_proxy.update", "patch_proxy", &db::s(&row, "id"), audit_details(&d)).await?;
    let mut cl = cols(&d);
    cl.push(("editor_ids", Val::J(editors(row.get("editor_ids"), &caller.user_id))));
    unique(db::update(&c.s.db, "posture_patch_proxies", "id", id, &cl, &row, true).await, "a proxy with this name")?;
    let row = get(c, "posture_patch_proxies", id, "proxy").await?;
    Ok(json_response(200, &outputs(c, &caller, &[row]).await?.remove(0)))
}

async fn in_use(c: &Ctx, proxy_id: &str) -> Res<String> {
    let slugs: Vec<String> = sqlx::query("SELECT slug FROM posture_patch_repos WHERE proxy_id=$1 ORDER BY slug")
        .bind(proxy_id)
        .fetch_all(&c.s.db)
        .await
        .db()?
        .iter()
        .map(|r| r.get("slug"))
        .collect();
    if let Some(s) = slugs.first() {
        return Ok(format!("mirror {} is reached through this proxy", crate::pystr_repr(s)));
    }
    let live = db::rows(
        &sqlx::query("SELECT * FROM posture_rollouts WHERE status = ANY($1) ORDER BY created_at")
            .bind(crate::patching::LIVE_ROLLOUT.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .fetch_all(&c.s.db)
            .await
            .db()?,
    );
    for r in live {
        let plan = r.get("plan").cloned().unwrap_or(json!({}));
        let plan = if truthy(&plan) { plan } else { json!({}) };
        let cfg_proxy = plan.get("config").filter(|x| truthy(x)).and_then(|c| c.get("proxy")).and_then(|p| p.as_str()).map(String::from);
        let hosts_hit = plan
            .get("hosts")
            .and_then(|h| h.as_array())
            .map(|a| a.iter().any(|h| h.get("proxy").filter(|x| truthy(x)).and_then(|p| p.get("id")).and_then(|i| i.as_str()) == Some(proxy_id)))
            .unwrap_or(false);
        if cfg_proxy.as_deref() == Some(proxy_id) || hosts_hit {
            return Ok(format!("rollout {} uses this proxy", crate::pystr_repr(&db::s(&r, "name"))));
        }
    }
    Ok(String::new())
}

async fn delete_proxy(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let row = get(c, "posture_patch_proxies", id, "proxy").await?;
    let why = in_use(c, id).await?;
    if !why.is_empty() {
        return http(409, format!("the proxy is in use: {why}"));
    }
    audit_critical(c, &caller, "posture.patch_proxy.delete", "patch_proxy", &db::s(&row, "id"), json!({"name": db::s(&row, "name")})).await?;
    sqlx::query("DELETE FROM posture_patch_proxies WHERE id=$1").bind(id).execute(&c.s.db).await.db()?;
    Ok(no_content())
}

pub fn no_content() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = axum::http::StatusCode::NO_CONTENT;
    r
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    Some(match (m, t.strip_prefix("/api/v1/posture").unwrap_or("")) {
        ("GET", "/patch-proxies") => list_proxies(c).await,
        ("POST", "/patch-proxies") => create_proxy(c, raw).await,
        ("PUT", "/patch-proxies/{proxy_id}") => update_proxy(c, &cap[0], raw).await,
        ("DELETE", "/patch-proxies/{proxy_id}") => delete_proxy(c, &cap[0]).await,
        _ => return None,
    })
}
