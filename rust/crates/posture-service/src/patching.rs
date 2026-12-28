//! M3/M4 patching API (app/api/patching.py): mirrors, package operations, windows, baselines,
//! rollouts.

#[path = "patch_util.rs"]
mod patch_util;
#[path = "patch_ops.rs"]
mod patch_ops;
#[path = "patch_windows.rs"]
mod patch_windows;
#[path = "patch_rollouts.rs"]
mod patch_rollouts;

use crate::bodyv::{model_obj, FieldsExt};
use crate::db::{self, Dbx, Val};
use crate::deps;
use crate::fapi::{json_response, Fail, Fields, Res};
use crate::patchutil::{audit_critical, bad, editors, get, new_id, unique};
use crate::pystr::split_ws;
use crate::pyval::py_strip;
use crate::state::now_utc;
use crate::Ctx;
use axum::response::Response;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

pub const LIVE_ROLLOUT: [&str; 4] = ["approved", "running", "paused", "halted"];

/// Python's `\s` (str patterns): Unicode whitespace plus U+001C..U+001F.
const PYS: &str = r"\t\n\x0b\x0c\r \x1c-\x1f\x85\xa0  -     　";

fn lazy(c: &'static OnceLock<Regex>, p: String) -> &'static Regex {
    c.get_or_init(|| Regex::new(&p).expect("regex"))
}
fn slug_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    lazy(&R, r"^[a-z0-9][a-z0-9-]{0,39}$".into())
}
fn url_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    lazy(&R, r"^https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+$-]*)?$".into())
}
fn key_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    lazy(&R, format!(r"^-----BEGIN PGP PUBLIC KEY BLOCK-----[A-Za-z0-9+/=${PYS}:.,()@<>_-]+-----END PGP PUBLIC KEY BLOCK-----[{PYS}]*$").replace("${", "{"))
}
fn suite_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    lazy(&R, r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$".into())
}
fn family_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    lazy(&R, r"^(deb|rpm|zypp)$".into())
}

// ── mirrors ──────────────────────────────────────────────────────────────────

fn repo_in(b: crate::fapi::Body_) -> Res<Map<String, Value>> {
    let obj = model_obj(b)?;
    let mut f = Fields::new(&obj);
    let slug = f.req_str("slug", None, Some(40));
    let family = f.req_str_pat("family", "^(deb|rpm|zypp)$", family_rx(), None, None);
    let base_url = f.req_str("base_url", None, Some(500));
    let suite = f.def_str("suite", "", Some(80));
    let components = f.def_str("components", "", Some(200));
    let gpg_key = f.req_str("gpg_key", None, Some(32768));
    let group_ids = f.list_str("group_ids", false, None, Some(200));
    let enabled = f.def_bool("enabled", true);
    let proxy_id = f.opt_str_max("proxy_id", Some(36));
    if !f.errs.is_empty() {
        return Err(Fail::Validation(f.errs));
    }
    let mut m = Map::new();
    m.insert("slug".into(), json!(slug.unwrap()));
    m.insert("family".into(), json!(family.unwrap()));
    m.insert("base_url".into(), json!(base_url.unwrap()));
    m.insert("suite".into(), json!(suite.unwrap()));
    m.insert("components".into(), json!(components.unwrap()));
    m.insert("gpg_key".into(), json!(gpg_key.unwrap()));
    m.insert("group_ids".into(), json!(group_ids.unwrap()));
    m.insert("enabled".into(), json!(enabled.unwrap()));
    m.insert("proxy_id".into(), json!(proxy_id.unwrap()));
    Ok(m)
}

fn repo_out(r: &Map<String, Value>) -> Value {
    json!({"id": db::s(r, "id"), "slug": db::s(r, "slug"), "family": db::s(r, "family"), "base_url": db::s(r, "base_url"),
        "suite": db::s(r, "suite"), "components": db::s(r, "components"), "gpg_key": db::s(r, "gpg_key"),
        "group_ids": db::arr(r, "group_ids"), "enabled": db::b(r, "enabled"), "proxy_id": db::so(r, "proxy_id"),
        "updated_at": r.get("updated_at").cloned().unwrap_or(Value::Null)})
}

fn check_repo(p: &Map<String, Value>) -> Res<()> {
    let s = |k: &str| db::s(p, k);
    if !slug_rx().is_match(&s("slug")) {
        return bad("slug: lower-case letters, digits and hyphens");
    }
    if !url_rx().is_match(&s("base_url")) {
        return bad("base_url must be a plain http(s) URL without credentials");
    }
    if s("family") == "deb" {
        let suite = s("suite");
        let comps = s("components");
        let cs = split_ws(&comps);
        if !suite_rx().is_match(&suite) || !cs.iter().all(|c| suite_rx().is_match(c)) {
            return bad("a deb repo needs a valid suite and components");
        }
        if !suite.ends_with('/') && cs.is_empty() {
            return bad("a deb repo needs at least one component");
        }
    }
    let key = format!("{}\n", py_strip(&s("gpg_key")));
    if !key_rx().is_match(&key) {
        return bad("an ASCII-armoured OpenPGP public key is required; unsigned mirrors are not supported");
    }
    Ok(())
}

async fn check_repo_proxy(c: &Ctx, p: &Map<String, Value>, caller: &deps::Caller) -> Res<()> {
    let Some(pid) = db::so(p, "proxy_id") else { return Ok(()) };
    let Some(px) = db::get_row(&c.s.db, "posture_patch_proxies", "id", &pid).await? else {
        return bad("proxy_id: no such package proxy");
    };
    if let Some(cid) = db::so(&px, "credential_id") {
        crate::proxies::require_use(c, caller, &cid).await?;
    }
    Ok(())
}

fn repo_cols(p: &Map<String, Value>) -> Vec<(&'static str, Val)> {
    vec![
        ("slug", Val::S(db::s(p, "slug"))),
        ("family", Val::S(db::s(p, "family"))),
        ("base_url", Val::S(db::s(p, "base_url"))),
        ("suite", Val::S(db::s(p, "suite"))),
        ("components", Val::S(db::s(p, "components"))),
        ("gpg_key", Val::S(db::s(p, "gpg_key"))),
        ("group_ids", Val::J(p["group_ids"].clone())),
        ("enabled", Val::B(db::b(p, "enabled"))),
        ("proxy_id", Val::OS(db::so(p, "proxy_id"))),
    ]
}

async fn list_repos(c: &Ctx) -> Res<Response> {
    deps::caller(c)?;
    let rows = db::rows(&sqlx::query("SELECT * FROM posture_patch_repos ORDER BY slug").fetch_all(&c.s.db).await.db()?);
    Ok(json_response(200, &Value::Array(rows.iter().map(repo_out).collect())))
}

async fn create_repo(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = repo_in(body)?;
    check_repo(&p)?;
    check_repo_proxy(c, &p, &caller).await?;
    let id = new_id();
    audit_critical(c, &caller, "posture.patch_repo.create", "patch_repo", &id, json!({"slug": db::s(&p, "slug"), "base_url": db::s(&p, "base_url"), "group_ids": p["group_ids"], "proxy_id": db::so(&p, "proxy_id")})).await?;
    let now = now_utc();
    let mut cl = repo_cols(&p);
    cl.insert(0, ("id", Val::S(id.clone())));
    cl.push(("editor_ids", Val::J(json!([caller.user_id]))));
    cl.push(("created_at", Val::T(now)));
    cl.push(("updated_at", Val::T(now)));
    unique(db::insert(&c.s.db, "posture_patch_repos", &cl).await, "a repo with this slug")?;
    let row = get(c, "posture_patch_repos", &id, "repo").await?;
    Ok(json_response(201, &repo_out(&row)))
}

async fn update_repo(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = crate::bodyv::read(&c.headers, raw)?;
    let caller = deps::fleet_admin(c)?;
    let p = repo_in(body)?;
    let row = get(c, "posture_patch_repos", id, "repo").await?;
    check_repo(&p)?;
    check_repo_proxy(c, &p, &caller).await?;
    audit_critical(c, &caller, "posture.patch_repo.update", "patch_repo", &db::s(&row, "id"), json!({"slug": db::s(&p, "slug"), "base_url": db::s(&p, "base_url"), "group_ids": p["group_ids"], "proxy_id": db::so(&p, "proxy_id")})).await?;
    let mut cl = repo_cols(&p);
    cl.push(("editor_ids", Val::J(editors(row.get("editor_ids"), &caller.user_id))));
    unique(db::update(&c.s.db, "posture_patch_repos", "id", id, &cl, &row, true).await, "a repo with this slug")?;
    let row = get(c, "posture_patch_repos", id, "repo").await?;
    Ok(json_response(200, &repo_out(&row)))
}

async fn delete_repo(c: &Ctx, id: &str) -> Res<Response> {
    let caller = deps::fleet_admin(c)?;
    let row = get(c, "posture_patch_repos", id, "repo").await?;
    audit_critical(c, &caller, "posture.patch_repo.delete", "patch_repo", &db::s(&row, "id"), json!({"slug": db::s(&row, "slug")})).await?;
    sqlx::query("DELETE FROM posture_patch_repos WHERE id=$1").bind(id).execute(&c.s.db).await.db()?;
    Ok(crate::proxies::no_content())
}

pub async fn handle(c: &Ctx, m: &str, t: &str, cap: &[String], raw: &[u8]) -> Option<Res<Response>> {
    Some(match (m, t.strip_prefix("/api/v1/posture").unwrap_or("")) {
        ("GET", "/patch-repos") => list_repos(c).await,
        ("POST", "/patch-repos") => create_repo(c, raw).await,
        ("PUT", "/patch-repos/{repo_id}") => update_repo(c, &cap[0], raw).await,
        ("DELETE", "/patch-repos/{repo_id}") => delete_repo(c, &cap[0]).await,
        ("POST", "/hosts/{host_id}/packages") => patch_ops::package_op(c, &cap[0], raw).await,
        ("POST", "/hosts/{host_id}/reboot") => patch_ops::reboot_host(c, &cap[0], raw).await,
        ("GET", "/package-ops") => patch_ops::list_package_ops(c).await,
        ("GET", "/patch-windows") => patch_windows::list_windows(c).await,
        ("POST", "/patch-windows") => patch_windows::create_window(c, raw).await,
        ("PUT", "/patch-windows/{window_id}") => patch_windows::update_window(c, &cap[0], raw).await,
        ("GET", "/patch-windows/{window_id}/hosts") => patch_windows::window_hosts(c, &cap[0]).await,
        ("DELETE", "/patch-windows/{window_id}") => patch_windows::delete_window(c, &cap[0]).await,
        ("GET", "/patch-baselines") => patch_windows::list_baselines(c).await,
        ("POST", "/patch-baselines") => patch_windows::create_baseline(c, raw).await,
        ("PUT", "/patch-baselines/{baseline_id}") => patch_windows::update_baseline(c, &cap[0], raw).await,
        ("DELETE", "/patch-baselines/{baseline_id}") => patch_windows::delete_baseline(c, &cap[0]).await,
        ("POST", "/patches/preview") => patch_rollouts::preview_rollout(c, raw).await,
        ("POST", "/patches") => patch_rollouts::create_rollout(c, raw).await,
        ("GET", "/patches") => patch_rollouts::list_rollouts(c).await,
        ("GET", "/patches/{rollout_id}") => patch_rollouts::get_rollout(c, &cap[0]).await,
        ("POST", "/patches/{rollout_id}/approve") => patch_rollouts::approve_rollout(c, &cap[0], raw).await,
        ("POST", "/patches/{rollout_id}/reject") => patch_rollouts::decision(c, &cap[0], "reject", raw).await,
        ("POST", "/patches/{rollout_id}/pause") => patch_rollouts::decision(c, &cap[0], "pause", raw).await,
        ("POST", "/patches/{rollout_id}/resume") => patch_rollouts::decision(c, &cap[0], "resume", raw).await,
        ("POST", "/patches/{rollout_id}/cancel") => patch_rollouts::decision(c, &cap[0], "cancel", raw).await,
        ("POST", "/patches/{rollout_id}/hosts/{host_id}/{action}") => patch_rollouts::host_action(c, &cap[0], &cap[1], &cap[2], raw).await,
        ("GET", "/patches/{rollout_id}/evidence") => patch_rollouts::evidence(c, &cap[0]).await,
        _ => return None,
    })
}
