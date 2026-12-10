//! Change requests: the core (app/changes_core.py) -- policy matching, the approval chain,
//! mailed links, mails and the hash-chained audit trail. HTTP lives in changes.rs, the timed
//! work in changes_engine.rs.
//!
//! Contract used by other modules (keep these signatures): activity_name, status_name,
//! add_event, match_policy.

#![allow(dead_code)]

#[path = "chg_apptime.rs"]
pub mod apptime;
#[path = "chg_model.rs"]
pub mod model;

use crate::clients;
use crate::db::{row_map, Dbx};
use crate::fapi::{Fail, Res};
use crate::pystr::{clip, split_ws};
use crate::pyval::{py_strip, truthy};
use crate::state::{AppState, S};
use chrono::{DateTime, SecondsFormat, Utc};
use model::{PyDt, Row};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::BTreeSet;

pub const ACTIVITIES: [&str; 5] = ["reboot", "patching", "policy", "playbook", "manual"];
pub const TYPES: [&str; 3] = ["standard", "normal", "emergency"];
pub const LIVE: [&str; 4] = ["review", "approval", "scheduled", "in_progress"];
pub const TERMINAL: [&str; 4] = ["completed", "failed", "rejected", "cancelled"];
pub const ROLES: [&str; 5] = ["raiser", "owner", "consulted", "approvers", "notify"];
pub const CONSULT_STEP: i64 = -1;

pub fn activity_name(a: &str) -> Option<&'static str> {
    Some(match a {
        "reboot" => "Server reboot",
        "patching" => "Patching rollout",
        "policy" => "Server policy",
        "playbook" => "Playbook run",
        "manual" => "Manual work",
        _ => return None,
    })
}

pub fn status_name(s: &str) -> Option<&'static str> {
    Some(match s {
        "draft" => "Draft",
        "review" => "L3 review",
        "approval" => "Waiting for approval",
        "scheduled" => "Approved, scheduled",
        "in_progress" => "In progress",
        "completed" => "Completed",
        "failed" => "Failed",
        "rejected" => "Rejected",
        "cancelled" => "Cancelled",
        _ => return None,
    })
}

/// `STATUS_NAMES.get(s, s)`.
pub fn status_or(s: &str) -> String {
    status_name(s).map(String::from).unwrap_or_else(|| s.to_string())
}

pub fn activity_names() -> Value {
    json!({"reboot": "Server reboot", "patching": "Patching rollout", "policy": "Server policy",
           "playbook": "Playbook run", "manual": "Manual work"})
}

/// DEFAULT_MAIL_EVENTS, in Python's order.
pub fn default_mail_events() -> Map<String, Value> {
    let a = ["raiser", "owner", "approvers", "notify"];
    let rows: [(&str, &[&str]); 11] = [
        ("submitted", &["raiser", "owner"]),
        ("approved", &["raiser", "owner", "notify"]),
        ("rejected", &["raiser", "owner"]),
        ("proposed", &["raiser", "owner"]),
        ("objection", &["raiser", "owner"]),
        ("reminder", &["raiser"]),
        ("started", &a),
        ("update", &a),
        ("completed", &a),
        ("cancelled", &a),
        ("postponed", &a),
    ];
    rows.iter().map(|(k, v)| (k.to_string(), json!(v))).collect()
}

pub fn mail_event_names() -> Vec<String> {
    default_mail_events().keys().cloned().collect()
}

pub fn update_name(s: &str) -> Option<&'static str> {
    Some(match s {
        "ok" => "On track",
        "warn" => "Delayed",
        "bad" => "Issue",
        "info" => "Info",
        _ => return None,
    })
}

pub fn now() -> PyDt {
    PyDt::now()
}

pub fn risk_for(change_type: &str, users_notice: &str) -> &'static str {
    if change_type == "emergency" || users_notice == "customer" {
        return "high";
    }
    if users_notice == "internal" { "medium" } else { "low" }
}

fn e(s: &str) -> String {
    // html.escape(s, quote=True)
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            _ => o.push(c),
        }
    }
    o
}

pub fn html_escape(s: &str) -> String {
    e(s)
}

/// `str.capitalize()`.
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + &c.as_str().to_lowercase(),
    }
}

// ── audit trail ──────────────────────────────────────────────────────────────

/// `aware(at).isoformat(timespec="microseconds")`.
pub fn iso_us(at: &DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Micros, false)
}

pub fn digest(prev: &str, change_id: i64, at: &DateTime<Utc>, event: &str, by: &str, detail: &str, data: &Value) -> String {
    let body = sr_pyjson::canonical(&json!([prev, change_id, iso_us(at), event, by, detail, data]));
    hex::encode(Sha256::digest(body.as_bytes()))
}

/// Append to the CR's chain (callers hold the CR row). Returns the new event row.
pub async fn add_event(conn: &mut PgConnection, change_id: i64, event: &str, by: &str, detail: &str, data: Option<Value>) -> Res<Map<String, Value>> {
    let last: Option<String> = sqlx::query_scalar("SELECT hash FROM posture_change_events WHERE change_id=$1 ORDER BY id DESC LIMIT 1")
        .bind(change_id)
        .fetch_optional(&mut *conn)
        .await
        .db()?;
    let last = last.unwrap_or_default();
    let at = PyDt::now().utc;
    let data = match data {
        Some(d) if truthy(&d) => d,
        _ => json!({}),
    };
    let (by, detail) = (clip(by, 200), clip(detail, 4000));
    let h = digest(&last, change_id, &at, event, &by, &detail, &data);
    let r = sqlx::query(
        "INSERT INTO posture_change_events (change_id, at, event, \"by\", detail, data, prev_hash, hash) \
         VALUES ($1,$2,$3,$4,$5,$6::text::json,$7,$8) RETURNING *",
    )
    .bind(change_id)
    .bind(at)
    .bind(event)
    .bind(&by)
    .bind(&detail)
    .bind(crate::pyval::dumps_db(&data))
    .bind(&last)
    .bind(&h)
    .fetch_one(conn)
    .await
    .db()?;
    Ok(row_map(&r))
}

/// `verify_chain`: index of the first row that does not fit the chain, or None when intact.
pub fn verify_chain(events: &[Map<String, Value>]) -> Option<usize> {
    let mut prev = String::new();
    for (i, ev) in events.iter().enumerate() {
        let at = model::dt_of(ev.get("at")).map(|d| d.utc);
        let data = ev.get("data").cloned().filter(truthy).unwrap_or_else(|| json!({}));
        let ok = crate::db::s(ev, "prev_hash") == prev
            && at.is_some_and(|at| {
                crate::db::s(ev, "hash")
                    == digest(&prev, crate::db::i(ev, "change_id"), &at, &crate::db::s(ev, "event"), &crate::db::s(ev, "by"), &crate::db::s(ev, "detail"), &data)
            });
        if !ok {
            return Some(i);
        }
        prev = crate::db::s(ev, "hash");
    }
    None
}

// ── policy and people ────────────────────────────────────────────────────────

fn str_set(v: &[Value]) -> BTreeSet<String> {
    v.iter().filter_map(|x| x.as_str().map(String::from)).collect()
}

/// First enabled policy (priority, name) for this activity whose groups cover one of the hosts.
pub async fn match_policy(s: &S, conn: &mut PgConnection, activity: &str, host_ids: &[String]) -> Res<Option<Map<String, Value>>> {
    let rows = sqlx::query("SELECT * FROM posture_change_policies WHERE enabled IS true ORDER BY priority, name")
        .fetch_all(conn)
        .await
        .db()?;
    let hosts: BTreeSet<String> = host_ids.iter().cloned().collect();
    for p in rows.iter().map(row_map) {
        let a = crate::db::s(&p, "activity");
        if a != "any" && a != activity {
            continue;
        }
        let gl = crate::db::arr(&p, "group_ids");
        if !gl.is_empty() {
            let groups = str_set(&gl);
            let members = clients::hosts_in_groups(s, &groups).await?;
            if hosts.is_empty() || hosts.is_disjoint(&members) {
                continue;
            }
        }
        return Ok(Some(p));
    }
    Ok(None)
}

fn who(spec: Option<&Value>) -> (Vec<Value>, Vec<Value>) {
    let get = |k: &str| match spec.and_then(|s| s.get(k)) {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    (get("user_ids"), get("group_ids"))
}

pub fn person(u: &Value) -> Value {
    let name = [u.get("display_name"), u.get("username")]
        .into_iter()
        .flatten()
        .find(|v| truthy(v))
        .cloned()
        .unwrap_or_else(|| json!(""));
    let email = u.get("email").filter(|v| truthy(v)).cloned().unwrap_or_else(|| json!(""));
    json!({"id": u.get("id").cloned().unwrap_or(Value::Null), "name": name, "email": email})
}

fn upstream_fail(e: clients::UpstreamError) -> Fail {
    tracing::error!(target: "app.changes_core", "upstream call failed: {}", e.detail);
    Fail::Unhandled
}

/// `clients.resolve_people`: active users named directly or via user groups.
pub async fn resolve_people(s: &AppState, user_ids: &[Value], group_ids: &[Value]) -> Res<Vec<Value>> {
    if user_ids.is_empty() && group_ids.is_empty() {
        return Ok(vec![]);
    }
    let body = json!({"user_ids": user_ids, "group_ids": group_ids});
    let d = clients::call(s, "POST", &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/people/resolve", None, Some(&body), &[], 10.0)
        .await
        .map_err(upstream_fail)?;
    Ok(match d.get("users") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    })
}

pub async fn people_directory(s: &AppState) -> Result<Value, clients::UpstreamError> {
    clients::call(s, "GET", &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/people/directory", None, None, &[], 10.0).await
}

pub async fn send_mail(s: &AppState, to: &[String], subject: &str, body: &str, html: &str) -> Value {
    if to.is_empty() {
        return json!({"sent": [], "failed": [], "configured": true});
    }
    let b = json!({"to": to, "subject": subject, "body": body, "html": html});
    match clients::call(s, "POST", &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/mail/send", None, Some(&b), &[], 60.0).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(target: "app.clients", "change mail failed: {}", e.detail);
            json!({"sent": [], "failed": to, "configured": true, "error": e.detail})
        }
    }
}

pub async fn platform_settings(s: &AppState) -> Value {
    match clients::call(s, "GET", &s.cfg.identity_service_url, "identity-service", "/api/v1/internal/settings/platform", None, None, &[], 5.0).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(target: "app.clients", "platform settings unavailable: {}", e.detail);
            json!({})
        }
    }
}

/// `clients.notify`: best effort.
pub async fn notify(s: &AppState, user_id: Option<&Value>, severity: &str, title: &str, message: &str, source_id: &str, source_type: &str) {
    let b = json!({"user_id": user_id.cloned().unwrap_or(Value::Null), "severity": severity, "title": clip(title, 300),
                   "message": clip(message, 2000), "source_type": source_type, "source_id": source_id});
    if let Err(e) = clients::call(s, "POST", &s.cfg.automation_service_url, "automation-service", "/api/v1/internal/notifications", None, Some(&b), &[], 30.0).await {
        tracing::error!(target: "app.clients", "notification failed: {}", e.detail);
    }
}

async fn resolve(s: &AppState, spec: Option<&Value>) -> Res<Vec<Value>> {
    let (u, g) = who(spec);
    Ok(resolve_people(s, &u, &g).await?.iter().map(person).collect())
}

/// Resolve the policy's roles to people now.
pub async fn freeze_people(s: &AppState, policy: Option<&Map<String, Value>>, raised_by: &Value, owner_id: &Value) -> Res<Value> {
    let raiser = resolve_people(s, std::slice::from_ref(raised_by), &[]).await?;
    let owner = if truthy(owner_id) { resolve_people(s, std::slice::from_ref(owner_id), &[]).await? } else { vec![] };
    let mut people = Map::new();
    people.insert("raiser".into(), Value::Array(raiser.iter().map(person).collect()));
    people.insert("owner".into(), Value::Array(owner.iter().map(person).collect()));
    people.insert("consulted".into(), json!([]));
    people.insert("steps".into(), json!([]));
    people.insert("notify".into(), json!([]));
    let mut me = default_mail_events();
    let Some(p) = policy else {
        people.insert("mail_events".into(), Value::Object(me));
        return Ok(Value::Object(people));
    };
    people.insert("consulted".into(), Value::Array(resolve(s, p.get("consulted")).await?));
    people.insert("notify".into(), Value::Array(resolve(s, p.get("notify")).await?));
    let mut steps = vec![];
    for (i, step) in crate::db::arr(p, "approver_steps").iter().enumerate() {
        let users = resolve(s, Some(step)).await?;
        let name = step.get("name").filter(|v| truthy(v)).cloned().unwrap_or_else(|| json!(format!("Approver {}", i + 1)));
        steps.push(json!({"name": name, "users": users}));
    }
    people.insert("steps".into(), Value::Array(steps));
    if let Some(Value::Object(pm)) = p.get("mail_events") {
        if !pm.is_empty() {
            for (k, v) in pm {
                if me.contains_key(k) {
                    let roles: Vec<Value> = match v {
                        Value::Array(a) => a.iter().filter(|r| r.as_str().is_some_and(|r| ROLES.contains(&r))).cloned().collect(),
                        _ => vec![],
                    };
                    me.insert(k.clone(), Value::Array(roles));
                }
            }
        }
    }
    people.insert("mail_events".into(), Value::Object(me));
    Ok(Value::Object(people))
}

pub fn role_people(cr: &Row, role: &str) -> Vec<Value> {
    let p = cr.get("people");
    let list = |v: Option<&Value>| match v {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    if role == "approvers" {
        return list(p.get("steps")).iter().flat_map(|s| list(s.get("users"))).collect();
    }
    list(p.get(role))
}

fn uid(u: &Value) -> String {
    u.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

pub fn uname(u: &Value) -> String {
    match u.get("name") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => crate::pyval::py_str(v),
        None => String::new(),
    }
}

pub fn is_raiser_side(cr: &Row, user_id: &str) -> bool {
    cr.s("raised_by") == user_id || cr.get("owner_id").as_str() == Some(user_id)
}

pub fn steps_of(cr: &Row) -> Vec<Value> {
    match cr.get("people").get("steps") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    }
}

/// A person on that step (or on the consult list), never the raiser or owner.
pub fn may_decide(cr: &Row, step: i64, user_id: &str) -> bool {
    if is_raiser_side(cr, user_id) {
        return false;
    }
    if step == CONSULT_STEP {
        return role_people(cr, "consulted").iter().any(|u| uid(u) == user_id);
    }
    let steps = steps_of(cr);
    step >= 0
        && (step as usize) < steps.len()
        && match steps[step as usize].get("users") {
            Some(Value::Array(us)) => us.iter().any(|u| uid(u) == user_id),
            _ => false,
        }
}

pub async fn check_raiser(s: &AppState, policy: Option<&Map<String, Value>>, user_id: &str) -> Res<bool> {
    let Some(p) = policy else { return Ok(true) };
    let (u, g) = who(p.get("raisers"));
    if u.is_empty() && g.is_empty() {
        return Ok(true);
    }
    Ok(resolve_people(s, &u, &g).await?.iter().any(|x| uid(x) == user_id))
}

// ── mail ─────────────────────────────────────────────────────────────────────

pub async fn app_url(s: &AppState) -> String {
    let v = platform_settings(s).await;
    let u = v.get("app_public_url").filter(|x| truthy(x)).map(crate::pyval::py_str).unwrap_or_default();
    u.trim_end_matches('/').to_string()
}

pub fn subject(cr: &Row) -> String {
    clip(&format!("CR #{} || {}", cr.i("id"), split_ws(&cr.s("title")).join(" ")), 300)
}

pub fn activity_time(cr: &Row) -> String {
    apptime::fmt_range(cr.dt("planned_start").map(|d| d.utc).as_ref(), cr.dt("planned_end").map(|d| d.utc).as_ref())
}

pub fn fields(cr: &Row) -> Vec<(&'static str, String)> {
    let owner = {
        let on = cr.s("owner_name");
        if !on.is_empty() {
            on
        } else {
            let first = role_people(cr, "owner").first().map(uname).unwrap_or_default();
            if !first.is_empty() { first } else { cr.s("raised_by_name") }
        }
    };
    let dr = cr.b("downtime_required");
    let downtime = if dr && !py_strip(&cr.s("downtime")).is_empty() { cr.s("downtime") } else if dr { "Yes".into() } else { "NA".into() };
    let at = activity_time(cr);
    vec![
        ("Purpose", cr.s("purpose")),
        ("Downtime", downtime),
        ("Risk", format!("{} \u{b7} {} change", capitalize(&cr.s("risk")), capitalize(&cr.s("change_type")))),
        ("Activity Time", if at.is_empty() { "Not set".into() } else { at }),
        ("Plan", cr.s("plan")),
        ("Rollback", cr.s("rollback")),
        ("Owner", owner),
    ]
}

#[derive(Default)]
pub struct Mail {
    pub status_line: String,
    pub roles: Option<Vec<String>>,
    pub to: Option<Vec<Value>>,
    pub extra_html: String,
    pub extra_text: String,
    pub links: Vec<(String, String, String)>,
    pub footer: String,
    pub base: Option<String>,
    pub no_bell: bool,
}

pub fn render(cr: &Row, base: &str, m: &Mail) -> (String, String) {
    let id = cr.i("id");
    let url = if base.is_empty() { String::new() } else { format!("{base}/#/changes/{id}") };
    let rows = fields(cr);
    let mut text = vec![format!("#{id} {}", cr.s("title")) + &if url.is_empty() { String::new() } else { format!("  <{url}>") }, String::new(), m.status_line.clone(), String::new()];
    for (k, v) in &rows {
        let v = py_strip(v);
        let v = if v.is_empty() { "-" } else { v };
        text.push(format!("{k}: ") + &v.replace('\n', "\n    "));
    }
    if !m.extra_text.is_empty() {
        text.push(String::new());
        text.push(m.extra_text.clone());
    }
    for (label, href, _) in &m.links {
        text.push(String::new());
        text.push(format!("{label}: {href}"));
    }
    if !m.footer.is_empty() {
        text.push(String::new());
        text.push(m.footer.clone());
    }
    let head = if url.is_empty() { format!("#{id}") } else { format!("<a href=\"{}\" style=\"color:#2459C9\">#{id}</a>", e(&url)) };
    let kv: String = rows
        .iter()
        .map(|(k, v)| {
            let v = py_strip(v);
            format!(
                "<tr><td style=\"padding:7px 12px;background:#F8FAFC;color:#536074;font-weight:600;vertical-align:top;white-space:nowrap;border-bottom:1px solid #EEF1F5\">{}</td><td style=\"padding:7px 12px;border-bottom:1px solid #EEF1F5;white-space:pre-line\">{}</td></tr>",
                e(k),
                e(if v.is_empty() { "-" } else { v })
            )
        })
        .collect();
    let color = |k: &str| match k {
        "approve" => "#1C7A4C",
        "reject" => "#B02F34",
        "primary" => "#2459C9",
        "plain" => "#334155",
        _ => "#2459C9",
    };
    let buttons: String = m
        .links
        .iter()
        .map(|(label, href, kind)| {
            format!(
                "<a href=\"{}\" style=\"display:inline-block;margin:0 8px 8px 0;padding:10px 18px;border-radius:7px;background:{};color:#fff;font-weight:600;text-decoration:none\">{}</a>",
                e(href),
                color(kind),
                e(label)
            )
        })
        .collect();
    let mut html = format!(
        "<div style=\"font-family:Inter,Segoe UI,Arial,sans-serif;color:#111827;font-size:14px;max-width:680px\"><p style=\"font-size:17px;font-weight:700;margin:0 0 10px\">{head} {}</p><p style=\"margin:0 0 14px;color:#334155\">{}</p><table style=\"border-collapse:collapse;border:1px solid #E3E8EF;width:100%;font-size:13.5px\">{kv}</table>{}",
        e(&cr.s("title")),
        e(&m.status_line),
        m.extra_html
    );
    if !buttons.is_empty() {
        html.push_str(&format!("<p style=\"margin:18px 0 0\">{buttons}</p>"));
    }
    if !m.footer.is_empty() {
        html.push_str(&format!("<p style=\"margin:16px 0 0;font-size:12px;color:#536074\">{}</p>", e(&m.footer)));
    }
    html.push_str("</div>");
    (text.join("\n"), html)
}

fn mail_roles(cr: &Row, kind: &str) -> Vec<String> {
    let me = cr.get("people").get("mail_events").filter(|v| truthy(v)).cloned().unwrap_or_else(|| Value::Object(default_mail_events()));
    match me.get(kind) {
        Some(Value::Array(a)) => a.iter().map(crate::pyval::py_str).collect(),
        _ => vec![],
    }
}

fn dedupe(cr: &Row, roles: &[String]) -> Vec<Value> {
    let mut seen: Vec<(String, Value)> = vec![];
    for r in roles {
        for u in role_people(cr, r) {
            let id = uid(&u);
            if !seen.iter().any(|(k, _)| *k == id) {
                seen.push((id, u));
            }
        }
    }
    seen.into_iter().map(|(_, u)| u).collect()
}

/// Mail the CR to the people in `roles` (default: the policy's list for `kind`) or to `to`;
/// also ring their bell. Never fails on mail problems.
pub async fn send(s: &AppState, conn: &mut PgConnection, cr: &Row, kind: &str, m: Mail) -> Res<()> {
    let to = match &m.to {
        Some(t) => t.clone(),
        None => {
            let roles = m.roles.clone().unwrap_or_else(|| mail_roles(cr, kind));
            dedupe(cr, &roles)
        }
    };
    if to.is_empty() {
        return Ok(());
    }
    let base = match &m.base {
        Some(b) => b.clone(),
        None => app_url(s).await,
    };
    let (text, html) = render(cr, &base, &m);
    let has_mail = |u: &Value| u.get("email").is_some_and(truthy);
    let emails: Vec<String> = to.iter().filter(|u| has_mail(u)).map(|u| crate::pyval::py_str(&u["email"])).collect();
    let subj = subject(cr);
    let res = if emails.is_empty() { json!({"sent": [], "failed": []}) } else { send_mail(s, &emails, &subj, &text, &html).await };
    let no_mail: Vec<String> = to.iter().filter(|u| !has_mail(u)).map(uname).collect();
    let configured = res.get("configured").map(truthy).unwrap_or(true);
    let detail = if !configured {
        clip(&format!("mail is not set up \u{b7} {}", to.iter().map(uname).collect::<Vec<_>>().join(", ")), 1500)
    } else {
        let mut parts = vec![clip(&to.iter().filter(|u| has_mail(u)).map(uname).collect::<Vec<_>>().join(", "), 1500)];
        if !no_mail.is_empty() {
            parts.push(clip(&format!("no mail address: {}", no_mail.join(", ")), 400));
        }
        parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" \u{b7} ")
    };
    let n = |k: &str| match res.get(k) {
        Some(Value::Array(a)) => a.len() as i64,
        Some(Value::String(x)) => x.chars().count() as i64,
        Some(Value::Object(o)) => o.len() as i64,
        _ => 0,
    };
    sqlx::query("INSERT INTO posture_change_mails (change_id, kind, subject, sent, failed, detail, at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(cr.i("id"))
        .bind(kind)
        .bind(&subj)
        .bind(n("sent") as i32)
        .bind(n("failed") as i32)
        .bind(&detail)
        .bind(PyDt::now().utc)
        .execute(&mut *conn)
        .await
        .db()?;
    if !m.no_bell {
        let sev = if kind == "rejected" || kind == "objection" { "critical" } else { "info" };
        let title = clip(&format!("{subj} \u{b7} {}", m.status_line), 300);
        for u in &to {
            notify(s, u.get("id"), sev, &title, &m.status_line, &cr.i("id").to_string(), "change_request").await;
        }
    }
    Ok(())
}

// ── links ────────────────────────────────────────────────────────────────────

fn action_label(a: &str) -> &'static str {
    match a {
        "approve" => "Approve",
        "reject" => "Reject",
        "propose" => "Propose new time",
        "no_objection" => "No objection",
        _ => "Object",
    }
}

fn token_urlsafe32() -> String {
    use base64::Engine;
    let mut b = [0u8; 32];
    for chunk in b.chunks_mut(16) {
        chunk.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub async fn issue_links(conn: &mut PgConnection, cr: &Row, step: i64, user: &Value, actions: &[&str], hours: i64, base: &str) -> Res<Vec<(String, String, String)>> {
    let expires = PyDt::now().utc + chrono::Duration::hours(hours.max(1));
    let mut out = vec![];
    for a in actions {
        let raw = token_urlsafe32();
        sqlx::query(
            "INSERT INTO posture_change_tokens (id, change_id, revision, step, user_id, action, token_hash, expires_at, used_at, created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL,$9)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(cr.i("id"))
        .bind(cr.i("revision") as i32)
        .bind(step as i32)
        .bind(uid(user))
        .bind(*a)
        .bind(sha256_hex(&raw))
        .bind(expires)
        .bind(PyDt::now().utc)
        .execute(&mut *conn)
        .await
        .db()?;
        let kind = match *a {
            "approve" | "no_objection" => "approve",
            "reject" | "objection" => "reject",
            _ => "plain",
        };
        if !base.is_empty() {
            out.push((action_label(a).to_string(), format!("{base}/api/v1/changes/email-action?token={raw}"), kind.to_string()));
        }
    }
    Ok(out)
}

pub async fn burn_links(conn: &mut PgConnection, change_id: i64, step: Option<i64>, user_id: Option<&str>) -> Res<()> {
    let mut sql = String::from("UPDATE posture_change_tokens SET used_at=$1 WHERE change_id=$2 AND used_at IS NULL");
    if step.is_some() {
        sql.push_str(" AND step=$3");
    }
    if user_id.is_some() {
        sql.push_str(if step.is_some() { " AND user_id=$4" } else { " AND user_id=$3" });
    }
    let mut q = sqlx::query(&sql).bind(PyDt::now().utc).bind(change_id);
    if let Some(st) = step {
        q = q.bind(st as i32);
    }
    if let Some(u) = user_id {
        q = q.bind(u.to_string());
    }
    q.execute(conn).await.db()?;
    Ok(())
}

pub async fn get_policy(conn: &mut PgConnection, id: &str) -> Res<Option<Map<String, Value>>> {
    let r = sqlx::query("SELECT * FROM posture_change_policies WHERE id=$1").bind(id).fetch_optional(conn).await.db()?;
    Ok(r.map(|r| row_map(&r)))
}

async fn policy_of(conn: &mut PgConnection, cr: &Row) -> Res<Option<Map<String, Value>>> {
    match cr.so("policy_id").filter(|p| !p.is_empty()) {
        Some(p) => get_policy(conn, &p).await,
        None => Ok(None),
    }
}

fn link_footer(h: i64) -> String {
    format!("Each link works once, only for you, and only for this version of the CR. It opens a page where you confirm; nothing happens on the click alone. Links expire after {h} h or when the CR changes.")
}

pub async fn ask_consulted(s: &AppState, conn: &mut PgConnection, cr: &mut Row) -> Res<()> {
    let policy = policy_of(conn, cr).await?;
    let hours = policy.as_ref().map(|p| crate::db::i(p, "consult_hours")).unwrap_or(24);
    cr.set("status", json!("review"));
    cr.set("current_step", json!(CONSULT_STEP));
    cr.set_dt("review_until", Some(PyDt::utc(PyDt::now().utc + chrono::Duration::hours(hours))));
    let base = app_url(s).await;
    let names: Vec<String> = role_people(cr, "consulted").iter().map(uname).collect();
    add_event(conn, cr.i("id"), "review_requested", "SeyalRun", &format!("L3 asked: {}", names.join(", ")), None).await?;
    for u in role_people(cr, "consulted") {
        if is_raiser_side(cr, &uid(&u)) {
            continue;
        }
        let links = issue_links(conn, cr, CONSULT_STEP, &u, &["no_objection", "objection"], hours, &base).await?;
        send(s, conn, cr, "review", Mail {
            to: Some(vec![u.clone()]),
            links,
            base: Some(base.clone()),
            status_line: format!("Review requested: please answer within {hours} h. No answer counts as no objection."),
            footer: link_footer(hours),
            ..Default::default()
        })
        .await?;
    }
    Ok(())
}

pub fn ask_step<'a>(s: &'a AppState, conn: &'a mut PgConnection, cr: &'a mut Row, step: i64) -> std::pin::Pin<Box<dyn std::future::Future<Output = Res<()>> + Send + 'a>> {
    Box::pin(async move {
        let steps = steps_of(cr);
        if step >= steps.len() as i64 {
            return approved(s, conn, cr).await;
        }
        let policy = policy_of(conn, cr).await?;
        let hours = policy.as_ref().map(|p| crate::db::i(p, "expiry_hours")).unwrap_or(72);
        let st = &steps[step as usize];
        let name = st.get("name").filter(|v| truthy(v)).map(crate::pyval::py_str).unwrap_or_else(|| format!("Approver {}", step + 1));
        if cr.s("status") != "in_progress" {
            cr.set("status", json!("approval"));
        }
        cr.set("current_step", json!(step));
        let base = app_url(s).await;
        let deciders: Vec<Value> = match st.get("users") {
            Some(Value::Array(a)) => a.iter().filter(|u| !is_raiser_side(cr, &uid(u))).cloned().collect(),
            _ => vec![],
        };
        let dn: Vec<String> = deciders.iter().map(uname).collect();
        let who = if dn.join(", ").is_empty() { "nobody".to_string() } else { dn.join(", ") };
        add_event(conn, cr.i("id"), "approval_requested", "SeyalRun", &format!("Step {} \u{b7} {name}: {who}", step + 1), None).await?;
        if deciders.is_empty() {
            cr.set("status_reason", json!(format!("Step {} ({name}) has nobody who may approve; fix the CR policy, then resend", step + 1)));
            return Ok(());
        }
        let after = cr.s("change_type") == "emergency";
        for u in deciders {
            let actions: &[&str] = if after { &["approve", "reject"] } else { &["approve", "reject", "propose"] };
            let links = issue_links(conn, cr, step, &u, actions, hours, &base).await?;
            let line = if after {
                format!("Emergency change, already running: please approve or reject it afterwards ({name}).")
            } else {
                format!("Your approval is requested ({name}, step {} of {}).", step + 1, steps.len())
            };
            send(s, conn, cr, "approval", Mail { to: Some(vec![u.clone()]), links, base: Some(base.clone()), status_line: line, footer: link_footer(hours), ..Default::default() }).await?;
        }
        Ok(())
    })
}

fn merge_result(cr: &mut Row, k: &str, v: Value) {
    let mut r = match cr.get("result") {
        Value::Object(o) => o.clone(),
        _ => Map::new(),
    };
    r.insert(k.into(), v);
    cr.set("result", Value::Object(r));
}

pub async fn approved(s: &AppState, conn: &mut PgConnection, cr: &mut Row) -> Res<()> {
    cr.set_dt("approved_at", Some(PyDt::now()));
    cr.set("status_reason", json!(""));
    if cr.s("status") == "in_progress" {
        merge_result(cr, "approved_after", json!(true));
        add_event(conn, cr.i("id"), "approved_after", "SeyalRun", "every approval step agreed", None).await?;
        send(s, conn, cr, "approved", Mail { status_line: "Emergency change approved afterwards by every approver.".into(), ..Default::default() }).await?;
        return Ok(());
    }
    cr.set("status", json!("scheduled"));
    add_event(conn, cr.i("id"), "approved", "SeyalRun", "every approval step agreed; scheduled", None).await?;
    let at = activity_time(cr);
    let line = format!("Approved. Scheduled for {}.", if at.is_empty() { "the planned time".to_string() } else { at });
    send(s, conn, cr, "approved", Mail { status_line: line, ..Default::default() }).await?;
    approve_linked_rollout(conn, cr).await
}

pub async fn approve_linked_rollout(conn: &mut PgConnection, cr: &Row) -> Res<()> {
    let Some(rid) = cr.so("linked_rollout_id").filter(|x| !x.is_empty()) else { return Ok(()) };
    let Some(mut r) = model::load(conn, "posture_rollouts", model::ROLLOUT_COLS, &json!(rid), false, false).await? else { return Ok(()) };
    if r.s("status") != "pending_approval" {
        return Ok(());
    }
    let cr_hosts: BTreeSet<String> = match cr.get("host_ids") {
        Value::Array(a) => str_set(a),
        _ => BTreeSet::new(),
    };
    let plan_hosts = match r.get("plan").get("hosts") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    let uncovered: Vec<String> = plan_hosts
        .iter()
        .filter(|h| !h.get("host_id").and_then(|x| x.as_str()).is_some_and(|x| cr_hosts.contains(x)))
        .map(|h| {
            let v = h.get("hostname").filter(|v| truthy(v)).or_else(|| h.get("host_id")).cloned().unwrap_or(Value::Null);
            crate::pyval::py_str(&v)
        })
        .collect();
    let cid = cr.i("id");
    if !uncovered.is_empty() {
        let list: Vec<String> = uncovered.into_iter().take(10).collect();
        add_event(conn, cid, "rollout_not_approved", "SeyalRun", &format!("patch rollout {} has hosts the CR does not name: {}", r.s("name"), list.join(", ")), None).await?;
        return Ok(());
    }
    let last = sqlx::query("SELECT * FROM posture_change_decisions WHERE change_id=$1 AND revision=$2 AND decision='approve' ORDER BY at DESC LIMIT 1")
        .bind(cid)
        .bind(cr.i("revision") as i32)
        .fetch_optional(&mut *conn)
        .await
        .db()?
        .map(|x| row_map(&x));
    r.set("status", json!("approved"));
    r.set_dt("approved_at", Some(PyDt::now()));
    let mut excluded: Vec<String> = vec![r.s("created_by")];
    if let Value::Array(a) = r.get("accountable_ids") {
        excluded.extend(a.iter().filter_map(|x| x.as_str().map(String::from)));
    }
    let approved_by = match &last {
        Some(l) if !excluded.contains(&crate::db::s(l, "user_id")) => json!(crate::db::s(l, "user_id")),
        _ => Value::Null,
    };
    r.set("approved_by", approved_by);
    let abn = format!("CR #{cid}") + &last.as_ref().map(|l| format!(" \u{b7} {}", crate::db::s(l, "user_name"))).unwrap_or_default();
    r.set("approved_by_name", json!(abn));
    r.flush(conn).await?;
    crate::rollout_engine::add_event(conn, &r.s("id"), "approved", None, &abn, &format!("approved through change request #{cid}")).await?;
    add_event(conn, cid, "rollout_approved", "SeyalRun", &format!("patch rollout {} approved", r.s("name")), None).await?;
    Ok(())
}

pub async fn submit(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str) -> Res<()> {
    let policy = policy_of(conn, cr).await?;
    let people = freeze_people(s, policy.as_ref(), &cr.get("raised_by").clone(), &cr.get("owner_id").clone()).await?;
    cr.set("people", people);
    cr.set_dt("submitted_at", Some(PyDt::now()));
    cr.set("status_reason", json!(""));
    cr.set_dt("approved_at", None);
    let ct = cr.s("change_type");
    let mut data = Map::new();
    data.insert("revision".into(), json!(cr.i("revision")));
    data.insert("policy".into(), policy.as_ref().map(|p| json!(crate::db::s(p, "name"))).unwrap_or(Value::Null));
    add_event(conn, cr.i("id"), "submitted", by, &format!("{ct} change \u{b7} revision {}", cr.i("revision")), Some(Value::Object(data))).await?;
    let line = if ct == "normal" && !role_people(cr, "consulted").is_empty() {
        format!("Raised by {}: L3 review", cr.s("raised_by_name"))
    } else {
        format!("Raised by {}.", cr.s("raised_by_name"))
    };
    send(s, conn, cr, "submitted", Mail { status_line: line, ..Default::default() }).await?;
    if ct == "standard" {
        cr.set("status", json!("scheduled"));
        cr.set_dt("approved_at", Some(PyDt::now()));
        add_event(conn, cr.i("id"), "approved", "SeyalRun", "Standard change: pre-approved", None).await?;
        approve_linked_rollout(conn, cr).await?;
        return Ok(());
    }
    if ct == "emergency" {
        cr.set("status", json!("in_progress"));
        cr.set_dt("started_at", Some(PyDt::now()));
        add_event(conn, cr.i("id"), "started", by, "Emergency change: runs now, approved afterwards", None).await?;
        let t = apptime::fmt(cr.dt("started_at").map(|d| d.utc).as_ref(), "%H:%M");
        send(s, conn, cr, "started", Mail { status_line: format!("Emergency change started at {t}."), ..Default::default() }).await?;
        return ask_step(s, conn, cr, 0).await;
    }
    if role_people(cr, "consulted").iter().any(|u| !is_raiser_side(cr, &uid(u))) {
        ask_consulted(s, conn, cr).await
    } else {
        ask_step(s, conn, cr, 0).await
    }
}

/// After an edit or a postpone: a new revision, so every old link is void.
pub async fn resubmit(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str, why: &str) -> Res<()> {
    burn_links(conn, cr.i("id"), None, None).await?;
    let rev = cr.i("revision") + 1;
    cr.set("revision", json!(rev));
    cr.set_dt("reminded_at", None);
    add_event(conn, cr.i("id"), "revised", by, why, Some(json!({"revision": rev}))).await?;
    submit(s, conn, cr, by).await
}

/// One person's decision. Returns the message for the confirm page.
pub async fn decide(s: &AppState, conn: &mut PgConnection, cr: &mut Row, tok: &Map<String, Value>, user: &Value, note: &str, proposed: Option<PyDt>, via: &str) -> Res<String> {
    let name = {
        let n = uname(user);
        if n.is_empty() { uid(user) } else { n }
    };
    let step = crate::db::i(tok, "step");
    let action = crate::db::s(tok, "action");
    let cid = cr.i("id");
    sqlx::query(
        "INSERT INTO posture_change_decisions (id, change_id, revision, step, user_id, user_name, decision, note, proposed_start, via, at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(cid)
    .bind(cr.i("revision") as i32)
    .bind(step as i32)
    .bind(uid(user))
    .bind(&name)
    .bind(&action)
    .bind(clip(note, 2000))
    .bind(proposed.map(|p| p.utc))
    .bind(via)
    .bind(PyDt::now().utc)
    .execute(&mut *conn)
    .await
    .db()?;
    let note_html = |label: &str| if note.is_empty() { String::new() } else { format!("<p style=\"margin:14px 0 0\"><b>{label}:</b> {}</p>", e(note)) };
    if step == CONSULT_STEP {
        burn_links(conn, cid, Some(CONSULT_STEP), None).await?;
        if action == "objection" {
            cr.set("status", json!("draft"));
            cr.set("status_reason", json!(clip(&format!("L3 objection by {name}: {note}"), 2000)));
            add_event(conn, cid, "objection", &name, if note.is_empty() { "objected" } else { note }, None).await?;
            send(s, conn, cr, "objection", Mail {
                status_line: format!("{name} (L3) objected. Edit the CR and submit it again."),
                extra_text: if note.is_empty() { String::new() } else { format!("Note: {note}") },
                extra_html: note_html("Note"),
                ..Default::default()
            })
            .await?;
            return Ok("Your objection is recorded. The raiser has been told.".into());
        }
        add_event(conn, cid, "no_objection", &name, note, None).await?;
        ask_step(s, conn, cr, 0).await?;
        return Ok("Thank you. No objection recorded; the CR goes on to approval.".into());
    }
    let steps = steps_of(cr);
    let step_name = if (step as usize) < steps.len() && step >= 0 {
        match steps[step as usize].get("name") {
            Some(Value::String(x)) => x.clone(),
            Some(Value::Null) | None => "None".into(),
            Some(v) => crate::pyval::py_str(v),
        }
    } else {
        format!("step {}", step + 1)
    };
    let with_note = |base: &str| if note.is_empty() { base.to_string() } else { format!("{base}: {note}") };
    if action == "approve" {
        burn_links(conn, cid, Some(step), None).await?;
        add_event(conn, cid, "step_approved", &name, &with_note(&step_name), Some(json!({"step": step, "via": via}))).await?;
        ask_step(s, conn, cr, step + 1).await?;
        return Ok("Approved. Thank you.".into());
    }
    if action == "reject" {
        burn_links(conn, cid, None, None).await?;
        if cr.s("status") == "in_progress" {
            merge_result(cr, "rejected_after", json!(true));
            cr.set("status_reason", json!(clip(&format!("Rejected afterwards by {name}: {note}"), 2000)));
        } else {
            cr.set("status", json!("rejected"));
            cr.set("status_reason", json!(clip(&format!("Rejected by {name}: {note}"), 2000)));
            cr.set_dt("finished_at", Some(PyDt::now()));
        }
        add_event(conn, cid, "rejected", &name, &with_note(&step_name), Some(json!({"step": step, "via": via}))).await?;
        send(s, conn, cr, "rejected", Mail {
            status_line: format!("Rejected by {name} ({step_name})."),
            extra_text: if note.is_empty() { String::new() } else { format!("Reason: {note}") },
            extra_html: note_html("Reason"),
            ..Default::default()
        })
        .await?;
        cancel_linked_rollout(conn, cr, &format!("change request #{cid} was rejected")).await?;
        return Ok("Rejected. The raiser has been told.".into());
    }
    // propose
    burn_links(conn, cid, Some(step), Some(&uid(user))).await?;
    let when = match &proposed {
        Some(p) => apptime::fmt(Some(&p.utc), apptime::DEFAULT_PATTERN),
        None => "another time".into(),
    };
    add_event(conn, cid, "time_proposed", &name, &with_note(&when), Some(json!({"step": step, "proposed_start": proposed.map(|p| json!(p.isoformat())).unwrap_or(Value::Null)}))).await?;
    send(s, conn, cr, "proposed", Mail {
        status_line: format!("{name} ({step_name}) proposes a new time: {when}."),
        extra_text: (if note.is_empty() { String::new() } else { format!("Note: {note}\n") }) + "Postpone the CR to that time to ask for approval again.",
        extra_html: note_html("Note") + "<p style=\"margin:8px 0 0\">Postpone the CR to that time to ask for approval again.</p>",
        ..Default::default()
    })
    .await?;
    Ok("Your proposed time is sent to the raiser and owner.".into())
}

pub async fn cancel_linked_rollout(conn: &mut PgConnection, cr: &Row, reason: &str) -> Res<()> {
    let Some(rid) = cr.so("linked_rollout_id").filter(|x| !x.is_empty()) else { return Ok(()) };
    let _g = crate::rollout_engine::lock(&rid).await;
    let st: Option<String> = sqlx::query_scalar("SELECT status FROM posture_rollouts WHERE id=$1").bind(&rid).fetch_optional(&mut *conn).await.db()?;
    if let Some(st) = st {
        if st == "pending_approval" || st == "approved" {
            crate::rollout_engine::close_rollout(conn, &rid, "cancelled", &format!("SeyalRun: {reason}")).await?;
        }
    }
    Ok(())
}

pub async fn start(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str) -> Res<()> {
    cr.set("status", json!("in_progress"));
    cr.set_dt("started_at", Some(PyDt::now()));
    cr.set("status_reason", json!(""));
    let st = cr.dt("started_at").map(|d| d.utc);
    add_event(conn, cr.i("id"), "started", by, &format!("started {}", apptime::fmt(st.as_ref(), apptime::DEFAULT_PATTERN)), None).await?;
    let line = format!("Activity started at {}. You will get updates and a mail when it completes.", apptime::fmt(st.as_ref(), "%H:%M"));
    send(s, conn, cr, "started", Mail { status_line: line, ..Default::default() }).await
}

fn results_html(rows: &[Value]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let g = |r: &Value, k: &str| match r.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(v) => crate::pyval::py_str(v),
        None => String::new(),
    };
    let body: String = rows
        .iter()
        .take(200)
        .map(|r| {
            format!(
                "<tr><td style=\"padding:6px 10px;border-bottom:1px solid #EEF1F5;font-family:monospace\">{}</td><td style=\"padding:6px 10px;border-bottom:1px solid #EEF1F5\">{}</td><td style=\"padding:6px 10px;border-bottom:1px solid #EEF1F5\">{}</td></tr>",
                e(&g(r, "host")),
                e(&g(r, "status")),
                e(&g(r, "detail"))
            )
        })
        .collect();
    format!("<p style=\"margin:16px 0 6px;font-weight:600\">Result per host</p><table style=\"border-collapse:collapse;border:1px solid #E3E8EF;width:100%;font-size:13px\"><tr style=\"background:#F8FAFC\"><th align=\"left\" style=\"padding:6px 10px\">Host</th><th align=\"left\" style=\"padding:6px 10px\">Result</th><th align=\"left\" style=\"padding:6px 10px\">Detail</th></tr>{body}</table>")
}

pub async fn complete(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str, outcome: &str, note: &str, rows: Vec<Value>) -> Res<()> {
    let ok = outcome == "success";
    cr.set("status", json!(if ok { "completed" } else { "failed" }));
    let fin = PyDt::now();
    cr.set_dt("finished_at", Some(fin));
    cr.set("status_reason", json!(clip(note, 2000)));
    let mut r = match cr.get("result") {
        Value::Object(o) => o.clone(),
        _ => Map::new(),
    };
    r.insert("outcome".into(), json!(outcome));
    r.insert("note".into(), json!(clip(note, 4000)));
    r.insert("hosts".into(), Value::Array(rows.clone()));
    cr.set("result", Value::Object(r));
    let started = cr.dt("started_at");
    let mut took = String::new();
    if let Some(st) = &started {
        let secs = (fin.utc - st.utc).num_microseconds().unwrap_or(0) as f64 / 1e6;
        let mins = (secs / 60.0).floor() as i64;
        took = if mins >= 60 { format!(" in {} h {} min", mins.div_euclid(60), mins.rem_euclid(60)) } else { format!(" in {mins} min") };
    }
    add_event(conn, cr.i("id"), if ok { "completed" } else { "failed" }, by, if note.is_empty() { outcome } else { note }, Some(json!({"hosts": rows.len()}))).await?;
    let span = match &started {
        Some(st) => format!("{} \u{2192} {}", apptime::fmt(Some(&st.utc), "%H:%M"), apptime::fmt(Some(&fin.utc), "%H:%M")),
        None => String::new(),
    };
    let line = (if ok { format!("Activity completed: success{took}.") } else { format!("Activity completed: FAILED{took}.") }) + &if span.is_empty() { String::new() } else { format!(" {span}") };
    let g = |r: &Value, k: &str| match r.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(v) => crate::pyval::py_str(v),
        None => if k == "detail" { String::new() } else { "None".into() },
    };
    let lines: Vec<String> = rows.iter().take(200).map(|r| format!("  {}: {} {}", g(r, "host"), g(r, "status"), g(r, "detail"))).collect();
    let extra_text = (if note.is_empty() { String::new() } else { format!("Result: {note}\n") }) + &lines.join("\n");
    let extra_html = (if note.is_empty() { String::new() } else { format!("<p style=\"margin:14px 0 0\"><b>Result:</b> {}</p>", e(note)) }) + &results_html(&rows);
    send(s, conn, cr, "completed", Mail { status_line: line, extra_text, extra_html, ..Default::default() }).await
}

pub async fn cancel(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str, reason: &str) -> Res<()> {
    burn_links(conn, cr.i("id"), None, None).await?;
    let was_live = LIVE.contains(&cr.s("status").as_str());
    cr.set("status", json!("cancelled"));
    cr.set("status_reason", json!(clip(reason, 2000)));
    cr.set_dt("finished_at", Some(PyDt::now()));
    add_event(conn, cr.i("id"), "cancelled", by, reason, None).await?;
    if was_live {
        let line = format!("Cancelled by {by}.") + &if reason.is_empty() { String::new() } else { format!(" {reason}") };
        send(s, conn, cr, "cancelled", Mail { status_line: line, ..Default::default() }).await?;
    }
    cancel_linked_rollout(conn, cr, &format!("change request #{} was cancelled", cr.i("id"))).await
}

/// Returns (update id, recipients).
pub async fn post_update(s: &AppState, conn: &mut PgConnection, cr: &mut Row, by: &str, status: &str, message: &str, roles: &[String]) -> Res<(String, i64)> {
    let mut roles: Vec<String> = roles.iter().filter(|r| ROLES.contains(&r.as_str())).cloned().collect();
    if roles.is_empty() {
        roles = mail_roles(cr, "update");
    }
    let seen = dedupe(cr, &roles);
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO posture_change_updates (id, change_id, status, message, \"by\", roles, recipients, at) VALUES ($1,$2,$3,$4,$5,$6::text::json,$7,$8)")
        .bind(&id)
        .bind(cr.i("id"))
        .bind(status)
        .bind(clip(message, 4000))
        .bind(by)
        .bind(crate::pyval::dumps_db(&json!(roles)))
        .bind(seen.len() as i32)
        .bind(PyDt::now().utc)
        .execute(&mut *conn)
        .await
        .db()?;
    let label = update_name(status).unwrap_or("Info");
    add_event(conn, cr.i("id"), "update_sent", by, &format!("{label}: \"{}\" to {} people", clip(message, 300), seen.len()), Some(json!({"status": status, "roles": roles}))).await?;
    let hm = apptime::fmt(Some(&PyDt::now().utc), "%H:%M");
    let color = match status {
        "ok" => "#1C7A4C",
        "warn" => "#D18A00",
        "bad" => "#C0353A",
        _ => "#2459C9",
    };
    let hm2 = apptime::fmt(Some(&PyDt::now().utc), "%H:%M");
    send(s, conn, cr, "update", Mail {
        to: Some(seen.clone()),
        status_line: format!("Activity update \u{b7} {label}"),
        extra_text: format!("{label} \u{2014} {by}, {hm}:\n{message}"),
        extra_html: format!(
            "<div style=\"margin:16px 0 0;padding:12px 14px;border-left:4px solid {color};background:#F8FAFC\"><b>{}</b> \u{b7} {}, {}<p style=\"margin:6px 0 0;white-space:pre-line\">{}</p></div>",
            e(label),
            e(by),
            e(&hm2),
            e(message)
        ),
        ..Default::default()
    })
    .await?;
    Ok((id, seen.len() as i64))
}

pub async fn audit_row(s: &AppState, caller_id: Option<&str>, caller_name: &str, action: &str, cr_id: i64, details: Option<Value>) {
    let _ = crate::audit::log_action(s, caller_id, caller_name, action, "change_request", &cr_id.to_string(), details.unwrap_or_else(|| json!({})), "", Some("success"), false).await;
}

/// For the routes: a fresh connection-bound transaction helper type.
pub type Tx = sqlx::Transaction<'static, sqlx::Postgres>;

pub async fn begin(s: &S) -> Res<Tx> {
    s.db.begin().await.db()
}
