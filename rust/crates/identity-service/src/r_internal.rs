//! api/internal.py: service-to-service endpoints (never exposed to browsers).

use crate::{
    audit, authdeps, fapi, mailer, pyval, rbac, security, store, util,
    x_internal::{self as x},
    HResult, Req, Router, S,
};
use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};
use fapi::{Fail, Fields, Res, VErr};
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgRow, Row};
use std::collections::{BTreeMap, BTreeSet};

pub fn register(r: &mut Router) {
    let p = "/api/v1/internal";
    r.post(&format!("{p}/notifications/dispatch-alert"), dispatch_alert);
    r.post(&format!("{p}/mail/send"), mail_send);
    r.post(&format!("{p}/people/resolve"), people_resolve);
    r.get(&format!("{p}/people/directory"), people_directory);
    r.post(&format!("{p}/audit"), write_audit);
    r.get(&format!("{p}/audit/retention-status"), retention_status);
    r.get(&format!("{p}/audit/daily-summary"), daily_summary);
    r.post(&format!("{p}/authorizations/sweep-expired"), sweep_expired);
    r.get(&format!("{p}/authz/host-ids"), authz_host_ids);
    r.get(&format!("{p}/command-filters"), command_filters);
    r.get(&format!("{p}/login-acls/check"), login_acls_check);
    r.get(&format!("{p}/authz/resolve"), authz_resolve);
    r.post(&format!("{p}/tokens/verify"), tokens_verify);
    r.get(&format!("{p}/users/{{user_id}}/roles"), user_roles);
    r.get(&format!("{p}/settings/integration"), settings_integration);
    r.get(&format!("{p}/settings/platform"), settings_platform);
    r.get(&format!("{p}/settings/zabbix-module"), settings_zabbix_module);
    r.get(&format!("{p}/settings/mcp"), settings_mcp);
}

// ------------------------------------------------------------------ query helpers

fn q_req(r: &Req, name: &str, errs: &mut Vec<VErr>) -> String {
    match r.q(name) {
        Some(v) => v.to_string(),
        None => {
            errs.push(fapi::missing_query(name));
            String::new()
        }
    }
}

fn q_bool(r: &Req, name: &str, default: bool, errs: &mut Vec<VErr>) -> bool {
    match r.q(name) {
        None => default,
        Some(v) => match fapi::check_bool(&Value::String(v.to_string()), vec![json!("query"), json!(name)]) {
            Ok(b) => b,
            Err(e) => {
                errs.push(e);
                default
            }
        },
    }
}

fn finish(errs: Vec<VErr>) -> Res<()> {
    if errs.is_empty() {
        Ok(())
    } else {
        Err(Fail::Validation(errs))
    }
}

fn set_of(v: &Option<Value>) -> BTreeSet<String> {
    crate::util::str_list(v).into_iter().collect()
}

fn nz(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|x| !x.is_empty())
}

// ------------------------------------------------------------------ authorization rows

#[derive(Clone)]
struct Az {
    id: String,
    name: String,
    user_id: Option<String>,
    user_group_id: Option<String>,
    host_id: Option<String>,
    host_group_id: Option<String>,
    user_ids: BTreeSet<String>,
    user_group_ids: BTreeSet<String>,
    host_ids: BTreeSet<String>,
    host_group_ids: BTreeSet<String>,
    tag_selectors: BTreeSet<String>,
    credential_id: Option<String>,
    credential_ids: Vec<String>,
    actions: Vec<String>,
    date_start: Option<DateTime<Utc>>,
    date_expired: Option<DateTime<Utc>>,
}

impl Az {
    fn from_row(r: &PgRow) -> Result<Az, sqlx::Error> {
        let j = |c: &str| -> Result<Option<Value>, sqlx::Error> { r.try_get(c) };
        Ok(Az {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            user_id: r.try_get("user_id")?,
            user_group_id: r.try_get("user_group_id")?,
            host_id: r.try_get("host_id")?,
            host_group_id: r.try_get("host_group_id")?,
            user_ids: set_of(&j("user_ids")?),
            user_group_ids: set_of(&j("user_group_ids")?),
            host_ids: set_of(&j("host_ids")?),
            host_group_ids: set_of(&j("host_group_ids")?),
            tag_selectors: set_of(&j("host_tag_selectors")?).into_iter().filter(|s| !s.is_empty()).collect(),
            credential_id: r.try_get("credential_id")?,
            credential_ids: util::str_list(&j("credential_ids")?),
            actions: util::str_list(&j("actions")?),
            date_start: r.try_get("date_start")?,
            date_expired: r.try_get("date_expired")?,
        })
    }
    fn matches_principal(&self, user_id: &str, groups: &BTreeSet<String>) -> bool {
        let mut users = self.user_ids.clone();
        if let Some(u) = nz(&self.user_id) {
            users.insert(u.to_string());
        }
        if users.contains(user_id) {
            return true;
        }
        let mut ug = self.user_group_ids.clone();
        if let Some(g) = nz(&self.user_group_id) {
            ug.insert(g.to_string());
        }
        ug.iter().any(|g| groups.contains(g))
    }
    fn hosts(&self) -> BTreeSet<String> {
        let mut h = self.host_ids.clone();
        if let Some(x) = nz(&self.host_id) {
            h.insert(x.to_string());
        }
        h
    }
    fn host_groups(&self) -> BTreeSet<String> {
        let mut h = self.host_group_ids.clone();
        if let Some(x) = nz(&self.host_group_id) {
            h.insert(x.to_string());
        }
        h
    }
    fn in_window(&self, now: DateTime<Utc>) -> bool {
        !(self.date_start.is_some_and(|d| d > now) || self.date_expired.is_some_and(|d| d < now))
    }
    fn cred_list(&self) -> Vec<String> {
        if !self.credential_ids.is_empty() {
            self.credential_ids.clone()
        } else if let Some(c) = nz(&self.credential_id) {
            vec![c.to_string()]
        } else {
            vec![]
        }
    }
}

const AZ_COLS: &str = "id, name, user_id, user_group_id, host_id, host_group_id, user_ids, user_group_ids, host_ids, host_group_ids, host_tag_selectors, credential_id, credential_ids, actions, date_start, date_expired";

async fn enabled_authzs(s: &S) -> Res<Vec<Az>> {
    let rows = sqlx::query(&format!("SELECT {AZ_COLS} FROM za_authorizations WHERE enabled IS true"))
        .fetch_all(&s.db)
        .await?;
    let mut v = Vec::new();
    for r in &rows {
        v.push(Az::from_row(r)?);
    }
    Ok(v)
}

async fn group_ids_of(s: &S, user_id: &str) -> Res<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT group_id FROM za_user_group_members WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(&s.db)
        .await?)
}

// ------------------------------------------------------------------ notifications / mail / people

async fn dispatch_alert(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let user_id = f.req_str("user_id", None, None);
    let severity = f.def_str("severity", "info", None);
    let subject = f.req_str("subject", None, None);
    let text = f.req_str("body", None, None);
    f.done()?;
    let (user_id, severity, subject, text) = (user_id.unwrap(), severity.unwrap(), subject.unwrap(), text.unwrap());
    let emails = rbac::notify_recipients(&s, &user_id, &severity).await?;
    let (mut sent, mut failed) = (vec![], vec![]);
    for a in emails {
        match mailer::send_mail(&s, &a, &subject, &text, None, None).await {
            Ok(()) => sent.push(a),
            Err(_) => failed.push(a),
        }
    }
    util::ok(200, &json!({"sent": sent, "failed": failed}))
}

/// `get_mail_settings`: the singleton row, created with defaults when missing.
async fn mail_enabled(s: &S) -> Res<bool> {
    let row = sqlx::query("SELECT enabled, provider FROM za_mail_settings LIMIT 1")
        .fetch_optional(&s.db)
        .await?;
    match row {
        Some(r) => {
            let en: bool = r.try_get("enabled")?;
            let pr: String = r.try_get("provider")?;
            Ok(en && !pr.is_empty())
        }
        None => {
            sqlx::query(
                "INSERT INTO za_mail_settings (id, provider, enabled, from_address, from_name, smtp_host, smtp_port, smtp_username, smtp_password, smtp_password_dek, smtp_use_tls, smtp_tls_verify, graph_tenant_id, graph_client_id, graph_client_secret, graph_client_secret_dek, graph_sender_upn, updated_at) \
                 VALUES (1, '', false, '', '', '', 587, '', '', NULL, true, true, '', '', '', NULL, '', now())",
            )
            .execute(&s.db)
            .await?;
            Ok(false)
        }
    }
}

async fn mail_send(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let to = f.list_str("to", true);
    let subject = f.req_str("subject", None, None);
    let text = f.req_str("body", None, None);
    let html = f.opt_str("html");
    let reply_to = f.opt_str("reply_to");
    f.done()?;
    let (to, subject, text, html, reply_to) =
        (to.unwrap(), subject.unwrap(), text.unwrap(), html.unwrap(), reply_to.unwrap());
    let mut cleaned: Vec<String> = Vec::new();
    for a in &to {
        if !a.is_empty() && a.contains('@') && !a.contains('\n') {
            let t = pyval::py_strip(a).to_string();
            if !cleaned.contains(&t) {
                cleaned.push(t);
            }
        }
    }
    cleaned.truncate(200);
    if cleaned.is_empty() {
        return util::ok(200, &json!({"sent": [], "failed": [], "configured": true}));
    }
    if !mail_enabled(&s).await? {
        return util::ok(200, &json!({"sent": [], "failed": cleaned, "configured": false}));
    }
    let subj: String = subject.chars().take(250).collect();
    let futs = cleaned.iter().map(|a| {
        let (s, a, subj, text, html, rt) = (s.clone(), a.clone(), subj.clone(), text.clone(), html.clone(), reply_to.clone());
        async move { mailer::send_mail(&s, &a, &subj, &text, html.as_deref(), rt.as_deref()).await.is_ok() }
    });
    let res = futures_util::future::join_all(futs).await;
    let sent: Vec<&String> = cleaned.iter().zip(&res).filter(|(_, ok)| **ok).map(|(a, _)| a).collect();
    let failed: Vec<&String> = cleaned.iter().zip(&res).filter(|(_, ok)| !**ok).map(|(a, _)| a).collect();
    util::ok(200, &json!({"sent": sent, "failed": failed, "configured": true}))
}

async fn people_resolve(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let uids = f.list_str("user_ids", false);
    let gids = f.list_str("group_ids", false);
    f.done()?;
    let mut ids: BTreeSet<String> = uids.unwrap().into_iter().collect();
    let gids = gids.unwrap();
    if !gids.is_empty() {
        let m: Vec<String> = sqlx::query_scalar("SELECT user_id FROM za_user_group_members WHERE group_id = ANY($1)")
            .bind(&gids)
            .fetch_all(&s.db)
            .await?;
        ids.extend(m);
    }
    if ids.is_empty() {
        return util::ok(200, &json!({"users": []}));
    }
    let idv: Vec<String> = ids.into_iter().collect();
    let rows = sqlx::query("SELECT id, username, display_name, email FROM za_users WHERE id = ANY($1) AND is_active IS true")
        .bind(&idv)
        .fetch_all(&s.db)
        .await?;
    let mut users = Vec::new();
    for r in rows {
        users.push(json!({
            "id": r.try_get::<String, _>("id")?, "username": r.try_get::<String, _>("username")?,
            "display_name": r.try_get::<String, _>("display_name")?, "email": r.try_get::<String, _>("email")?,
        }));
    }
    util::ok(200, &json!({"users": users}))
}

async fn people_directory(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let urows = sqlx::query("SELECT id, username, display_name, email FROM za_users WHERE is_active IS true")
        .fetch_all(&s.db)
        .await?;
    let grows = sqlx::query("SELECT id, name FROM za_user_groups").fetch_all(&s.db).await?;
    let crows = sqlx::query("SELECT group_id, count(*) AS n FROM za_user_group_members GROUP BY group_id")
        .fetch_all(&s.db)
        .await?;
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for c in crows {
        counts.insert(c.try_get("group_id")?, c.try_get("n")?);
    }
    let mut users: Vec<(String, Value)> = Vec::new();
    for u in &urows {
        let un: String = u.try_get("username")?;
        let em: String = u.try_get("email")?;
        users.push((
            un.to_lowercase(),
            json!({"id": u.try_get::<String, _>("id")?, "username": un,
                   "display_name": u.try_get::<String, _>("display_name")?, "has_email": !em.is_empty()}),
        ));
    }
    users.sort_by(|a, b| a.0.cmp(&b.0));
    let mut groups: Vec<(String, Value)> = Vec::new();
    for g in &grows {
        let id: String = g.try_get("id")?;
        let name: String = g.try_get("name")?;
        let n = counts.get(&id).copied().unwrap_or(0);
        groups.push((name.to_lowercase(), json!({"id": id, "name": name, "members": n})));
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    util::ok(
        200,
        &json!({"users": users.into_iter().map(|x| x.1).collect::<Vec<_>>(),
                "groups": groups.into_iter().map(|x| x.1).collect::<Vec<_>>()}),
    )
}

// ------------------------------------------------------------------ audit

async fn write_audit(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let user_id = f.opt_str("user_id");
    let username = f.def_str("username", "", None);
    let action = f.req_str("action", None, None);
    let rt = f.def_str("resource_type", "", None);
    let rid = f.def_str("resource_id", "", None);
    let details = f.def_dict("details");
    let ip = f.def_str("ip_address", "", None);
    let sid = f.opt_str("session_id");
    let result = f.opt_str("result");
    f.done()?;
    let (user_id, username, action, rt, rid, details, ip, sid, result) = (
        user_id.unwrap(), username.unwrap(), action.unwrap(), rt.unwrap(), rid.unwrap(),
        details.unwrap(), ip.unwrap(), sid.unwrap(), result.unwrap(),
    );
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: user_id.as_deref(),
            username: &username,
            action: &action,
            resource_type: &rt,
            resource_id: &rid,
            details: Some(Value::Object(details)),
            ip_address: &ip,
            session_id: sid.as_deref(),
            result: result.as_deref(),
        },
    )
    .await?;
    util::ok(200, &json!({"ok": true}))
}

fn now_minus(days: Option<i64>, hours: Option<i64>) -> Res<DateTime<Utc>> {
    let d = if let Some(d) = days {
        Duration::try_days(d)
    } else {
        Duration::try_hours(hours.unwrap_or(0))
    };
    let t = d.and_then(|d| Utc::now().checked_sub_signed(d)).ok_or(Fail::Unhandled)?;
    if t.year() < 1 || t.year() > 9999 {
        return Err(Fail::Unhandled); // OverflowError in Python
    }
    Ok(t)
}

async fn retention_status(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mut errs = vec![];
    let days: Option<i64> = match r.q("days") {
        None => None,
        Some(v) => match fapi::check_int_query(v, "days") {
            Ok(n) => Some(n as i64),
            Err(e) => {
                errs.push(e);
                None
            }
        },
    };
    finish(errs)?;
    let rd = days.unwrap_or(s.cfg.audit_log_retention_days);
    let cutoff = now_minus(Some(rd), None)?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM za_audit_logs WHERE created_at < $1")
        .bind(cutoff)
        .fetch_one(&s.db)
        .await?;
    util::ok(200, &json!({"retention_days": rd, "rows_past_retention": n}))
}

async fn daily_summary(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let cutoff = now_minus(None, Some(24))?;
    let rows = sqlx::query(
        "SELECT action, count(*) AS n FROM za_audit_logs WHERE created_at >= $1 GROUP BY action ORDER BY count(*) DESC",
    )
    .bind(cutoff)
    .fetch_all(&s.db)
    .await?;
    let mut by = Map::new();
    let mut total = 0i64;
    for r in rows {
        let n: i64 = r.try_get("n")?;
        total += n;
        by.insert(r.try_get::<String, _>("action")?, json!(n));
    }
    util::ok(200, &json!({"since": util::isoformat(cutoff), "total": total, "by_action": by}))
}

async fn sweep_expired(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let rows = sqlx::query(
        "UPDATE za_authorizations SET enabled = false, status = 'expired' \
         WHERE enabled IS true AND date_expired IS NOT NULL AND date_expired < $1 RETURNING id, name, date_expired",
    )
    .bind(Utc::now())
    .fetch_all(&s.db)
    .await?;
    for row in &rows {
        let id: String = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let de: Option<DateTime<Utc>> = row.try_get("date_expired")?;
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: None,
                username: "system",
                action: "authorization.auto_expired",
                resource_type: "authorization",
                resource_id: &id,
                details: Some(json!({"name": name, "date_expired": util::isoformat_opt(de)})),
                result: Some("success"),
                ..Default::default()
            },
        )
        .await?;
    }
    util::ok(200, &json!({"expired": rows.len()}))
}

// ------------------------------------------------------------------ authz/host-ids

async fn viewer_scopes(s: &S, user_id: &str, groups: &[String]) -> Res<(BTreeSet<String>, BTreeSet<String>)> {
    let rows = sqlx::query(
        "SELECT host_group_id, tag_selector FROM za_host_group_viewers WHERE user_id = $1 OR user_group_id = ANY($2)",
    )
    .bind(user_id)
    .bind(groups)
    .fetch_all(&s.db)
    .await?;
    let (mut g, mut t) = (BTreeSet::new(), BTreeSet::new());
    for r in rows {
        if let Some(x) = r.try_get::<Option<String>, _>("host_group_id")?.filter(|x| !x.is_empty()) {
            g.insert(x);
        }
        if let Some(x) = r.try_get::<Option<String>, _>("tag_selector")?.filter(|x| !x.is_empty()) {
            t.insert(x);
        }
    }
    Ok((g, t))
}

async fn authz_host_ids(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mut errs = vec![];
    let user_id = q_req(&r, "user_id", &mut errs);
    let strict = q_bool(&r, "strict", false, &mut errs);
    let include_view = q_bool(&r, "include_view", false, &mut errs);
    finish(errs)?;
    let Some(user) = store::user_by_id(&s, &user_id).await? else {
        return util::ok(200, &json!({"host_ids": [], "host_group_ids": [], "view_host_ids": [], "is_admin": false}));
    };
    if !strict && sr_rbaccore::bypasses_authz(&rbac::effective_roles(&s, &user.id).await?) {
        return util::ok(200, &json!({"host_ids": [], "host_group_ids": [], "view_host_ids": [], "is_admin": true}));
    }
    let gl = group_ids_of(&s, &user_id).await?;
    let groups: BTreeSet<String> = gl.iter().cloned().collect();
    let now = Utc::now();
    let (mut host_ids, mut host_groups, mut tags) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for a in enabled_authzs(&s).await? {
        if !a.in_window(now) || !a.matches_principal(&user_id, &groups) {
            continue;
        }
        host_ids.extend(a.hosts());
        host_groups.extend(a.host_groups());
        tags.extend(a.tag_selectors.iter().cloned());
    }
    host_ids.extend(x::hosts_in_groups(&s, &host_groups).await);
    for (_, m) in x::hosts_by_tags(&s, &tags, None).await {
        host_ids.extend(m);
    }
    let mut view: BTreeSet<String> = BTreeSet::new();
    if include_view && !strict {
        let (vg, vt) = viewer_scopes(&s, &user_id, &gl).await?;
        let mut seen = x::hosts_in_groups(&s, &vg).await;
        for (_, m) in x::hosts_by_tags(&s, &vt, None).await {
            seen.extend(m);
        }
        view = seen.difference(&host_ids).cloned().collect();
    }
    let all: BTreeSet<&String> = host_ids.iter().chain(view.iter()).collect();
    util::ok(
        200,
        &json!({"host_ids": all, "host_group_ids": host_groups,
                "host_tag_selectors": tags, "view_host_ids": view, "is_admin": false}),
    )
}

// ------------------------------------------------------------------ command filters

async fn command_filters(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mut errs = vec![];
    let user_id = q_req(&r, "user_id", &mut errs);
    finish(errs)?;
    let host_id = r.q("host_id").map(str::to_string);
    let mut groups = group_ids_of(&s, &user_id).await?;
    if groups.is_empty() {
        groups = vec![String::new()];
    }
    let rows = sqlx::query(
        "SELECT id, name, command_group_id, host_id, host_group_id, action, priority FROM za_command_filters \
         WHERE enabled IS true AND (user_id = $1 OR user_group_id = ANY($2) OR (user_id IS NULL AND user_group_id IS NULL)) \
         ORDER BY priority DESC",
    )
    .bind(&user_id)
    .bind(&groups)
    .fetch_all(&s.db)
    .await?;
    struct F {
        id: String,
        name: String,
        cg: String,
        host_id: Option<String>,
        hg: Option<String>,
        action: String,
        priority: i32,
    }
    let mut fl = Vec::new();
    for r in &rows {
        fl.push(F {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            cg: r.try_get("command_group_id")?,
            host_id: r.try_get("host_id")?,
            hg: r.try_get("host_group_id")?,
            action: r.try_get("action")?,
            priority: r.try_get("priority")?,
        });
    }
    if let Some(h) = host_id.as_deref().filter(|h| !h.is_empty()) {
        let mut out = Vec::new();
        let mut members: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
        for f in fl {
            if let Some(fh) = nz(&f.host_id) {
                if fh == h {
                    out.push(f);
                }
                continue;
            }
            let Some(hg) = nz(&f.hg).map(str::to_string) else {
                out.push(f);
                continue;
            };
            if !members.contains_key(&hg) {
                let m = x::group_members_or_none(&s, &BTreeSet::from([hg.clone()])).await;
                members.insert(hg.clone(), m);
            }
            match &members[&hg] {
                None => {
                    if ["deny", "confirm", "default_deny"].contains(&f.action.as_str()) {
                        out.push(f);
                    }
                }
                Some(hs) => {
                    if hs.contains(h) {
                        out.push(f);
                    }
                }
            }
        }
        fl = out;
    }
    let mut out = Vec::new();
    let mut default_deny = false;
    for f in fl {
        if f.action == "default_deny" {
            default_deny = true;
            continue;
        }
        let g = sqlx::query("SELECT patterns, match_type FROM za_command_groups WHERE id = $1")
            .bind(&f.cg)
            .fetch_optional(&s.db)
            .await?;
        let (patterns, mt) = match g {
            Some(g) => (
                g.try_get::<Option<Value>, _>("patterns")?.unwrap_or(Value::Null),
                g.try_get::<String, _>("match_type")?,
            ),
            None => (json!([]), "regex".to_string()),
        };
        out.push(json!({"id": f.id, "name": f.name, "action": f.action, "priority": f.priority,
                        "patterns": patterns, "match_type": mt}));
    }
    util::ok(200, &json!({"filters": out, "default_deny": default_deny}))
}

// ------------------------------------------------------------------ login ACL check

async fn login_acls_check(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mut errs = vec![];
    let user_id = q_req(&r, "user_id", &mut errs);
    finish(errs)?;
    let ip = r.q("ip").unwrap_or("").to_string();
    let now_iso = r.q("now_iso").unwrap_or("").to_string();
    let mut groups = group_ids_of(&s, &user_id).await?;
    if groups.is_empty() {
        groups = vec![String::new()];
    }
    let rows = sqlx::query(
        "SELECT name, ip_cidr, time_start, time_end, days_of_week, action FROM za_login_acls \
         WHERE enabled IS true AND (user_id = $1 OR user_group_id = ANY($2) OR (user_id IS NULL AND user_group_id IS NULL)) \
         ORDER BY priority DESC",
    )
    .bind(&user_id)
    .bind(&groups)
    .fetch_all(&s.db)
    .await?;
    let (now_time, now_dow) = if now_iso.is_empty() {
        let n = Utc::now();
        (n.format("%H:%M").to_string(), n.weekday().num_days_from_monday() as i64)
    } else {
        match x::py_fromisoformat(&now_iso) {
            Some((ndt, _)) => (
                format!("{:02}:{:02}", ndt.hour(), ndt.minute()),
                ndt.weekday().num_days_from_monday() as i64,
            ),
            None => {
                let n = Utc::now();
                (n.format("%H:%M").to_string(), n.weekday().num_days_from_monday() as i64)
            }
        }
    };
    for a in rows {
        let cidr: Option<String> = a.try_get("ip_cidr")?;
        if let Some(c) = nz(&cidr) {
            if !ip.is_empty() {
                let addr = ip.parse::<std::net::IpAddr>().ok();
                let net = x::parse_net(c);
                match (addr, net) {
                    (Some(addr), Some(net)) => {
                        if !net.contains(&addr) {
                            continue;
                        }
                    }
                    _ => continue,
                }
            }
        }
        let ts: Option<String> = a.try_get("time_start")?;
        let te: Option<String> = a.try_get("time_end")?;
        if let (Some(ts), Some(te)) = (nz(&ts), nz(&te)) {
            if !(ts <= now_time.as_str() && now_time.as_str() <= te) {
                continue;
            }
        }
        let dw: Option<Value> = a.try_get("days_of_week")?;
        if let Some(Value::Array(d)) = &dw {
            if d.len() < 7 && !d.iter().any(|x| x.as_i64() == Some(now_dow)) {
                continue;
            }
        }
        let action: String = a.try_get("action")?;
        return util::ok(200, &json!({"allowed": action == "allow", "matched_rule": a.try_get::<String, _>("name")?}));
    }
    util::ok(200, &json!({"allowed": true, "matched_rule": null}))
}

// ------------------------------------------------------------------ authz/resolve

fn union_best_rank(ranked: &[(i32, &Vec<String>)]) -> Vec<String> {
    let Some(best) = ranked.iter().map(|x| x.0).min() else {
        return vec![];
    };
    let mut out: Vec<String> = vec![];
    for (rank, acts) in ranked {
        if *rank != best {
            continue;
        }
        for a in acts.iter() {
            if !out.contains(a) {
                out.push(a.clone());
            }
        }
    }
    out
}

fn grants_ssh_with(ranked: &[(i32, &Az)], cred: &str) -> bool {
    let Some(best) = ranked.iter().map(|x| x.0).min() else {
        return false;
    };
    let b = ranked.iter().find(|x| x.0 == best).unwrap().1;
    let creds = b.cred_list();
    let acts = union_best_rank(&ranked.iter().map(|(r, a)| (*r, &a.actions)).collect::<Vec<_>>());
    creds.iter().any(|c| c == cred) && (acts.is_empty() || acts.iter().any(|a| a == "ssh"))
}

fn ssh_access_until(q: &[(i32, &Az)], cred: &str) -> Option<DateTime<Utc>> {
    if !grants_ssh_with(q, cred) {
        return None;
    }
    let ends: BTreeSet<DateTime<Utc>> = q.iter().filter_map(|(_, a)| a.date_expired).collect();
    for t in ends {
        let left: Vec<(i32, &Az)> = q
            .iter()
            .filter(|(_, a)| a.date_expired.is_none_or(|d| d > t))
            .cloned()
            .collect();
        if !grants_ssh_with(&left, cred) {
            return Some(t);
        }
    }
    None
}

async fn authz_resolve(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let mut errs = vec![];
    let user_id = q_req(&r, "user_id", &mut errs);
    let host_id = q_req(&r, "host_id", &mut errs);
    finish(errs)?;
    let credential_id = r.q("credential_id").map(str::to_string);
    let groups: BTreeSet<String> = group_ids_of(&s, &user_id).await?.into_iter().collect();
    let now = Utc::now();
    let cands = enabled_authzs(&s).await?;
    let gkey = |a: &Az| a.host_groups().into_iter().collect::<Vec<_>>().join(",");
    let mut group_hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for a in &cands {
        let k = gkey(a);
        if !k.is_empty() && !group_hosts.contains_key(&k) {
            let h = x::hosts_in_groups(&s, &a.host_groups()).await;
            group_hosts.insert(k, h);
        }
    }
    let mut all_sel: BTreeSet<String> = BTreeSet::new();
    for a in &cands {
        all_sel.extend(a.tag_selectors.iter().cloned());
    }
    let tag_hosts = x::hosts_by_tags(&s, &all_sel, Some(&host_id)).await;
    let covers_ind = |a: &Az| -> bool {
        group_hosts.get(&gkey(a)).is_some_and(|h| h.contains(&host_id))
            || a.tag_selectors.iter().any(|sel| tag_hosts.get(sel).is_some_and(|h| h.contains(&host_id)))
    };
    let mut q: Vec<(i32, &Az)> = vec![];
    for a in &cands {
        if !a.in_window(now) || !a.matches_principal(&user_id, &groups) {
            continue;
        }
        let direct = a.hosts().contains(&host_id);
        let group = covers_ind(a);
        if !direct && !group {
            continue;
        }
        let has_cred = nz(&a.credential_id).is_some() || !a.credential_ids.is_empty();
        let rank = if direct && has_cred {
            0
        } else if direct {
            1
        } else if group && has_cred {
            2
        } else {
            3
        };
        q.push((rank, a));
    }
    if q.is_empty() {
        return util::ok(200, &json!({"credential_id": null, "credential_ids": [], "actions": [], "access_until": null}));
    }
    let best_rank = q.iter().map(|x| x.0).min().unwrap();
    let best = q.iter().find(|x| x.0 == best_rank).unwrap().1;
    let cred_ids = best.cred_list();
    let actions = union_best_rank(&q.iter().map(|(r, a)| (*r, &a.actions)).collect::<Vec<_>>());
    let until = match credential_id.as_deref().filter(|c| !c.is_empty()) {
        Some(c) => ssh_access_until(&q, c),
        None => None,
    };
    util::ok(
        200,
        &json!({"credential_id": cred_ids.first(), "credential_ids": cred_ids, "actions": actions,
                "access_until": until.map(util::isoformat)}),
    )
}

// ------------------------------------------------------------------ tokens/verify

fn token_invalid() -> Value {
    json!({"valid": false, "user_id": null, "username": null, "role": null, "scopes": [],
           "token_id": null, "token_name": null})
}

async fn tokens_verify(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    authdeps::require_service_token(&s, &r)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let token = f.req_str("token", None, None);
    let client_ip = f.opt_str("client_ip");
    f.done()?;
    let (token, client_ip) = (token.unwrap(), client_ip.unwrap().unwrap_or_default());
    if !token.starts_with("sr_") {
        return util::ok(200, &token_invalid());
    }
    let prefix: String = token.chars().take(9).collect();
    let rows = sqlx::query(
        "SELECT id, user_id, name, token_hash, scopes, expires_at FROM za_api_tokens WHERE token_prefix = $1 AND revoked_at IS NULL",
    )
    .bind(&prefix)
    .fetch_all(&s.db)
    .await?;
    let now = Utc::now();
    for t in rows {
        let exp: Option<DateTime<Utc>> = t.try_get("expires_at")?;
        if exp.is_some_and(|e| e < now) {
            continue;
        }
        let hash: String = t.try_get("token_hash")?;
        if !security::verify_pat(&s, &token, &hash).await {
            continue;
        }
        let id: String = t.try_get("id")?;
        sqlx::query("UPDATE za_api_tokens SET last_used_at = $2 WHERE id = $1")
            .bind(&id)
            .bind(now)
            .execute(&s.db)
            .await?;
        let uid: String = t.try_get("user_id")?;
        let user = store::user_by_id(&s, &uid).await?;
        let Some(user) = user.filter(|u| u.is_active) else {
            return util::ok(200, &token_invalid());
        };
        // A token is held to its owner's login IP restrictions, like a password login (review
        // L-2). With a restriction in force and no address given, the answer is no.
        if !rbac::ip_login_allowed(&s, &user.id, user.ip_restriction_enabled, &user.allowed_ips_list(), &client_ip).await? {
            tracing::warn!("api token {id} refused: caller address is outside its owner's IP restrictions");
            return util::ok(200, &token_invalid());
        }
        let eff = rbac::effective_roles(&s, &user.id).await?;
        let role = if eff.is_empty() { "user".to_string() } else { sr_rbaccore::primary_role(&eff) };
        let scopes: Option<Value> = t.try_get("scopes")?;
        return util::ok(
            200,
            &json!({"valid": true, "user_id": user.id, "username": user.username, "role": role,
                    "scopes": util::str_list(&scopes), "token_id": id, "token_name": t.try_get::<String, _>("name")?}),
        );
    }
    util::ok(200, &token_invalid())
}

// ------------------------------------------------------------------ users roles / settings

async fn user_roles(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let uid = r.param(0).to_string();
    let active: Option<bool> = sqlx::query_scalar("SELECT is_active FROM za_users WHERE id = $1")
        .bind(&uid)
        .fetch_optional(&s.db)
        .await?;
    match active {
        None => util::ok(200, &json!({"roles": [], "known": false, "is_active": false})),
        Some(a) => util::ok(
            200,
            &json!({"roles": rbac::effective_roles(&s, &uid).await?, "known": true, "is_active": a}),
        ),
    }
}

async fn settings_integration(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    authdeps::zabbix_settings_caller(&s, &r)?;
    let v = store::setting_value(&s, "integration").await?;
    let g = |k: &str| v.get(k).cloned().unwrap_or_else(|| json!(""));
    util::ok(
        200,
        &json!({"zabbix_console_url": g("zabbix_console_url"), "zabbix_api_url": g("zabbix_api_url"),
                "zabbix_api_token": g("zabbix_api_token")}),
    )
}

async fn settings_platform(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let v = store::setting_value(&s, "platform").await?;
    util::ok(200, &store::merged(store::platform_defaults(), v))
}

async fn settings_zabbix_module(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let v = store::setting_value(&s, "zabbix_module").await?;
    util::ok(
        200,
        &store::merged(json!({"enabled": false, "trusted_ips": [], "elevated_rate_limit": 5000}), v),
    )
}

async fn settings_mcp(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let v = store::setting_value(&s, "mcp").await?;
    util::ok(200, &sr_mcpsettings::normalize(&v))
}

#[allow(dead_code)]
fn _t(_: chrono::LocalResult<DateTime<Utc>>) {
    let _ = Utc.timestamp_opt(0, 0);
}
