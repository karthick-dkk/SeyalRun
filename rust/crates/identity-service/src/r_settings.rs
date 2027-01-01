//! api/settings.py, api/mail_settings.py, api/modules.py, api/integrations.py.

use crate::{
    audit, authdeps,
    fapi::{self, Body_, Fail, Fields, Res, VErr},
    mailer, pyval, store, util, vault, x_settings as x, HResult, Req, Router, S,
};
use serde_json::{json, Map, Value};
use sqlx::Row;

const MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";

pub fn register_settings(r: &mut Router) {
    r.get("/api/v1/settings/integration", get_integration);
    r.put("/api/v1/settings/integration", put_integration);
    r.get("/api/v1/settings/platform", get_platform);
    r.put("/api/v1/settings/platform", put_platform);
    r.get("/api/v1/settings/zabbix-module", get_zabbix_module);
    r.put("/api/v1/settings/zabbix-module", put_zabbix_module);
    r.get("/api/v1/settings/mcp", get_mcp);
    r.put("/api/v1/settings/mcp", put_mcp);
}
pub fn register_mail_settings(r: &mut Router) {
    r.get("/api/v1/settings/mail", get_mail);
    r.put("/api/v1/settings/mail", put_mail);
    r.post("/api/v1/settings/mail/test", test_mail);
}
pub fn register_modules(r: &mut Router) {
    r.get("/api/v1/integrations/modules", list_modules);
    r.put("/api/v1/integrations/modules/{key}", switch_module);
}
pub fn register_modules_internal(r: &mut Router) {
    r.get("/api/v1/internal/modules", internal_modules);
}
pub fn register_integrations(r: &mut Router) {
    r.get("/api/v1/integrations/state", get_state);
    r.put("/api/v1/integrations/plugins/{axis}/{name}", toggle_plugin);
    r.put("/api/v1/integrations/config/{kind}", put_config);
}
pub fn register_integrations_internal(r: &mut Router) {
    r.get("/api/v1/internal/integration-state", internal_integration_state);
}

/// Router-level service token, then the route's role dependency.
fn gate(s: &S, r: &Req, superadmin: bool) -> Res<()> {
    authdeps::require_service_token(s, r)?;
    if superadmin {
        authdeps::require_superadmin(r)
    } else {
        authdeps::require_admin(r)
    }
}

fn actor(r: &Req) -> (Option<String>, Option<String>) {
    (r.header("x-user-id"), r.header("x-user-name"))
}

fn truthy(v: Option<&Value>) -> bool {
    v.is_some_and(pyval::truthy)
}

// ------------------------------------------------------------------ settings.py

fn redacted(v: &Value) -> Value {
    let g = |k: &str| v.get(k).cloned().unwrap_or_else(|| json!(""));
    json!({
        "zabbix_console_url": g("zabbix_console_url"),
        "zabbix_api_url": g("zabbix_api_url"),
        "zabbix_api_token_configured": truthy(v.get("zabbix_api_token")),
    })
}

async fn get_integration(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    util::ok(200, &redacted(&store::setting_value(&s, "integration").await?))
}

async fn put_integration(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let console = f.def_str("zabbix_console_url", "", None);
    let api = f.def_str("zabbix_api_url", "", None);
    let token = f.def_str("zabbix_api_token", "", None);
    f.done()?;
    let (console, api, token) = (console.unwrap(), api.unwrap(), token.unwrap());
    let current = store::setting_value(&s, "integration").await?;
    let t = x::py_trim(&token);
    // A blank token keeps the stored one, unless the API URL changes: the stored token belongs
    // to the old server and is never sent to a new one (review L-5).
    let url_changed = json!(x::py_trim(&api)) != current.get("zabbix_api_url").cloned().unwrap_or_else(|| json!(""));
    let tok = if !t.is_empty() {
        json!(t)
    } else if url_changed {
        json!("")
    } else {
        current.get("zabbix_api_token").cloned().unwrap_or_else(|| json!(""))
    };
    let new = json!({
        "zabbix_console_url": x::py_trim(&console),
        "zabbix_api_url": x::py_trim(&api),
        "zabbix_api_token": tok,
    });
    x::upsert(&s, "integration", &new).await?;
    let (aid, aname) = actor(&r);
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: aid.as_deref(),
            username: aname.as_deref().unwrap_or(""),
            action: "settings.update",
            resource_type: "settings",
            resource_id: "integration",
            details: Some(json!({
                "zabbix_console_url": new["zabbix_console_url"], "zabbix_api_url": new["zabbix_api_url"],
                "token_set": truthy(new.get("zabbix_api_token")),
            })),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    util::ok(200, &redacted(&new))
}

async fn get_platform(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    util::ok(
        200,
        &store::merged(store::platform_defaults(), store::setting_value(&s, "platform").await?),
    )
}

async fn put_platform(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let rl = f.def_int("rate_limit_requests", 600);
    let rw = f.def_int("rate_limit_window_seconds", 60);
    let si = f.def_int("session_idle_minutes", 30);
    let sa = f.def_int("session_absolute_hours", 8);
    let ll = f.def_str("log_level", "INFO", None);
    let em = f.def_int("elevated_session_minutes", 30);
    let ad = f.def_int("authorization_default_ttl_days", 90);
    let ap = f.def_str("app_public_url", "", None);
    let tz = f.def_str("default_timezone", "Asia/Kolkata", None);
    if let Some(tzv) = &tz {
        let t = x::py_trim(tzv);
        let t = if t.is_empty() { "Asia/Kolkata" } else { t };
        if !x::tz_known(t) {
            f.errs.push(
                VErr::new(
                    "value_error",
                    fapi::body_loc("default_timezone"),
                    format!("Value error, unknown time zone: {t}"),
                    json!(tzv),
                )
                .with_ctx(json!({"error": {}})),
            );
        }
    }
    f.done()?;
    let ll = ll.unwrap().to_uppercase();
    let new = json!({
        "rate_limit_requests": x::clamp(rl.unwrap(), 10, 100_000),
        "rate_limit_window_seconds": x::clamp(rw.unwrap(), 1, 3600),
        "session_idle_minutes": x::clamp(si.unwrap(), 1, 1440),
        "session_absolute_hours": x::clamp(sa.unwrap(), 1, 168),
        "elevated_session_minutes": x::clamp(em.unwrap(), 5, 240),
        "authorization_default_ttl_days": x::clamp(ad.unwrap(), 1, 3650),
        "log_level": if ["DEBUG", "INFO", "WARNING", "ERROR"].contains(&ll.as_str()) { ll } else { "INFO".into() },
        "app_public_url": x::py_trim(&ap.unwrap()),
    });
    let (aid, aname) = actor(&r);
    x::put_value(&s, "platform", &new, aid.as_deref(), aname.as_deref()).await?;
    util::ok(200, &new)
}

async fn get_zabbix_module(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    util::ok(
        200,
        &store::merged(
            json!({"enabled": false, "trusted_ips": [], "elevated_rate_limit": 5000}),
            store::setting_value(&s, "zabbix_module").await?,
        ),
    )
}

async fn put_zabbix_module(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let en = f.def_bool("enabled", false);
    let ips = f.list_str("trusted_ips", false);
    let rate = f.def_int("elevated_rate_limit", 5000);
    f.done()?;
    let ips: Vec<String> = ips
        .unwrap()
        .iter()
        .map(|i| x::py_trim(i).to_string())
        .filter(|i| !i.is_empty())
        .collect();
    let new = json!({
        "enabled": en.unwrap(), "trusted_ips": ips,
        "elevated_rate_limit": x::clamp(rate.unwrap(), 10, 1_000_000),
    });
    let (aid, aname) = actor(&r);
    x::put_value(&s, "zabbix_module", &new, aid.as_deref(), aname.as_deref()).await?;
    util::ok(200, &new)
}

async fn get_mcp(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    util::ok(200, &sr_mcpsettings::normalize(&store::setting_value(&s, "mcp").await?))
}

async fn put_mcp(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let en = f.def_bool("enabled", true);
    let aw = f.def_bool("allow_write_tools", true);
    let cpm = f.def_int("calls_per_minute", 60);
    let ids = f.opt_list_str("agent_template_ids");
    f.done()?;
    let cpm = cpm.unwrap();
    if !sr_mcpsettings::CALLS_PER_MINUTE_CHOICES.iter().any(|c| *c as i128 == cpm) {
        let list: Vec<String> = sr_mcpsettings::CALLS_PER_MINUTE_CHOICES.iter().map(|c| c.to_string()).collect();
        return fapi::http(422, format!("calls_per_minute must be one of {}", list.join(", ")));
    }
    let ids = ids.unwrap().map(|v| {
        let vals: Vec<Value> = v.into_iter().map(Value::String).collect();
        sr_mcpsettings::clean_template_ids(&vals)
    });
    let new = json!({
        "enabled": en.unwrap(), "allow_write_tools": aw.unwrap(), "calls_per_minute": cpm as i64,
        "agent_template_ids": ids,
    });
    let (aid, aname) = actor(&r);
    x::put_value(&s, "mcp", &new, aid.as_deref(), aname.as_deref()).await?;
    util::ok(200, &new)
}

// ------------------------------------------------------------------ mail_settings.py

fn mask(v: &str) -> &str {
    if v.is_empty() {
        ""
    } else {
        MASK
    }
}

fn public(c: &mailer::MailSettings) -> Value {
    json!({
        "provider": c.provider, "enabled": c.enabled, "from_address": c.from_address,
        "from_name": c.from_name, "smtp_host": c.smtp_host, "smtp_port": c.smtp_port,
        "smtp_username": c.smtp_username, "smtp_password": mask(&c.smtp_password),
        "smtp_use_tls": c.smtp_use_tls, "smtp_tls_verify": c.smtp_tls_verify, "graph_tenant_id": c.graph_tenant_id,
        "graph_client_id": c.graph_client_id, "graph_client_secret": mask(&c.graph_client_secret),
        "graph_sender_upn": c.graph_sender_upn, "updated_at": util::isoformat_opt(c.updated_at),
    })
}

async fn get_mail(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    util::ok(200, &public(&mailer::get_mail_settings(&s).await?))
}

async fn put_mail(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let provider = f.def_str("provider", "", None);
    let enabled = f.def_bool("enabled", false);
    let from_address = f.def_str("from_address", "", None);
    let from_name = f.def_str("from_name", "", None);
    let smtp_host = f.def_str("smtp_host", "", None);
    let smtp_port = f.def_int("smtp_port", 587);
    let smtp_username = f.def_str("smtp_username", "", None);
    let smtp_password = f.opt_str("smtp_password");
    let smtp_use_tls = f.def_bool("smtp_use_tls", true);
    let smtp_tls_verify = f.def_bool("smtp_tls_verify", true);
    let tenant = f.def_str("graph_tenant_id", "", None);
    let client = f.def_str("graph_client_id", "", None);
    let secret = f.opt_str("graph_client_secret");
    let upn = f.def_str("graph_sender_upn", "", None);
    f.done()?;
    let old = mailer::get_mail_settings(&s).await?;
    let mut n = old.clone();
    n.provider = provider.unwrap();
    n.enabled = enabled.unwrap();
    n.from_address = from_address.unwrap();
    n.from_name = from_name.unwrap();
    n.smtp_host = smtp_host.unwrap();
    n.smtp_port = i32::try_from(smtp_port.unwrap()).map_err(|_| Fail::Unhandled)?;
    n.smtp_username = smtp_username.unwrap();
    n.smtp_use_tls = smtp_use_tls.unwrap();
    n.smtp_tls_verify = smtp_tls_verify.unwrap();
    n.graph_tenant_id = tenant.unwrap();
    n.graph_client_id = client.unwrap();
    n.graph_sender_upn = upn.unwrap();
    if let Some(pw) = smtp_password.unwrap().filter(|p| p != MASK) {
        let (ct, dek) = if pw.is_empty() { (String::new(), None) } else { vault::seal_field(&s, &pw).await? };
        n.smtp_password = ct;
        n.smtp_password_dek = dek;
    }
    if let Some(pw) = secret.unwrap().filter(|p| p != MASK) {
        let (ct, dek) = if pw.is_empty() { (String::new(), None) } else { vault::seal_field(&s, &pw).await? };
        n.graph_client_secret = ct;
        n.graph_client_secret_dek = dek;
    }
    // The ORM sends an UPDATE (and onupdate=now()) only when some column really changed.
    let mut cmp = n.clone();
    cmp.updated_at = old.updated_at;
    if cmp != old {
        sqlx::query(
            "UPDATE za_mail_settings SET provider=$1, enabled=$2, from_address=$3, from_name=$4, smtp_host=$5, smtp_port=$6, smtp_username=$7, smtp_password=$8, smtp_password_dek=$9, smtp_use_tls=$10, graph_tenant_id=$11, graph_client_id=$12, graph_client_secret=$13, graph_client_secret_dek=$14, graph_sender_upn=$15, smtp_tls_verify=$16, updated_at=now() \
             WHERE id = (SELECT id FROM za_mail_settings LIMIT 1)",
        )
        .bind(&n.provider)
        .bind(n.enabled)
        .bind(&n.from_address)
        .bind(&n.from_name)
        .bind(&n.smtp_host)
        .bind(n.smtp_port)
        .bind(&n.smtp_username)
        .bind(&n.smtp_password)
        .bind(&n.smtp_password_dek)
        .bind(n.smtp_use_tls)
        .bind(&n.graph_tenant_id)
        .bind(&n.graph_client_id)
        .bind(&n.graph_client_secret)
        .bind(&n.graph_client_secret_dek)
        .bind(&n.graph_sender_upn)
        .bind(n.smtp_tls_verify)
        .execute(&s.db)
        .await?;
    }
    util::ok(200, &public(&mailer::get_mail_settings(&s).await?))
}

async fn test_mail(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let mut f = Fields::new(fapi::body_object(&body)?);
    let to = f.req_str("to", None, None);
    f.done()?;
    let t = std::time::Instant::now();
    let res = mailer::send_mail(
        &s,
        &to.unwrap(),
        "SeyalRun test email",
        "This is a test email from SeyalRun's mail settings.",
        None,
        None,
    )
    .await;
    let ms = (t.elapsed().as_secs_f64() * 1000.0).round_ties_even() as i64;
    match res {
        Ok(()) => util::ok(200, &json!({"ok": true, "latency_ms": ms, "error": ""})),
        Err(e) => util::ok(200, &json!({"ok": false, "latency_ms": ms, "error": e.0})),
    }
}

// ------------------------------------------------------------------ modules.py

fn merr<T>(e: String) -> Res<T> {
    tracing::error!("modules state: {e}");
    Err(Fail::Unhandled)
}

async fn list_modules(s: S, r: Req) -> HResult {
    gate(&s, &r, true)?;
    let st = store::setting_value(&s, "modules").await?;
    match sr_modules::describe(&st) {
        Ok(m) => util::ok(200, &json!({"modules": m})),
        Err(e) => merr(e),
    }
}

async fn switch_module(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let key = r.param(0).to_string();
    let mut f = Fields::new(fapi::body_object(&body)?);
    let enabled = f.req_bool("enabled");
    let reason = f.def_str("reason", "", Some(500));
    let password = f.def_str("password", "", Some(1024));
    f.done()?;
    let (enabled, reason, password) = (enabled.unwrap(), reason.unwrap(), password.unwrap());
    let Some(module) = sr_modules::by_key(&key) else {
        return fapi::http(404, format!("unknown module: {key}"));
    };
    if x::py_trim(&reason).chars().count() < 3 {
        return fapi::http(422, "A reason is required.");
    }
    let (aid, aname) = actor(&r);
    let Some(user) = store::user_by_id(&s, aid.as_deref().unwrap_or("")).await? else {
        return fapi::http(401, "not authenticated");
    };
    let ip = r.header("x-real-ip").unwrap_or_default();
    if !user.password_hash.is_empty() && !crate::security::verify_password(&password, &user.password_hash).await {
        audit::log_action(
            &s,
            &audit::Entry {
                user_id: Some(&user.id),
                username: &user.username,
                action: if enabled { "module.enable" } else { "module.disable" },
                resource_type: "module",
                resource_id: &key,
                details: Some(json!({"reason": "wrong password"})),
                ip_address: &ip,
                result: Some("failure"),
                ..Default::default()
            },
        )
        .await?;
        return fapi::http(403, "Password is not correct.");
    }
    let state = store::setting_value(&s, "modules").await?;
    let was = match sr_modules::is_enabled(&state, &key) {
        Ok(b) => b,
        Err(e) => return merr(e),
    };
    let at = util::isoformat(chrono::Timelike::with_nanosecond(&chrono::Utc::now(), 0).unwrap());
    let by = json!(aname.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| user.username.clone()));
    let new_state = match sr_modules::set_enabled(&state, &key, enabled, &by, &json!(at), &json!(x::py_trim(&reason))) {
        Ok(v) => v,
        Err(e) => return merr(e),
    };
    // state change and audit entry land in one transaction (log_action commits both)
    let mut tx = s.db.begin().await?;
    x::upsert_tx(&mut tx, "modules", &new_state).await?;
    audit::log_action_tx(
        &mut tx,
        &audit::Entry {
            user_id: Some(&user.id),
            username: &user.username,
            action: if enabled { "module.enable" } else { "module.disable" },
            resource_type: "module",
            resource_id: &key,
            details: Some(json!({"reason": x::py_trim(&reason), "was_enabled": was, "label": module.label})),
            ip_address: &ip,
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    tx.commit().await?;
    match sr_modules::describe(&new_state) {
        Ok(m) => util::ok(200, &json!({"modules": m})),
        Err(e) => merr(e),
    }
}

async fn internal_modules(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let st = store::setting_value(&s, "modules").await?;
    match sr_modules::disabled_keys(&st) {
        Ok(mut k) => {
            k.sort();
            util::ok(200, &json!({"disabled": k}))
        }
        Err(e) => merr(e),
    }
}

// ------------------------------------------------------------------ integrations.py

async fn get_state(s: S, r: Req) -> HResult {
    gate(&s, &r, false)?;
    let v = store::integration_state(&s).await?;
    util::ok(200, &json!({"disabled": v["disabled"], "config": x::redact(&v["config"])}))
}

async fn toggle_plugin(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let (axis, name) = (r.param(0).to_string(), r.param(1).to_string());
    let mut f = Fields::new(fapi::body_object(&body)?);
    let enabled = f.req_bool("enabled");
    f.done()?;
    let enabled = enabled.unwrap();
    match x::axis(&axis) {
        None => return fapi::http(404, format!("unknown plugin axis: {axis}")),
        Some((_, false, why)) => return fapi::http(409, why),
        _ => {}
    }
    let mut value = store::integration_state(&s).await?;
    // apply_toggle: copy every list, then rewrite this axis sorted
    let mut out = Map::new();
    if let Some(Value::Object(d)) = value.get("disabled") {
        for (k, v) in d {
            out.insert(k.clone(), v.clone());
        }
    }
    let mut cur: Vec<String> = out
        .get(&axis)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if enabled {
        cur.retain(|n| n != &name);
    } else if !cur.contains(&name) {
        cur.push(name.clone());
    }
    cur.sort();
    out.insert(axis.clone(), json!(cur));
    value["disabled"] = Value::Object(out);
    x::upsert(&s, "integrations", &value).await?;
    let (aid, aname) = actor(&r);
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: aid.as_deref(),
            username: aname.as_deref().unwrap_or(""),
            action: if enabled { "integration.plugin_enabled" } else { "integration.plugin_disabled" },
            resource_type: "plugin",
            resource_id: &format!("{axis}/{name}"),
            details: Some(json!({"axis": axis, "plugin": name, "enabled": enabled})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    util::ok(200, &json!({"disabled": value["disabled"]}))
}

async fn put_config(s: S, r: Req) -> HResult {
    let body = fapi::read_body(&r.headers, &r.body)?;
    gate(&s, &r, true)?;
    let kind = r.param(0).to_string();
    let mut f = Fields::new(fapi::body_object(&body)?);
    let values = f.def_dict("values");
    f.done()?;
    if kind != "galaxy" {
        return fapi::http(404, format!("unknown integration: {kind}"));
    }
    let secrets = ["api_key"];
    let mut value = store::integration_state(&s).await?;
    let mut config = match value.get("config") {
        Some(Value::Object(c)) => c.clone(),
        _ => Map::new(),
    };
    let current = match config.get(&kind) {
        Some(Value::Object(c)) => c.clone(),
        _ => Map::new(),
    };
    let mut incoming: Map<String, Value> = values
        .unwrap()
        .into_iter()
        .map(|(k, v)| match v {
            Value::String(t) => (k, json!(x::py_trim(&t))),
            o => (k, o),
        })
        .collect();
    for sct in secrets {
        if !truthy(incoming.get(sct)) {
            incoming.shift_remove(sct);
            if truthy(current.get(sct)) {
                incoming.insert(sct.to_string(), current[sct].clone());
            }
        }
    }
    config.insert(kind.clone(), Value::Object(incoming.clone()));
    value["config"] = Value::Object(config.clone());
    x::upsert(&s, "integrations", &value).await?;
    let mut fields: Vec<&String> = incoming.keys().filter(|k| !secrets.contains(&k.as_str())).collect();
    fields.sort();
    let (aid, aname) = actor(&r);
    audit::log_action(
        &s,
        &audit::Entry {
            user_id: aid.as_deref(),
            username: aname.as_deref().unwrap_or(""),
            action: "integration.config_update",
            resource_type: "integration",
            resource_id: &kind,
            details: Some(json!({"integration": kind, "fields": fields})),
            result: Some("success"),
            ..Default::default()
        },
    )
    .await?;
    util::ok(200, &x::redact(&Value::Object(config))[&kind])
}

/// Redacted like the admin view: every service polls this with the shared service token.
async fn internal_integration_state(s: S, r: Req) -> HResult {
    authdeps::require_service_token(&s, &r)?;
    let v = store::integration_state(&s).await?;
    let m = store::setting_value(&s, "modules").await?;
    let mut off = match sr_modules::disabled_keys(&m) {
        Ok(k) => k,
        Err(e) => return merr(e),
    };
    off.sort();
    util::ok(200, &json!({"disabled": v["disabled"], "config": x::redact(&v["config"]), "modules_disabled": off}))
}

#[allow(dead_code)]
fn _u(_: Body_, _: &sqlx::postgres::PgRow) {
    let _ = <sqlx::postgres::PgRow as Row>::columns;
}
