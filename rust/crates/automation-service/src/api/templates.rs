//! app/api/job_templates.py.

use super::projects::{no_content, writer};
use crate::approval::{any_production_hosts, caller_waiver, without_internal, PRODUCTION, TEMPLATE, WAIVER_PARAM};
use crate::attribution::with_editor;
use crate::controller;
use crate::deps::Deps;
use crate::exec::RunRequest;
use crate::fapi::{
    check_bool, http, json_response, model_input_error, read_body, Body_, Fail, Fields, Res, VErr,
};
use crate::models::{self, db_err, get_template, now, Template, TEMPLATE_COLS};
use crate::params::{
    caller_reserved_vars, filter_caller_params, reserved_refusal, template_code_params, template_reserved_vars,
};
use crate::run_authz::{template_legs, Leg};
use crate::pyval::{dumps_db, py_str, truthy};
use crate::runner::{self, ExecOpts};
use crate::util::{shlex_quote, urlparse, NO_RERUN_ACTIONS};
use crate::Ctx;
use axum::response::Response;
use serde_json::{json, Map, Value};
use sqlx::Row;

fn is_no_rerun(a: &str) -> bool {
    NO_RERUN_ACTIONS.contains(&a)
}

/// `_check_template`: package/reboot ops exist only as built-ins; "_" params are the service's.
fn check_template(action_type: &str, default_params: Option<&Map<String, Value>>) -> Res<()> {
    if is_no_rerun(action_type) {
        return http(400, format!("{action_type} is built in and cannot be used in a template"));
    }
    if let Some(p) = default_params {
        let mut bad: Vec<&String> = p.keys().filter(|k| k.starts_with('_')).collect();
        bad.sort();
        if !bad.is_empty() {
            let joined = bad.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
            let cut: String = joined.chars().take(200).collect();
            return http(400, format!("reserved parameter name(s): {cut}"));
        }
    }
    Ok(())
}

/// `_check_reserved_vars`: a template that sets an ansible_* variable, or lets a caller set
/// one, is a superadmin's to save (real role).
fn check_reserved_vars(real_role: Option<&str>, default_params: &Value, allowed_param_keys: &Value, survey_schema: &Value) -> Res<()> {
    let names = template_reserved_vars(default_params, allowed_param_keys, survey_schema);
    if !names.is_empty() && real_role != Some("superadmin") {
        return http(403, reserved_refusal(&names));
    }
    Ok(())
}

fn to_i32(n: i128) -> Res<i32> {
    i32::try_from(n).map_err(|_| Fail::Unhandled)
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().map(|s| Value::String(s.clone())).collect())
}

pub async fn list_templates(c: &Ctx) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.template_reader()?;
    let mut quick: Option<bool> = None;
    if let Some(q) = c.query_last("quick_action") {
        match check_bool(&Value::String(q.clone()), vec![json!("query"), json!("quick_action")]) {
            Ok(b) => quick = Some(b),
            Err(e) => d.errs.push(e),
        }
    }
    d.finish()?;
    let mut sql = format!("SELECT {TEMPLATE_COLS} FROM za_job_templates WHERE enabled IS TRUE");
    if quick.is_some() {
        sql.push_str(" AND quick_action IS $1");
    }
    sql.push_str(" ORDER BY created_at DESC");
    let sql = sql.replace("IS $1", "= $1");
    let mut q = sqlx::query(&sql);
    if let Some(b) = quick {
        q = q.bind(b);
    }
    let rows = q.fetch_all(&c.s.db).await.map_err(db_err)?;
    let mut out = vec![];
    for r in rows {
        out.push(Template::from_row(&r).map_err(db_err)?.out());
    }
    Ok(json_response(200, &Value::Array(out)))
}

struct TemplateIn {
    project_id: String,
    name: String,
    description: String,
    action_type: String,
    playbook_path: String,
    script_content: String,
    target_scope: String,
    target_host_ids: Vec<String>,
    target_host_group_id: Option<String>,
    credential_id: Option<String>,
    subject_credential_id: Option<String>,
    survey_schema: Map<String, Value>,
    default_params: Map<String, Value>,
    allowed_param_keys: Vec<String>,
    quick_action: bool,
    enabled: bool,
    timeout_seconds: Option<i128>,
    retry_count: i128,
    retry_delay_seconds: i128,
    max_parallel: i128,
    forks: Option<i128>,
    requires_approval: bool,
    approver_role: Option<String>,
    chain_steps: Vec<Value>,
}

fn parse_create(body: &Body_, errs: &mut Vec<VErr>) -> Option<TemplateIn> {
    if let Some(e) = model_input_error(body) {
        errs.push(e);
        return None;
    }
    let Body_::Json(Value::Object(o)) = body else {
        return None;
    };
    let mut f = Fields::new(o);
    let project_id = f.req_str("project_id", None, None);
    let name = f.req_str("name", None, None);
    let description = f.def_str("description", "", None);
    let action_type = f.req_str("action_type", None, None);
    let playbook_path = f.def_str("playbook_path", "", None);
    let script_content = f.def_str("script_content", "", None);
    let target_scope = f.def_str("target_scope", "hosts", None);
    let target_host_ids = f.str_list("target_host_ids", false, None, None);
    let target_host_group_id = f.opt_str("target_host_group_id");
    let credential_id = f.opt_str("credential_id");
    let subject_credential_id = f.opt_str("subject_credential_id");
    let survey_schema = f.def_dict("survey_schema");
    let default_params = f.def_dict("default_params");
    let allowed_param_keys = f.str_list("allowed_param_keys", false, None, None);
    let quick_action = f.def_bool("quick_action", false);
    let enabled = f.def_bool("enabled", true);
    let timeout_seconds = f.opt_int("timeout_seconds");
    let retry_count = f.def_int("retry_count", 0);
    let retry_delay_seconds = f.def_int("retry_delay_seconds", 30);
    let max_parallel = f.def_int("max_parallel", 1);
    let forks = f.opt_int("forks");
    let requires_approval = f.def_bool("requires_approval", false);
    let approver_role = f.opt_str("approver_role");
    let chain_steps = f.dict_list("chain_steps", false);
    if !f.errs.is_empty() {
        errs.extend(f.errs);
        return None;
    }
    Some(TemplateIn {
        project_id: project_id?,
        name: name?,
        description: description?,
        action_type: action_type?,
        playbook_path: playbook_path?,
        script_content: script_content?,
        target_scope: target_scope?,
        target_host_ids: target_host_ids?,
        target_host_group_id: target_host_group_id?,
        credential_id: credential_id?,
        subject_credential_id: subject_credential_id?,
        survey_schema: survey_schema?,
        default_params: default_params?,
        allowed_param_keys: allowed_param_keys?,
        quick_action: quick_action?,
        enabled: enabled?,
        timeout_seconds: timeout_seconds?,
        retry_count: retry_count?,
        retry_delay_seconds: retry_delay_seconds?,
        max_parallel: max_parallel?,
        forks: forks?,
        requires_approval: requires_approval?,
        approver_role: approver_role?,
        chain_steps: chain_steps?,
    })
}

pub async fn create_template(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    let parsed = parse_create(&body, &mut d.errs);
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let p = parsed.ok_or(Fail::Unhandled)?;
    check_template(&p.action_type, Some(&p.default_params))?;
    // Code that runs on the SeyalRun server itself is a superadmin's to write (real role, never
    // the write-vouched X-User-Role).
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");
    if !controller::may_save(
        real_role.as_deref(),
        &p.action_type,
        &Value::Object(p.default_params.clone()),
        Some(&p.script_content),
    ) {
        return http(403, controller::SUPERADMIN_ONLY);
    }
    check_reserved_vars(
        real_role.as_deref(),
        &Value::Object(p.default_params.clone()),
        &strs(&p.allowed_param_keys),
        &Value::Object(p.survey_schema.clone()),
    )?;
    let id = models::new_id();
    let t = now();
    // Whoever saves a template points it at hosts and a credential others will later use on
    // their word: a non-admin (real role) needs the grants to run it themselves (run_authz).
    {
        let mut leg = Leg {
            target_host_ids: p.target_host_ids.iter().map(|h| Value::String(h.clone())).collect(),
            mode: Some("default".into()),
            pinned_credential_id: p.credential_id.clone().map(Value::String),
            action_type: Some(p.action_type.clone()),
            ..Default::default()
        };
        let mut dp = p.default_params.clone();
        if let Some(subject) = p.subject_credential_id.as_deref().filter(|x| !x.is_empty()) {
            if crate::run_authz::ACCOUNT_ACTIONS.contains(&p.action_type.as_str())
                && !dp.get("subject_credential_id").is_some_and(truthy)
            {
                dp.insert("subject_credential_id".into(), Value::String(subject.to_string()));
            }
        }
        leg.params = Some(Value::Object(dp));
        let mut legs = vec![leg];
        if p.action_type == "chain" {
            let steps = crate::run_authz::step_templates(&c.s, &Value::Array(p.chain_steps.clone())).await?;
            legs.extend(crate::run_authz::chain_legs(&steps));
        }
        crate::run_authz::authorize_run(&c.s, real_role.as_deref(), &user_id, &legs).await?;
    }
    sqlx::query(
        "INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, \
         script_content, target_scope, target_host_ids, target_host_group_id, credential_id, \
         subject_credential_id, survey_schema, default_params, allowed_param_keys, quick_action, enabled, \
         created_by, editor_ids, timeout_seconds, retry_count, retry_delay_seconds, max_parallel, forks, \
         requires_approval, approver_role, chain_steps, created_at, updated_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text::json,$10,$11,$12,$13::text::json,$14::text::json,\
         $15::text::json,$16,$17,$18,$19::text::json,$20,$21,$22,$23,$24,$25,$26,$27::text::json,$28,$28)",
    )
    .bind(&id)
    .bind(&p.project_id)
    .bind(&p.name)
    .bind(&p.description)
    .bind(&p.action_type)
    .bind(&p.playbook_path)
    .bind(&p.script_content)
    .bind(&p.target_scope)
    .bind(dumps_db(&strs(&p.target_host_ids)))
    .bind(&p.target_host_group_id)
    .bind(&p.credential_id)
    .bind(&p.subject_credential_id)
    .bind(dumps_db(&Value::Object(p.survey_schema.clone())))
    .bind(dumps_db(&Value::Object(p.default_params.clone())))
    .bind(dumps_db(&strs(&p.allowed_param_keys)))
    .bind(p.quick_action)
    .bind(p.enabled)
    .bind(&user_id)
    .bind(dumps_db(&json!([user_id])))
    .bind(p.timeout_seconds.map(to_i32).transpose()?)
    .bind(to_i32(p.retry_count)?)
    .bind(to_i32(p.retry_delay_seconds)?)
    .bind(to_i32(p.max_parallel)?)
    .bind(p.forks.map(to_i32).transpose()?)
    .bind(p.requires_approval)
    .bind(&p.approver_role)
    .bind(dumps_db(&Value::Array(p.chain_steps.clone())))
    .bind(t)
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let tmpl = get_template(&c.s.db, &id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(201, &tmpl.out()))
}

const IMPORT_HOSTS: [&str; 2] = ["github.com", "raw.githubusercontent.com"];
const IMPORT_MAX_BYTES: usize = 512_000;

fn to_raw_github_url(url: &str) -> Result<String, String> {
    let p = urlparse(url);
    if p.hostname.as_deref() == Some("raw.githubusercontent.com") {
        return Ok(url.to_string());
    }
    if p.hostname.as_deref() == Some("github.com") {
        let parts: Vec<&str> = p.path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 5 && parts[2] == "blob" {
            return Ok(format!(
                "https://raw.githubusercontent.com/{}/{}/{}/{}",
                parts[0],
                parts[1],
                parts[3],
                parts[4..].join("/")
            ));
        }
    }
    Err("unsupported GitHub URL — use a github.com blob link (…/blob/branch/path) or a raw.githubusercontent.com link".into())
}

/// Hardening beyond Python: the URL the HTTP client will really dial must agree with the
/// allowlist as urllib.parse sees it (a backslash or other parser-differential trick that makes
/// urlparse report github.com while the client dials another host is refused).
fn client_agrees(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some_and(|h| IMPORT_HOSTS.contains(&h))
            && u.username().is_empty()
            && u.password().is_none()
            && (u.port().is_none())
    })
}

pub async fn import_playbook(c: &Ctx, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let mut url = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        url = f.req_str("url", None, None);
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let url = url.ok_or(Fail::Unhandled)?;
    let parsed = urlparse(&url);
    let host_ok = parsed.hostname.as_deref().is_some_and(|h| IMPORT_HOSTS.contains(&h));
    if parsed.scheme != "https" || !host_ok {
        return http(400, "only https://github.com or https://raw.githubusercontent.com URLs are supported");
    }
    let raw_url = match to_raw_github_url(&url) {
        Ok(u) => u,
        Err(m) => return http(400, m),
    };
    let rp = urlparse(&raw_url);
    if rp.scheme != "https" || !rp.hostname.as_deref().is_some_and(|h| IMPORT_HOSTS.contains(&h)) {
        return http(400, "resolved URL is not on an allowed host");
    }
    if !client_agrees(&raw_url) {
        return http(400, "resolved URL is not on an allowed host");
    }
    let resp = c
        .s
        .http
        .get(&raw_url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await;
    let mut resp = match resp {
        Ok(r) => r,
        Err(e) => {
            // Python chains the httpx error (`from exc`); the cause is kept for the operator here too.
            // The URL (and any query string) stays out of the log.
            eprintln!("import-playbook: GitHub request failed: {:?}", e.without_url());
            return http(502, "could not reach GitHub");
        }
    };
    let code = resp.status().as_u16();
    if code != 200 {
        return http(
            502,
            format!("GitHub returned {code} — check the URL and that the file/branch exists"),
        );
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(ch)) => {
                buf.extend_from_slice(&ch);
                if buf.len() > IMPORT_MAX_BYTES {
                    return http(400, "file too large (500KB limit)");
                }
            }
            Ok(None) => break,
            Err(_) => return http(502, "could not reach GitHub"),
        }
    }
    Ok(json_response(
        200,
        &json!({"content": String::from_utf8_lossy(&buf), "source_url": raw_url}),
    ))
}

pub async fn get_template_route(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    d.template_reader()?;
    d.finish()?;
    match get_template(&c.s.db, id).await? {
        Some(t) => Ok(json_response(200, &t.out())),
        None => http(404, "Not Found"),
    }
}

pub async fn update_template(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    let user_id = d.user_id();
    let mut upd: Option<Map<String, Value>> = None;
    let mut action_param: Option<String> = None;
    let mut dp_param: Option<Map<String, Value>> = None;
    if let Some(e) = model_input_error(&body) {
        d.errs.push(e);
    } else if let Body_::Json(Value::Object(o)) = &body {
        let mut f = Fields::new(o);
        let mut ch = Map::new();
        macro_rules! put {
            ($name:expr, $res:expr) => {
                if let Some(Some(v)) = $res {
                    ch.insert($name.to_string(), v);
                }
            };
        }
        let sv = |o: Option<Option<String>>| o.map(|x| x.map(Value::String));
        let iv = |o: Option<Option<i128>>| o.map(|x| x.map(|n| json!(n as i64)));
        let bv = |o: Option<Option<bool>>| o.map(|x| x.map(Value::Bool));
        put!("name", sv(f.opt_str("name")));
        put!("description", sv(f.opt_str("description")));
        put!("action_type", sv(f.opt_str("action_type")));
        put!("playbook_path", sv(f.opt_str("playbook_path")));
        put!("script_content", sv(f.opt_str("script_content")));
        put!("target_scope", sv(f.opt_str("target_scope")));
        put!("target_host_ids", f.opt_str_list("target_host_ids").map(|x| x.map(|v| strs(&v))));
        put!("credential_id", sv(f.opt_str("credential_id")));
        put!("subject_credential_id", sv(f.opt_str("subject_credential_id")));
        put!("quick_action", bv(f.opt_bool("quick_action")));
        put!("enabled", bv(f.opt_bool("enabled")));
        put!("survey_schema", f.opt_dict("survey_schema").map(|x| x.map(Value::Object)));
        put!("default_params", f.opt_dict("default_params").map(|x| x.map(Value::Object)));
        put!("allowed_param_keys", f.opt_str_list("allowed_param_keys").map(|x| x.map(|v| strs(&v))));
        put!("timeout_seconds", iv(f.opt_int("timeout_seconds")));
        put!("retry_count", iv(f.opt_int("retry_count")));
        put!("retry_delay_seconds", iv(f.opt_int("retry_delay_seconds")));
        put!("max_parallel", iv(f.opt_int("max_parallel")));
        put!("forks", iv(f.opt_int("forks")));
        put!("requires_approval", bv(f.opt_bool("requires_approval")));
        put!("approver_role", sv(f.opt_str("approver_role")));
        put!("chain_steps", f.opt_dict_list("chain_steps").map(|x| x.map(Value::Array)));
        if f.errs.is_empty() {
            action_param = ch.get("action_type").and_then(|v| v.as_str()).map(str::to_string);
            dp_param = ch.get("default_params").and_then(|v| v.as_object()).cloned();
            upd = Some(ch);
        }
        d.errs.extend(f.errs);
    }
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let Some(mut t) = get_template(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    let mut changes = upd.ok_or(Fail::Unhandled)?;
    if is_no_rerun(&t.action_type) {
        changes.remove("action_type");
        check_template("", dp_param.as_ref())?;
    } else {
        let a = action_param.filter(|a| !a.is_empty()).unwrap_or_else(|| t.action_type.clone());
        check_template(&a, dp_param.as_ref())?;
    }
    let before = t.clone();
    for (k, v) in &changes {
        match k.as_str() {
            "name" => t.name = v.as_str().unwrap_or_default().into(),
            "description" => t.description = v.as_str().unwrap_or_default().into(),
            "action_type" => t.action_type = v.as_str().unwrap_or_default().into(),
            "playbook_path" => t.playbook_path = v.as_str().unwrap_or_default().into(),
            "script_content" => t.script_content = v.as_str().unwrap_or_default().into(),
            "target_scope" => t.target_scope = v.as_str().unwrap_or_default().into(),
            "target_host_ids" => t.target_host_ids = v.clone(),
            "credential_id" => t.credential_id = v.as_str().map(str::to_string),
            "subject_credential_id" => t.subject_credential_id = v.as_str().map(str::to_string),
            "quick_action" => t.quick_action = v.as_bool().unwrap_or_default(),
            "enabled" => t.enabled = v.as_bool().unwrap_or_default(),
            "survey_schema" => t.survey_schema = v.clone(),
            "default_params" => t.default_params = v.clone(),
            "allowed_param_keys" => t.allowed_param_keys = v.clone(),
            "timeout_seconds" => t.timeout_seconds = Some(to_i32(v.as_i64().unwrap_or(0) as i128)?),
            "retry_count" => t.retry_count = to_i32(v.as_i64().unwrap_or(0) as i128)?,
            "retry_delay_seconds" => t.retry_delay_seconds = to_i32(v.as_i64().unwrap_or(0) as i128)?,
            "max_parallel" => t.max_parallel = to_i32(v.as_i64().unwrap_or(0) as i128)?,
            "forks" => t.forks = Some(to_i32(v.as_i64().unwrap_or(0) as i128)?),
            "requires_approval" => t.requires_approval = v.as_bool().unwrap_or_default(),
            "approver_role" => t.approver_role = v.as_str().map(str::to_string),
            "chain_steps" => t.chain_steps = v.clone(),
            _ => {}
        }
    }
    // Judged on the template as it would be saved: editing one that runs on the SeyalRun server
    // (its script included) is a superadmin's to do, as creating it is.
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");
    if !controller::may_save(real_role.as_deref(), &t.action_type, &t.default_params, Some(&t.script_content)) {
        return http(403, controller::SUPERADMIN_ONLY);
    }
    check_reserved_vars(real_role.as_deref(), &t.default_params, &t.allowed_param_keys, &t.survey_schema)?;
    // Switching a template's approval off (or to a weaker approver) is an admin's call.
    if crate::run_authz::approval_changed(&before, &t) && !crate::run_authz::is_admin(real_role.as_deref()) {
        return http(403, crate::run_authz::APPROVAL_ADMIN_ONLY);
    }
    // An edit that changes what the template runs or where is the editor's to answer for.
    if crate::run_authz::template_changed(&before, &t) {
        crate::run_authz::authorize_save(&c.s, real_role.as_deref(), &user_id, &t).await?;
    }
    t.editor_ids = Some(Value::Array(with_editor(t.editor_ids.as_ref(), &user_id)));
    sqlx::query(
        "UPDATE za_job_templates SET name=$2, description=$3, action_type=$4, playbook_path=$5, script_content=$6, \
         target_scope=$7, target_host_ids=$8::text::json, credential_id=$9, subject_credential_id=$10, \
         survey_schema=$11::text::json, default_params=$12::text::json, allowed_param_keys=$13::text::json, \
         quick_action=$14, enabled=$15, timeout_seconds=$16, retry_count=$17, retry_delay_seconds=$18, \
         max_parallel=$19, forks=$20, requires_approval=$21, approver_role=$22, chain_steps=$23::text::json, \
         editor_ids=$24::text::json, updated_at=$25 WHERE id=$1",
    )
    .bind(id)
    .bind(&t.name)
    .bind(&t.description)
    .bind(&t.action_type)
    .bind(&t.playbook_path)
    .bind(&t.script_content)
    .bind(&t.target_scope)
    .bind(dumps_db(&t.target_host_ids))
    .bind(&t.credential_id)
    .bind(&t.subject_credential_id)
    .bind(dumps_db(&t.survey_schema))
    .bind(dumps_db(&t.default_params))
    .bind(dumps_db(&t.allowed_param_keys))
    .bind(t.quick_action)
    .bind(t.enabled)
    .bind(t.timeout_seconds)
    .bind(t.retry_count)
    .bind(t.retry_delay_seconds)
    .bind(t.max_parallel)
    .bind(t.forks)
    .bind(t.requires_approval)
    .bind(&t.approver_role)
    .bind(dumps_db(&t.chain_steps))
    .bind(t.editor_ids.as_ref().map(dumps_db))
    .bind(now())
    .execute(&c.s.db)
    .await
    .map_err(db_err)?;
    let t = get_template(&c.s.db, id).await?.ok_or(Fail::Unhandled)?;
    Ok(json_response(200, &t.out()))
}

pub async fn delete_template(c: &Ctx, id: &str) -> Res<Response> {
    let mut d = Deps::new(c);
    d.service_token()?;
    let role = d.role();
    d.finish()?;
    if !writer(&role) {
        return http(403, "automation write access required");
    }
    let r = sqlx::query("DELETE FROM za_job_templates WHERE id = $1 RETURNING id")
        .bind(id)
        .fetch_optional(&c.s.db)
        .await
        .map_err(db_err)?;
    if r.is_none() {
        return http(404, "Not Found");
    }
    Ok(no_content())
}

struct RunIn {
    params: Map<String, Value>,
    target_host_ids: Option<Vec<String>>,
    target_host_group_id: Option<String>,
    credential_mode: String,
    credential_id: Option<String>,
    host_credentials: Map<String, Value>,
    dry_run: bool,
}

fn parse_run(body: &Body_, errs: &mut Vec<VErr>) -> Option<RunIn> {
    if let Some(e) = model_input_error(body) {
        errs.push(e);
        return None;
    }
    let Body_::Json(Value::Object(o)) = body else {
        return None;
    };
    let mut f = Fields::new(o);
    let params = f.def_dict("params");
    let target_host_ids = f.opt_str_list("target_host_ids");
    let target_host_group_id = f.opt_str("target_host_group_id");
    let credential_mode = f.def_str("credential_mode", "default", None);
    let credential_id = f.opt_str("credential_id");
    let host_credentials = f.str_map("host_credentials");
    let dry_run = f.def_bool("dry_run", false);
    if !f.errs.is_empty() {
        errs.extend(f.errs);
        return None;
    }
    Some(RunIn {
        params: params?,
        target_host_ids: target_host_ids?,
        target_host_group_id: target_host_group_id?,
        credential_mode: credential_mode?,
        credential_id: credential_id?,
        host_credentials: host_credentials?,
        dry_run: dry_run?,
    })
}

/// Python `str(params.get(name, default))`.
fn str_of(m: &Map<String, Value>, key: &str, default: Option<&Value>) -> String {
    match m.get(key) {
        Some(v) => py_str(v),
        None => default.map(py_str).unwrap_or_default(),
    }
}

pub async fn run_template(c: &Ctx, id: &str, raw: &[u8]) -> Res<Response> {
    let body = read_body(&c.headers, raw)?;
    let mut d = Deps::new(c);
    d.service_token()?;
    // A signed-in person must be behind a run (the route's own dependency, so it runs before
    // the handler's parameters are resolved).
    d.require_user()?;
    let user_id = d.user_id();
    let parsed = parse_run(&body, &mut d.errs);
    d.finish()?;
    let payload = parsed.ok_or(Fail::Unhandled)?;

    let Some(tmpl) = get_template(&c.s.db, id).await? else {
        return http(404, "Not Found");
    };
    if !tmpl.enabled {
        return http(400, "template is disabled");
    }
    if is_no_rerun(&tmpl.action_type) {
        return http(400, "this template is run by Posture → Patching only");
    }

    let target_host_ids: Vec<Value> = match &payload.target_host_ids {
        Some(v) if !v.is_empty() => v.iter().map(|s| Value::String(s.clone())).collect(),
        _ => tmpl.host_ids(),
    };
    let caller_params = match filter_caller_params(&tmpl, &payload.params) {
        Ok(p) => p,
        Err(e) => return http(400, e.0),
    };
    let mut params = without_internal(&tmpl.default_params);
    for (k, v) in caller_params {
        params.insert(k, v);
    }

    // Runtime Variables (survey_schema.fields).
    let fields_v = match &tmpl.survey_schema {
        Value::Object(m) => m.get("fields").cloned().unwrap_or(Value::Null),
        Value::Null => Value::Null,
        v if !truthy(v) => Value::Null,
        _ => return Err(Fail::Unhandled), // `.get` on a non-dict
    };
    let survey_fields: Vec<Map<String, Value>> = match fields_v {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|f| match f {
                Value::Object(m) if m.get("name").is_some_and(truthy) => Some(m),
                _ => None,
            })
            .collect(),
        _ => vec![],
    };
    if !survey_fields.is_empty() {
        for f in &survey_fields {
            let name = match f.get("name") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => py_str(other),
                None => String::new(),
            };
            let default = f.get("default").cloned().unwrap_or_else(|| json!(""));
            let val = str_of(&params, &name, Some(&default));
            let prompt = match f.get("prompt") {
                Some(p) if truthy(p) => py_str(p),
                _ => py_str(f.get("name").unwrap_or(&Value::Null)),
            };
            if crate::pyval::py_strip(&val).is_empty() {
                return http(400, format!("'{prompt}' is required"));
            }
            if f.get("type").and_then(|t| t.as_str()) == Some("dropdown") {
                let options: Vec<String> = match f.get("options") {
                    None | Some(Value::Null) => vec![],
                    Some(Value::Array(a)) => a.iter().map(py_str).collect(),
                    Some(Value::String(s)) => s.chars().map(|c| c.to_string()).collect(),
                    Some(Value::Object(m)) => m.keys().cloned().collect(),
                    Some(v) if !truthy(v) => vec![],
                    Some(_) => return Err(Fail::Unhandled), // iterating an int/float: TypeError
                };
                if !options.is_empty() && !options.contains(&val) {
                    return http(400, format!("'{prompt}' must be one of: {}", options.join(", ")));
                }
            } else {
                match f.get("validation") {
                    Some(p) if truthy(p) => {
                        let Value::String(pattern) = p else {
                            return Err(Fail::Unhandled); // re.fullmatch(non-str): TypeError
                        };
                        let matches = match fancy_regex::Regex::new(&format!("\\A(?:{pattern})\\z")) {
                            Ok(re) => re.is_match(&val).unwrap_or(false),
                            Err(_) => true, // malformed admin-authored regex: don't hard-fail
                        };
                        if !matches {
                            return http(400, format!("'{prompt}' does not match the required pattern"));
                        }
                    }
                    _ => {}
                }
            }
            params.insert(name, Value::String(val));
        }
        if tmpl.action_type == "bash_script" {
            let args: Vec<String> = survey_fields
                .iter()
                .map(|f| {
                    let n = match f.get("name") {
                        Some(Value::String(s)) => s.clone(),
                        Some(o) => py_str(o),
                        None => String::new(),
                    };
                    shlex_quote(&str_of(&params, &n, Some(&json!(""))))
                })
                .collect();
            params.insert("script_args".into(), Value::String(args.join(" ")));
        }
    }

    // An ansible_* name that is not the template's own default was chosen for this run (a
    // param, a survey answer): a superadmin's to set, whatever the template lets through.
    let real_role = crate::fapi::header_str(&c.headers, "x-user-real-role");
    let chosen = caller_reserved_vars(&params, &tmpl.default_params);
    if !chosen.is_empty() && real_role.as_deref() != Some("superadmin") {
        return http(400, reserved_refusal(&chosen));
    }

    if matches!(
        tmpl.action_type.as_str(),
        "account_push" | "rotate_secret" | "disable_account" | "remove_account"
    ) {
        let have = params.get("subject_credential_id").is_some_and(truthy);
        if !have {
            if let Some(sc) = tmpl.subject_credential_id.as_ref().filter(|s| !s.is_empty()) {
                params.insert("subject_credential_id".into(), Value::String(sc.clone()));
            }
        }
    }

    // Credential selection.
    let mode = if payload.credential_mode.is_empty() {
        "default".to_string()
    } else {
        payload.credential_mode.clone()
    };
    let (eff_credential_id, host_creds): (Option<String>, Map<String, Value>) = if mode == "all" {
        (payload.credential_id.clone(), Map::new())
    } else if mode == "per_host" {
        (None, payload.host_credentials.clone())
    } else if matches!(tmpl.action_type.as_str(), "ansible_playbook" | "bash_script") {
        (tmpl.credential_id.clone(), Map::new())
    } else {
        (None, Map::new())
    };

    // The same rule as a terminal session (run_authz): a non-admin needs a grant on every target
    // host, and on every credential the run will use there: the one they chose, the template's
    // pinned one in "default" mode, the sudo and subject credentials in params. A chain reaches
    // its steps' hosts with its steps' credentials: those as well.
    let mut legs = vec![Leg {
        target_host_ids: target_host_ids.clone(),
        mode: Some(mode.clone()),
        credential_id: payload.credential_id.clone().map(Value::String),
        host_credentials: Some(Value::Object(payload.host_credentials.clone())),
        pinned_credential_id: eff_credential_id.clone().map(Value::String),
        params: Some(Value::Object(params.clone())),
        action_type: Some(tmpl.action_type.clone()),
    }];
    legs.extend(template_legs(&c.s, &tmpl).await?);
    // x-user-real-role (read above), never the write-vouched role
    crate::run_authz::authorize_run(&c.s, real_role.as_deref(), &user_id, &legs).await?;

    let force_approval = any_production_hosts(&c.s, &target_host_ids).await?;

    let run_id = models::new_id();
    let mut stored = params.clone();
    stored.insert("_target_host_ids".into(), Value::Array(target_host_ids.clone()));
    stored.insert("_target_host_group_id".into(), json!(payload.target_host_group_id));
    stored.insert("_credential_mode".into(), json!(mode));
    stored.insert("_credential_id".into(), json!(eff_credential_id));
    stored.insert("_host_credentials".into(), Value::Object(host_creds));
    stored.insert("_dry_run".into(), json!(payload.dry_run));
    stored.insert("_max_parallel".into(), json!(tmpl.max_parallel));
    stored.insert("_forks".into(), json!(tmpl.forks));
    stored.insert(
        "_chain_steps".into(),
        if tmpl.action_type == "chain" {
            tmpl.chain_steps.clone()
        } else {
            Value::Null
        },
    );
    stored.insert("_run_id".into(), json!(run_id));

    let mut skipped: Vec<String> = vec![];
    if tmpl.requires_approval {
        skipped.push(TEMPLATE.into());
    }
    if force_approval {
        skipped.push(PRODUCTION.into());
    }
    let waived = caller_waiver(&c.headers, &skipped);
    let needs_approval = (tmpl.requires_approval || force_approval) && waived.is_none();
    if let Some(w) = waived {
        stored.insert(WAIVER_PARAM.into(), w);
    }
    // Refuse rather than queue.
    if let Some(busy) = live_run_id(&c.s, id).await? {
        return http(
            409,
            format!(
                "'{}' is already running (run {busy}) — wait for it to finish or cancel it",
                tmpl.name
            ),
        );
    }

    let triggered_by = format!("user:{user_id}");
    models::insert_run(
        &c.s.db,
        &run_id,
        id,
        &triggered_by,
        if needs_approval { "pending_approval" } else { "pending" },
        stored.clone(),
        None,
    )
    .await?;
    if needs_approval {
        return Ok(accepted(json!({"run_id": run_id, "status": "pending_approval"})));
    }

    let Some(executor) = c.s.registry().get(&tmpl.action_type) else {
        return http(400, format!("no executor for action_type={}", tmpl.action_type));
    };
    let mut rp = stored;
    for (k, v) in template_code_params(&tmpl) {
        rp.insert(k, v);
    }
    let req = RunRequest {
        action_type: tmpl.action_type.clone(),
        target_host_ids: target_host_ids.iter().map(py_str).collect(),
        credential_id: eff_credential_id,
        params: rp,
        triggered_by: Some(triggered_by),
    };
    let s = c.s.clone();
    let opts = ExecOpts {
        timeout_seconds: tmpl.timeout_seconds.map(|t| t as i64),
        template_name: tmpl.name.clone(),
        retry_count: tmpl.retry_count as i64,
        retry_delay_seconds: tmpl.retry_delay_seconds as i64,
    };
    tokio::spawn(runner::execute(s, run_id.clone(), executor, req, opts));
    Ok(accepted(json!({"run_id": run_id})))
}

pub fn accepted(v: Value) -> Response {
    json_response(202, &v)
}

/// app/_concurrency.py `live_run_id`: a run of this template that is already live.
pub async fn live_run_id(s: &crate::state::S, template_id: &str) -> Res<Option<String>> {
    let r = sqlx::query(
        "SELECT id FROM za_job_runs WHERE job_template_id = $1 AND status IN ('pending','running','pending_approval') LIMIT 1",
    )
    .bind(template_id)
    .fetch_optional(&s.db)
    .await
    .map_err(db_err)?;
    Ok(r.and_then(|r| r.try_get::<String, _>("id").ok()))
}
