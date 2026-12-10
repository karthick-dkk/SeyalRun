//! The request models of app/api/changes.py, validated like pydantic 2.10 does (field order,
//! error types and messages, nested locations, field validators).

use super::core::{self, model::{pydantic_dt, PyDt}};
use crate::fapi::{check_bool, check_bounds, check_int, check_str, VErr};
use serde_json::{json, Map, Value};

type Loc = Vec<Value>;

fn at(loc: &Loc, k: impl Into<Value>) -> Loc {
    let mut l = loc.clone();
    l.push(k.into());
    l
}

fn missing(loc: Loc, obj: &Map<String, Value>) -> VErr {
    VErr::new("missing", loc, "Field required", Value::Object(obj.clone()))
}

fn value_error(loc: Loc, msg: &str, input: &Value) -> VErr {
    VErr::new("value_error", loc, format!("Value error, {msg}"), input.clone()).with_ctx(json!({"error": {}}))
}

/// `list[...]` with max_length: a too long list is one error, its items are not looked at.
fn list_of<T>(v: &Value, loc: &Loc, max: Option<usize>, errs: &mut Vec<VErr>, mut item: impl FnMut(&Value, Loc, &mut Vec<VErr>) -> Option<T>) -> Option<Vec<T>> {
    let Value::Array(a) = v else {
        errs.push(VErr::new("list_type", loc.clone(), "Input should be a valid list", v.clone()));
        return None;
    };
    if let Some(m) = max {
        if a.len() > m {
            errs.push(
                VErr::new("too_long", loc.clone(), format!("List should have at most {m} item{} after validation, not {}", if m == 1 { "" } else { "s" }, a.len()), v.clone())
                    .with_ctx(json!({"field_type": "List", "max_length": m, "actual_length": a.len()})),
            );
            return None;
        }
    }
    let n0 = errs.len();
    let out: Vec<Option<T>> = a.iter().enumerate().map(|(i, x)| item(x, at(loc, i), errs)).collect();
    if errs.len() > n0 {
        return None;
    }
    Some(out.into_iter().map(|x| x.unwrap()).collect())
}

fn str_item(v: &Value, loc: Loc, errs: &mut Vec<VErr>) -> Option<String> {
    match check_str(v, loc, None, None) {
        Ok(s) => Some(s),
        Err(e) => {
            errs.push(e);
            None
        }
    }
}

struct F<'a> {
    obj: &'a Map<String, Value>,
    loc: Loc,
    errs: Vec<VErr>,
}

impl<'a> F<'a> {
    fn new(obj: &'a Map<String, Value>, loc: Loc) -> Self {
        F { obj, loc, errs: vec![] }
    }
    fn l(&self, n: &str) -> Loc {
        at(&self.loc, n)
    }
    fn take<T>(&mut self, r: Result<T, VErr>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.errs.push(e);
                None
            }
        }
    }
    fn req_str(&mut self, n: &str, min: Option<usize>, max: Option<usize>) -> Option<String> {
        match self.obj.get(n) {
            None => {
                self.errs.push(missing(self.l(n), self.obj));
                None
            }
            Some(v) => {
                let r = check_str(v, self.l(n), min, max);
                self.take(r)
            }
        }
    }
    fn def_str(&mut self, n: &str, d: &str, max: Option<usize>) -> Option<String> {
        match self.obj.get(n) {
            None => Some(d.into()),
            Some(v) => {
                let r = check_str(v, self.l(n), None, max);
                self.take(r)
            }
        }
    }
    fn opt_str(&mut self, n: &str, max: Option<usize>) -> Option<Option<String>> {
        match self.obj.get(n) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_str(v, self.l(n), None, max);
                self.take(r).map(Some)
            }
        }
    }
    /// str with a field_validator that only accepts some values.
    fn choice(&mut self, n: &str, d: &str, ok: &[&str], msg: &str) -> Option<String> {
        let s = self.def_str(n, d, None)?;
        if ok.contains(&s.as_str()) {
            return Some(s);
        }
        self.errs.push(value_error(self.l(n), msg, &json!(s)));
        None
    }
    fn def_bool(&mut self, n: &str, d: bool) -> Option<bool> {
        match self.obj.get(n) {
            None => Some(d),
            Some(v) => {
                let r = check_bool(v, self.l(n));
                self.take(r)
            }
        }
    }
    fn def_int(&mut self, n: &str, d: i64, ge: i64, le: i64) -> Option<i64> {
        match self.obj.get(n) {
            None => Some(d),
            Some(v) => {
                let r = check_int(v, self.l(n)).and_then(|x| check_bounds(x, Some(ge as i128), Some(le as i128), self.l(n), v.clone()).map(|_| x as i64));
                self.take(r)
            }
        }
    }
    fn list_str(&mut self, n: &str, max: Option<usize>) -> Option<Vec<String>> {
        match self.obj.get(n) {
            None => Some(vec![]),
            Some(v) => {
                let loc = self.l(n);
                list_of(v, &loc, max, &mut self.errs, str_item)
            }
        }
    }
    fn opt_dt(&mut self, n: &str) -> Option<Option<PyDt>> {
        match self.obj.get(n) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = pydantic_dt(v, self.l(n));
                self.take(r).map(Some)
            }
        }
    }
    fn req_dt(&mut self, n: &str) -> Option<PyDt> {
        match self.obj.get(n) {
            None => {
                self.errs.push(missing(self.l(n), self.obj));
                None
            }
            Some(v) => {
                let r = pydantic_dt(v, self.l(n));
                self.take(r)
            }
        }
    }
}

fn model_type(loc: Loc, v: &Value, class: &str) -> VErr {
    VErr::new("model_type", loc, format!("Input should be a valid dictionary or instance of {class}"), v.clone()).with_ctx(json!({"class_name": class}))
}

/// PeopleSpec / StepSpec at `loc`; returns `model_dump()`.
fn people_spec(v: &Value, loc: Loc, step: bool, errs: &mut Vec<VErr>) -> Option<Value> {
    let Value::Object(o) = v else {
        errs.push(model_type(loc, v, if step { "StepSpec" } else { "PeopleSpec" }));
        return None;
    };
    let mut f = F::new(o, loc);
    let u = f.list_str("user_ids", Some(500));
    let g = f.list_str("group_ids", Some(100));
    let name = if step { f.def_str("name", "", Some(80)) } else { Some(String::new()) };
    let ok = f.errs.is_empty();
    errs.extend(f.errs);
    if !ok {
        return None;
    }
    Some(if step {
        json!({"user_ids": u.unwrap(), "group_ids": g.unwrap(), "name": name.unwrap()})
    } else {
        json!({"user_ids": u.unwrap(), "group_ids": g.unwrap()})
    })
}

fn people_field(f: &mut F, n: &str) -> Option<Value> {
    match f.obj.get(n) {
        None => Some(json!({"user_ids": [], "group_ids": []})),
        Some(v) => {
            let loc = f.l(n);
            people_spec(v, loc, false, &mut f.errs)
        }
    }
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

pub fn policy_in(obj: &Map<String, Value>) -> Result<Map<String, Value>, Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let name = f.req_str("name", Some(1), Some(200));
    let mut acts: Vec<&str> = core::ACTIVITIES.to_vec();
    acts.push("any");
    let activity = f.choice("activity", "any", &acts, "activity must be one of reboot, patching, policy, playbook, manual, any");
    let group_ids = f.list_str("group_ids", Some(200));
    let required = f.def_bool("required", true);
    let allowed = match obj.get("allowed_types") {
        None => Some(core::TYPES.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        Some(v) => match f.list_str("allowed_types", None) {
            Some(l) => {
                let l: Vec<String> = dedupe(l).into_iter().filter(|t| core::TYPES.contains(&t.as_str())).collect();
                if l.is_empty() {
                    f.errs.push(value_error(f.l("allowed_types"), "allow at least one change type", v));
                    None
                } else {
                    Some(l)
                }
            }
            None => None,
        },
    };
    let notice = f.def_int("notice_hours", 24, 0, 24 * 60);
    let expiry = f.def_int("expiry_hours", 72, 1, 24 * 30);
    let consult = f.def_int("consult_hours", 24, 1, 24 * 14);
    let raisers = people_field(&mut f, "raisers");
    let owners = people_field(&mut f, "owners");
    let consulted = people_field(&mut f, "consulted");
    let steps = match obj.get("approver_steps") {
        None => Some(vec![]),
        Some(v) => {
            let loc = f.l("approver_steps");
            list_of(v, &loc, Some(6), &mut f.errs, |x, l, e| people_spec(x, l, true, e))
        }
    };
    let notify = people_field(&mut f, "notify");
    let mail_events = match obj.get("mail_events") {
        None => Some(Map::new()),
        Some(Value::Object(m)) => {
            let n0 = f.errs.len();
            let mut out = Map::new();
            for (k, v) in m {
                let loc = at(&f.l("mail_events"), k.as_str());
                if let Some(l) = list_of(v, &loc, None, &mut f.errs, str_item) {
                    out.insert(k.clone(), json!(l));
                }
            }
            if f.errs.len() > n0 {
                None
            } else {
                let names = core::mail_event_names();
                Some(
                    out.into_iter()
                        .filter(|(k, _)| names.contains(k))
                        .map(|(k, v)| {
                            let l: Vec<String> = v.as_array().unwrap().iter().filter_map(|x| x.as_str().map(String::from)).collect();
                            (k, json!(dedupe(l).into_iter().filter(|r| core::ROLES.contains(&r.as_str())).collect::<Vec<_>>()))
                        })
                        .collect(),
                )
            }
        }
        Some(v) => {
            f.errs.push(VErr::new("dict_type", f.l("mail_events"), "Input should be a valid dictionary", v.clone()));
            None
        }
    };
    let priority = f.def_int("priority", 100, 0, 10000);
    let enabled = f.def_bool("enabled", true);
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    let mut m = Map::new();
    m.insert("name".into(), json!(name.unwrap()));
    m.insert("activity".into(), json!(activity.unwrap()));
    m.insert("group_ids".into(), json!(group_ids.unwrap()));
    m.insert("required".into(), json!(required.unwrap()));
    m.insert("allowed_types".into(), json!(allowed.unwrap()));
    m.insert("notice_hours".into(), json!(notice.unwrap()));
    m.insert("expiry_hours".into(), json!(expiry.unwrap()));
    m.insert("consult_hours".into(), json!(consult.unwrap()));
    m.insert("raisers".into(), raisers.unwrap());
    m.insert("owners".into(), owners.unwrap());
    m.insert("consulted".into(), consulted.unwrap());
    m.insert("approver_steps".into(), Value::Array(steps.unwrap()));
    m.insert("notify".into(), notify.unwrap());
    m.insert("mail_events".into(), Value::Object(mail_events.unwrap()));
    m.insert("priority".into(), json!(priority.unwrap()));
    m.insert("enabled".into(), json!(enabled.unwrap()));
    Ok(m)
}

pub struct ChangeIn {
    pub f: Map<String, Value>,
    pub planned_start: Option<PyDt>,
    pub planned_end: Option<PyDt>,
    pub host_ids: Vec<String>,
    pub submit: bool,
}

pub fn change_in(obj: &Map<String, Value>) -> Result<ChangeIn, Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let title = f.req_str("title", Some(3), Some(300));
    let activity = f.choice("activity", "manual", &core::ACTIVITIES, "activity must be one of reboot, patching, policy, playbook, manual");
    let ct = f.choice("change_type", "normal", &core::TYPES, "change_type must be standard, normal or emergency");
    let owner = f.opt_str("owner_id", Some(36));
    let purpose = f.def_str("purpose", "", Some(8000));
    let services = f.def_str("services", "", Some(2000));
    let notice = f.choice("users_notice", "internal", &["none", "internal", "customer"], "users_notice must be none, internal or customer");
    let dr = f.def_bool("downtime_required", false);
    let downtime = f.def_str("downtime", "", Some(2000));
    let plan = f.def_str("plan", "", Some(20000));
    let pre = f.def_str("pre_check", "", Some(8000));
    let post = f.def_str("post_check", "", Some(8000));
    let health = f.def_str("health_check", "", Some(8000));
    let rollback = f.def_str("rollback", "", Some(8000));
    let window = f.opt_str("window_id", Some(36));
    let ps = f.opt_dt("planned_start");
    let pe = f.opt_dt("planned_end");
    let hosts = f.list_str("host_ids", Some(5000));
    let groups = f.list_str("group_ids", Some(200));
    let submit = f.def_bool("submit", false);
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    let mut m = Map::new();
    m.insert("title".into(), json!(title.unwrap()));
    m.insert("activity".into(), json!(activity.unwrap()));
    m.insert("change_type".into(), json!(ct.unwrap()));
    m.insert("owner_id".into(), json!(owner.unwrap()));
    m.insert("purpose".into(), json!(purpose.unwrap()));
    m.insert("services".into(), json!(services.unwrap()));
    m.insert("users_notice".into(), json!(notice.unwrap()));
    m.insert("downtime_required".into(), json!(dr.unwrap()));
    m.insert("downtime".into(), json!(downtime.unwrap()));
    m.insert("plan".into(), json!(plan.unwrap()));
    m.insert("pre_check".into(), json!(pre.unwrap()));
    m.insert("post_check".into(), json!(post.unwrap()));
    m.insert("health_check".into(), json!(health.unwrap()));
    m.insert("rollback".into(), json!(rollback.unwrap()));
    m.insert("window_id".into(), json!(window.unwrap()));
    let hosts = hosts.unwrap();
    m.insert("host_ids".into(), json!(hosts));
    m.insert("group_ids".into(), json!(groups.unwrap()));
    Ok(ChangeIn { f: m, planned_start: ps.unwrap(), planned_end: pe.unwrap(), host_ids: hosts, submit: submit.unwrap() })
}

pub fn postpone_in(obj: &Map<String, Value>) -> Result<(PyDt, Option<PyDt>, String), Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let s = f.req_dt("planned_start");
    let e = f.opt_dt("planned_end");
    let note = f.def_str("note", "", Some(2000));
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    Ok((s.unwrap(), e.unwrap(), note.unwrap()))
}

pub fn complete_in(obj: &Map<String, Value>) -> Result<(String, String), Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let o = match obj.get("outcome") {
        None => {
            f.errs.push(missing(f.l("outcome"), obj));
            None
        }
        Some(_) => f.choice("outcome", "", &["success", "failed"], "outcome must be success or failed"),
    };
    let note = f.def_str("note", "", Some(4000));
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    Ok((o.unwrap(), note.unwrap()))
}

pub fn reason_in(obj: &Map<String, Value>) -> Result<String, Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let r = f.def_str("reason", "", Some(2000));
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    Ok(r.unwrap())
}

pub fn update_in(obj: &Map<String, Value>) -> Result<(String, String, Vec<String>), Vec<VErr>> {
    let mut f = F::new(obj, vec![json!("body")]);
    let st = f.choice("status", "info", &["ok", "warn", "bad", "info"], "status must be ok, warn, bad or info");
    let msg = f.req_str("message", Some(1), Some(4000));
    let roles = f.list_str("roles", None);
    if !f.errs.is_empty() {
        return Err(f.errs);
    }
    Ok((st.unwrap(), msg.unwrap(), roles.unwrap()))
}
