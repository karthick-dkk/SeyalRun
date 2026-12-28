//! More pydantic v2 field kinds for request models (lists, patterns, bounds), on top of `fapi::Fields`.

use crate::fapi::{body_loc, check_bool, check_int, check_str, model_input_error, read_body, Body_, Fail, Fields, Res, VErr};
use crate::pyval::py_strip;
use axum::http::HeaderMap;
use regex::Regex;
use serde_json::{json, Map, Value};

/// Parse the request body of a route with ONE model parameter, as FastAPI does.
/// Returns the object, or the 422 / 400 failure.
pub fn model_obj(b: Body_) -> Res<Map<String, Value>> {
    if let Some(e) = model_input_error(&b) {
        return Err(Fail::Validation(vec![e]));
    }
    match b {
        Body_::Json(Value::Object(o)) => Ok(o),
        _ => Err(Fail::Unhandled),
    }
}

pub fn pattern_err(loc: Vec<Value>, pat: &str, input: &Value) -> VErr {
    VErr::new("string_pattern_mismatch", loc, format!("String should match pattern '{pat}'"), input.clone()).with_ctx(json!({ "pattern": pat }))
}

pub trait FieldsExt {
    /// `str = Field(pattern=...)` (required).
    fn req_str_pat(&mut self, name: &str, pat: &str, rx: &Regex, min: Option<usize>, max: Option<usize>) -> Option<String>;
    /// `str = Field(default=..., pattern=...)`.
    fn def_str_pat(&mut self, name: &str, default: &str, pat: &str, rx: &Regex, max: Option<usize>) -> Option<String>;
    /// `str | None = Field(default=None, max_length=..)`.
    fn opt_str_max(&mut self, name: &str, max: Option<usize>) -> Option<Option<String>>;
    /// `list[str]` (required or default empty).
    fn list_str(&mut self, name: &str, required: bool, min: Option<usize>, max: Option<usize>) -> Option<Vec<String>>;
    /// `list[int]`.
    fn list_int(&mut self, name: &str, required: bool, min: Option<usize>, max: Option<usize>) -> Option<Vec<i128>>;
    /// `int` required, no bounds.
    fn req_int(&mut self, name: &str) -> Option<i128>;
    /// `bool = default` is `def_bool` in Fields; `dict` required.
    fn req_dict(&mut self, name: &str) -> Option<Map<String, Value>>;
    /// A required field of any JSON type.
    fn req_any(&mut self, name: &str) -> Option<Value>;
    /// `int = Field(default, ge, le)`.
    fn def_int_bounded(&mut self, name: &str, default: i128, ge: Option<i128>, le: Option<i128>) -> Option<i128>;
}

fn list_len_err(kind: &'static str, name: &str, n: usize, len: usize, v: &Value, too_long: bool) -> VErr {
    let (typ, word) = if too_long { ("too_long", "most") } else { ("too_short", "least") };
    let _ = kind;
    let items = if n == 1 { "item" } else { "items" };
    let key = if too_long { "max_length" } else { "min_length" };
    VErr::new(typ, body_loc(name), format!("List should have at {word} {n} {items} after validation, not {len}"), v.clone())
        .with_ctx(json!({ "field_type": "List", key: n, "actual_length": len }))
}

fn list_of<'a>(f: &mut Fields<'a>, name: &str, required: bool, min: Option<usize>, max: Option<usize>) -> Option<Option<(Vec<Value>, Value)>> {
    match f.obj.get(name) {
        None => {
            if required {
                f.missing(name);
                None
            } else {
                Some(None)
            }
        }
        Some(v) => match v {
            Value::Array(a) => {
                let mut bad = false;
                // length is checked after the items, with the items' own errors first
                let _ = &mut bad;
                Some(Some((a.clone(), v.clone())))
            }
            _ => {
                f.errs.push(VErr::new("list_type", body_loc(name), "Input should be a valid list", v.clone()));
                let _ = (min, max);
                None
            }
        },
    }
}

impl<'a> FieldsExt for Fields<'a> {
    fn req_str_pat(&mut self, name: &str, pat: &str, rx: &Regex, min: Option<usize>, max: Option<usize>) -> Option<String> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => {
                let r = check_str(v, body_loc(name), min, max).and_then(|s| if rx.is_match(&s) { Ok(s) } else { Err(pattern_err(body_loc(name), pat, v)) });
                self.take(r)
            }
        }
    }
    fn def_str_pat(&mut self, name: &str, default: &str, pat: &str, rx: &Regex, max: Option<usize>) -> Option<String> {
        match self.obj.get(name) {
            None => Some(default.to_string()),
            Some(v) => {
                let r = check_str(v, body_loc(name), None, max).and_then(|s| if rx.is_match(&s) { Ok(s) } else { Err(pattern_err(body_loc(name), pat, v)) });
                self.take(r)
            }
        }
    }
    fn opt_str_max(&mut self, name: &str, max: Option<usize>) -> Option<Option<String>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_str(v, body_loc(name), None, max);
                self.take(r).map(Some)
            }
        }
    }
    fn list_str(&mut self, name: &str, required: bool, min: Option<usize>, max: Option<usize>) -> Option<Vec<String>> {
        let l = list_of(self, name, required, min, max)?;
        let Some((items, whole)) = l else { return Some(vec![]) };
        let mut out = vec![];
        let mut ok = true;
        for (i, it) in items.iter().enumerate() {
            let mut loc = body_loc(name);
            loc.push(json!(i));
            match check_str(it, loc, None, None) {
                Ok(s) => out.push(s),
                Err(e) => {
                    self.errs.push(e);
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(m) = max {
                if items.len() > m {
                    self.errs.push(list_len_err("list", name, m, items.len(), &whole, true));
                    return None;
                }
            }
            if let Some(m) = min {
                if items.len() < m {
                    self.errs.push(list_len_err("list", name, m, items.len(), &whole, false));
                    return None;
                }
            }
            Some(out)
        } else {
            None
        }
    }
    fn list_int(&mut self, name: &str, required: bool, min: Option<usize>, max: Option<usize>) -> Option<Vec<i128>> {
        let l = list_of(self, name, required, min, max)?;
        let Some((items, whole)) = l else { return Some(vec![]) };
        let mut out = vec![];
        let mut ok = true;
        for (i, it) in items.iter().enumerate() {
            let mut loc = body_loc(name);
            loc.push(json!(i));
            match check_int(it, loc) {
                Ok(s) => out.push(s),
                Err(e) => {
                    self.errs.push(e);
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(m) = max {
                if items.len() > m {
                    self.errs.push(list_len_err("list", name, m, items.len(), &whole, true));
                    return None;
                }
            }
            if let Some(m) = min {
                if items.len() < m {
                    self.errs.push(list_len_err("list", name, m, items.len(), &whole, false));
                    return None;
                }
            }
            Some(out)
        } else {
            None
        }
    }
    fn req_int(&mut self, name: &str) -> Option<i128> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => {
                let r = check_int(v, body_loc(name));
                self.take(r)
            }
        }
    }
    fn req_dict(&mut self, name: &str) -> Option<Map<String, Value>> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => {
                let r = crate::fapi::check_dict(v, body_loc(name));
                self.take(r)
            }
        }
    }
    fn req_any(&mut self, name: &str) -> Option<Value> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => Some(v.clone()),
        }
    }
    fn def_int_bounded(&mut self, name: &str, default: i128, ge: Option<i128>, le: Option<i128>) -> Option<i128> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_int(v, body_loc(name)).and_then(|n| crate::fapi::check_bounds(n, ge, le, body_loc(name), v.clone()).map(|_| n));
                self.take(r)
            }
        }
    }
}

pub fn bool_field(f: &mut Fields, name: &str, default: bool) -> Option<bool> {
    f.def_bool(name, default)
}

#[allow(dead_code)]
pub fn strip(s: &str) -> &str {
    py_strip(s)
}

#[allow(dead_code)]
fn _b(v: &Value) -> bool {
    check_bool(v, vec![]).is_ok()
}

/// Step 1 (before any dependency runs): decode the body; bad JSON is a 422 / 400 right away.
pub fn read(headers: &HeaderMap, raw: &[u8]) -> Res<Body_> {
    read_body(headers, raw)
}
