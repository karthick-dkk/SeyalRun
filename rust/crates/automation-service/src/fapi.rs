//! What FastAPI/pydantic put on the wire: `{"detail": ...}` errors, 422 validation
//! lists (pydantic v2 shapes), the plain-text 500, and the lax field conversions
//! the request models rely on.

use crate::pyval::{self, int_from_str, LoadErr};
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{json, Map, Value};

/// One entry of a 422 `detail` list.
#[derive(Debug, Clone)]
pub struct VErr {
    pub typ: &'static str,
    pub loc: Vec<Value>,
    pub msg: String,
    pub input: Value,
    pub ctx: Option<Value>,
}

impl VErr {
    pub fn new(typ: &'static str, loc: Vec<Value>, msg: impl Into<String>, input: Value) -> Self {
        VErr {
            typ,
            loc,
            msg: msg.into(),
            input,
            ctx: None,
        }
    }
    pub fn with_ctx(mut self, ctx: Value) -> Self {
        self.ctx = Some(ctx);
        self
    }
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!(self.typ));
        m.insert("loc".into(), Value::Array(self.loc.clone()));
        m.insert("msg".into(), json!(self.msg));
        m.insert("input".into(), self.input.clone());
        if let Some(c) = &self.ctx {
            m.insert("ctx".into(), c.clone());
        }
        Value::Object(m)
    }
}

/// How a request ends early.
#[derive(Debug)]
pub enum Fail {
    /// `HTTPException(status, detail)`.
    Http(u16, String),
    /// RequestValidationError.
    Validation(Vec<VErr>),
    /// An exception FastAPI does not handle: plain-text 500 `Internal Server Error`.
    Unhandled,
}
pub type Res<T> = Result<T, Fail>;

pub fn http<T>(status: u16, detail: impl Into<String>) -> Res<T> {
    Err(Fail::Http(status, detail.into()))
}

/// Marker the metrics layer reads: Python's counter does not see exceptions, only responses.
#[derive(Clone, Copy)]
pub struct UnhandledMarker;

pub fn json_response(status: u16, v: &Value) -> Response {
    let body = pyval::dumps_response(v);
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

pub fn detail_response(status: u16, detail: &str) -> Response {
    json_response(status, &json!({ "detail": detail }))
}

pub fn unhandled_response() -> Response {
    let mut r = Response::new(Body::from("Internal Server Error"));
    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.extensions_mut().insert(UnhandledMarker);
    r
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        match self {
            Fail::Http(s, d) => detail_response(s, &d),
            Fail::Validation(errs) => json_response(
                422,
                &json!({ "detail": errs.iter().map(VErr::to_json).collect::<Vec<_>>() }),
            ),
            Fail::Unhandled => unhandled_response(),
        }
    }
}

/// Starlette `Headers.get`: the first value, decoded as latin-1.
pub fn header_str(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .map(|v| v.as_bytes().iter().map(|b| *b as char).collect())
}

// ------------------------------------------------------------ field checks

fn loc(kind: &str, name: &str) -> Vec<Value> {
    vec![json!(kind), json!(name)]
}

/// A required header that is absent.
pub fn missing_header(name: &str) -> VErr {
    VErr::new(
        "missing",
        loc("header", name),
        "Field required",
        Value::Null,
    )
}
pub fn missing_query(name: &str) -> VErr {
    VErr::new("missing", loc("query", name), "Field required", Value::Null)
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        "character"
    } else {
        "characters"
    }
}

/// `str` with optional length limits. `loc` is the full location.
pub fn check_str(
    v: &Value,
    loc: Vec<Value>,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<String, VErr> {
    let Value::String(s) = v else {
        return Err(VErr::new(
            "string_type",
            loc,
            "Input should be a valid string",
            v.clone(),
        ));
    };
    check_str_len(s, loc, min, max)?;
    Ok(s.clone())
}

pub fn check_str_len(
    s: &str,
    loc: Vec<Value>,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<(), VErr> {
    let n = s.chars().count();
    if let Some(m) = min {
        if n < m {
            return Err(VErr::new(
                "string_too_short",
                loc,
                format!("String should have at least {m} {}", plural(m)),
                json!(s),
            )
            .with_ctx(json!({ "min_length": m })));
        }
    }
    if let Some(m) = max {
        if n > m {
            return Err(VErr::new(
                "string_too_long",
                loc,
                format!("String should have at most {m} {}", plural(m)),
                json!(s),
            )
            .with_ctx(json!({ "max_length": m })));
        }
    }
    Ok(())
}

const INT_PARSING: &str = "Input should be a valid integer, unable to parse string as an integer";

fn int_str_lax(s: &str) -> Option<i128> {
    if let Some(i) = int_from_str(s) {
        return Some(i);
    }
    // "4.0" is accepted, "4.5", "4.", "1e2" are not
    let t = pyval::py_strip(s);
    let (whole, frac) = t.split_once('.')?;
    if frac.is_empty() || !frac.bytes().all(|b| b == b'0') {
        return None;
    }
    int_from_str(whole).filter(|_| !whole.is_empty() && !whole.ends_with('_'))
}

/// pydantic v2 lax `int` from a decoded JSON value.
pub fn check_int(v: &Value, loc: Vec<Value>) -> Result<i128, VErr> {
    match v {
        Value::Bool(b) => Ok(*b as i128),
        Value::Number(n) => {
            let lit = n.to_string();
            if let Ok(i) = lit.parse::<i128>() {
                return Ok(i);
            }
            if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
                return Ok(if lit.starts_with('-') {
                    i128::MIN
                } else {
                    i128::MAX
                });
            }
            let f = n.as_f64().unwrap_or(f64::NAN);
            if f.is_finite() && f.fract() == 0.0 {
                if f.abs() < 9.2e18 {
                    return Ok(f as i128);
                }
                return Err(VErr::new(
                    "int_parsing_size",
                    loc,
                    "Unable to parse input string as an integer, exceeded maximum size",
                    v.clone(),
                ));
            }
            Err(VErr::new(
                "int_from_float",
                loc,
                "Input should be a valid integer, got a number with a fractional part",
                v.clone(),
            ))
        }
        Value::String(s) => {
            int_str_lax(s).ok_or_else(|| VErr::new("int_parsing", loc, INT_PARSING, v.clone()))
        }
        _ => Err(VErr::new(
            "int_type",
            loc,
            "Input should be a valid integer",
            v.clone(),
        )),
    }
}

/// A query-string int (always a str to pydantic).
pub fn check_int_query(s: &str, name: &str) -> Result<i128, VErr> {
    int_str_lax(s)
        .ok_or_else(|| VErr::new("int_parsing", loc("query", name), INT_PARSING, json!(s)))
}

/// `ge`/`le` bounds; `input` is what pydantic echoes (the int in a body, the str in a query).
pub fn check_bounds(
    n: i128,
    ge: Option<i128>,
    le: Option<i128>,
    loc: Vec<Value>,
    input: Value,
) -> Result<(), VErr> {
    if let Some(g) = ge {
        if n < g {
            return Err(VErr::new(
                "greater_than_equal",
                loc,
                format!("Input should be greater than or equal to {g}"),
                input,
            )
            .with_ctx(json!({ "ge": g as i64 })));
        }
    }
    if let Some(l) = le {
        if n > l {
            return Err(VErr::new(
                "less_than_equal",
                loc,
                format!("Input should be less than or equal to {l}"),
                input,
            )
            .with_ctx(json!({ "le": l as i64 })));
        }
    }
    Ok(())
}

pub fn check_bool(v: &Value, loc: Vec<Value>) -> Result<bool, VErr> {
    let bad = |typ: &'static str, msg: &str| VErr::new(typ, loc.clone(), msg, v.clone());
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) => {
            let lit = n.to_string();
            match lit.parse::<i128>() {
                Ok(0) => Ok(false),
                Ok(1) => Ok(true),
                Ok(_) => Err(bad(
                    "bool_parsing",
                    "Input should be a valid boolean, unable to interpret input",
                )),
                Err(_) => match n.as_f64() {
                    Some(0.0) => Ok(false),
                    Some(1.0) => Ok(true),
                    Some(f) if f.fract() == 0.0 => Err(bad(
                        "bool_parsing",
                        "Input should be a valid boolean, unable to interpret input",
                    )),
                    _ => Err(bad("bool_type", "Input should be a valid boolean")),
                },
            }
        }
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "0" | "off" | "f" | "false" | "n" | "no" => Ok(false),
            "1" | "on" | "t" | "true" | "y" | "yes" => Ok(true),
            _ => Err(bad(
                "bool_parsing",
                "Input should be a valid boolean, unable to interpret input",
            )),
        },
        _ => Err(bad("bool_type", "Input should be a valid boolean")),
    }
}

pub fn check_dict(v: &Value, loc: Vec<Value>) -> Result<Map<String, Value>, VErr> {
    match v {
        Value::Object(m) => Ok(m.clone()),
        _ => Err(VErr::new(
            "dict_type",
            loc,
            "Input should be a valid dictionary",
            v.clone(),
        )),
    }
}

// ------------------------------------------------------------ body handling

/// Result of FastAPI's body reading for a route with one JSON body parameter.
pub enum Body_ {
    /// Nothing sent (or JSON `null`): pydantic reports the body as missing.
    Missing,
    Json(Value),
    /// A body that was not sent as JSON: validated as the raw text.
    Raw(String),
}

fn is_json_content_type(ct: &str) -> bool {
    let main = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match main.split_once('/') {
        Some(("application", sub)) => sub == "json" || sub.ends_with("+json"),
        _ => false,
    }
}

/// FastAPI reads and decodes the body BEFORE it resolves any dependency, so a body that does
/// not parse wins over a missing token or user: 422 json_invalid, or 400 when it is not text.
pub fn read_body(headers: &HeaderMap, raw: &[u8]) -> Res<Body_> {
    if raw.is_empty() {
        return Ok(Body_::Missing);
    }
    let ct = header_str(headers, "content-type");
    let json_body = match &ct {
        None => true,
        Some(c) => is_json_content_type(c),
    };
    if !json_body {
        return Ok(Body_::Raw(String::from_utf8_lossy(raw).into_owned()));
    }
    match pyval::loads(raw) {
        Ok(Value::Null) => Ok(Body_::Missing),
        Ok(v) => Ok(Body_::Json(v)),
        Err(LoadErr::Json(e)) => Err(Fail::Validation(vec![VErr::new(
            "json_invalid",
            vec![json!("body"), json!(e.pos)],
            "JSON decode error",
            json!({}),
        )
        .with_ctx(json!({ "error": e.msg }))])),
        Err(LoadErr::Decode) => Err(Fail::Http(
            400,
            "There was an error parsing the body".into(),
        )),
    }
}

pub fn body_loc(name: &str) -> Vec<Value> {
    vec![json!("body"), json!(name)]
}

/// A model body that is absent or not an object, as the single error pydantic gives.
pub fn model_input_error(b: &Body_) -> Option<VErr> {
    match b {
        Body_::Missing => Some(VErr::new(
            "missing",
            vec![json!("body")],
            "Field required",
            Value::Null,
        )),
        Body_::Raw(s) => Some(VErr::new(
            "model_attributes_type",
            vec![json!("body")],
            "Input should be a valid dictionary or object to extract fields from",
            json!(s),
        )),
        Body_::Json(Value::Object(_)) => None,
        Body_::Json(v) => Some(VErr::new(
            "model_attributes_type",
            vec![json!("body")],
            "Input should be a valid dictionary or object to extract fields from",
            v.clone(),
        )),
    }
}

/// `{field: value}` lookup with "missing" reported against the whole body object.
pub struct Fields<'a> {
    pub obj: &'a Map<String, Value>,
    pub errs: Vec<VErr>,
    /// Location prefix of this model (`["body"]`, or `["body", "approval"]` for a nested one).
    pub base: Vec<Value>,
}

impl<'a> Fields<'a> {
    pub fn new(obj: &'a Map<String, Value>) -> Self {
        Fields {
            obj,
            errs: Vec::new(),
            base: vec![json!("body")],
        }
    }
    /// A nested model whose errors are located under `base`.
    pub fn nested(obj: &'a Map<String, Value>, base: Vec<Value>) -> Self {
        Fields {
            obj,
            errs: Vec::new(),
            base,
        }
    }
    pub fn loc(&self, name: &str) -> Vec<Value> {
        let mut l = self.base.clone();
        l.push(json!(name));
        l
    }
    pub fn list_loc(&self, name: &str, idx: usize) -> Vec<Value> {
        let mut l = self.loc(name);
        l.push(json!(idx));
        l
    }
    pub fn loc_key(&self, name: &str, key: &str) -> Vec<Value> {
        let mut l = self.loc(name);
        l.push(json!(key));
        l
    }
    fn missing(&mut self, name: &str) {
        self.errs.push(VErr::new(
            "missing",
            self.loc(name),
            "Field required",
            Value::Object(self.obj.clone()),
        ));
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
    pub fn req_str(
        &mut self,
        name: &str,
        min: Option<usize>,
        max: Option<usize>,
    ) -> Option<String> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => {
                let r = check_str(v, self.loc(name), min, max);
                self.take(r)
            }
        }
    }
    /// `str` with a default.
    pub fn def_str(&mut self, name: &str, default: &str, max: Option<usize>) -> Option<String> {
        match self.obj.get(name) {
            None => Some(default.to_string()),
            Some(v) => {
                let r = check_str(v, self.loc(name), None, max);
                self.take(r)
            }
        }
    }
    /// `str | None = None`: Ok(None) for absent or null.
    pub fn opt_str(&mut self, name: &str) -> Option<Option<String>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_str(v, self.loc(name), None, None);
                self.take(r).map(Some)
            }
        }
    }
    pub fn def_int(&mut self, name: &str, default: i128) -> Option<i128> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_int(v, self.loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_int(&mut self, name: &str) -> Option<Option<i128>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_int(v, self.loc(name));
                self.take(r).map(Some)
            }
        }
    }
    pub fn req_int_bounded(&mut self, name: &str, ge: i128, le: i128) -> Option<i128> {
        match self.obj.get(name) {
            None => {
                self.missing(name);
                None
            }
            Some(v) => {
                let r = check_int(v, self.loc(name)).and_then(|n| {
                    check_bounds(n, Some(ge), Some(le), self.loc(name), v.clone()).map(|_| n)
                });
                self.take(r)
            }
        }
    }
    pub fn def_bool(&mut self, name: &str, default: bool) -> Option<bool> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_bool(v, self.loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_bool(&mut self, name: &str) -> Option<Option<bool>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_bool(v, self.loc(name));
                self.take(r).map(Some)
            }
        }
    }
    pub fn def_dict(&mut self, name: &str) -> Option<Map<String, Value>> {
        match self.obj.get(name) {
            None => Some(Map::new()),
            Some(v) => {
                let r = check_dict(v, self.loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_dict(&mut self, name: &str) -> Option<Option<Map<String, Value>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_dict(v, self.loc(name));
                self.take(r).map(Some)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lax_int_matches_pydantic() {
        // Recorded from pydantic 2.10 (python mode).
        for (s, want) in [
            ("4.5", None),
            ("1e2", None),
            (".0", None),
            ("", None),
            ("1__0", None),
            ("_1", None),
            ("1_", None),
            ("4.", None),
            ("+-1", None),
            ("nan", None),
            ("-0", Some(0)),
            ("0.0", Some(0)),
            ("4.0", Some(4)),
            (" 4 ", Some(4)),
            ("1_0", Some(10)),
            ("+5", Some(5)),
        ] {
            assert_eq!(int_str_lax(s), want, "{s:?}");
        }
    }

    #[test]
    fn lax_bool_matches_pydantic() {
        let b = |v: Value| check_bool(&v, vec![]).ok();
        assert_eq!(b(json!("TRUE")), Some(true));
        assert_eq!(b(json!("OFF")), Some(false));
        assert_eq!(b(json!(" true")), None);
        assert_eq!(b(json!(2)), None);
        assert_eq!(b(json!(1.0)), Some(true));
        assert_eq!(b(json!(2.0)), None);
        assert_eq!(b(json!(0.5)), None);
    }

    #[test]
    fn plural_messages() {
        let e = check_str_len("", vec![], Some(1), None).unwrap_err();
        assert_eq!(e.msg, "String should have at least 1 character");
        let e = check_str_len("abcdef", vec![], None, Some(5)).unwrap_err();
        assert_eq!(e.msg, "String should have at most 5 characters");
    }
}

// ------------------------------------------------------------ automation-service additions

/// pydantic `list` length constraints (`Field(min_length=, max_length=)`).
pub fn check_list_len(
    n: usize,
    loc: Vec<Value>,
    input: &Value,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<(), VErr> {
    if let Some(m) = min {
        if n < m {
            return Err(VErr::new(
                "too_short",
                loc,
                format!(
                    "List should have at least {m} item{} after validation, not {n}",
                    if m == 1 { "" } else { "s" }
                ),
                input.clone(),
            )
            .with_ctx(json!({"field_type": "List", "min_length": m, "actual_length": n})));
        }
    }
    if let Some(m) = max {
        if n > m {
            return Err(VErr::new(
                "too_long",
                loc,
                format!(
                    "List should have at most {m} item{} after validation, not {n}",
                    if m == 1 { "" } else { "s" }
                ),
                input.clone(),
            )
            .with_ctx(json!({"field_type": "List", "max_length": m, "actual_length": n})));
        }
    }
    Ok(())
}

impl<'a> Fields<'a> {
    pub fn has(&self, name: &str) -> bool {
        self.obj.contains_key(name)
    }
    pub fn push(&mut self, e: VErr) {
        self.errs.push(e);
    }

    /// `list[str]` (default `[]` when absent); `min`/`max` are `Field(min_length, max_length)`.
    pub fn str_list(
        &mut self,
        name: &str,
        required: bool,
        min: Option<usize>,
        max: Option<usize>,
    ) -> Option<Vec<String>> {
        match self.obj.get(name) {
            None => {
                if required {
                    self.missing(name);
                    None
                } else {
                    Some(Vec::new())
                }
            }
            Some(v) => self.str_list_value(name, v, min, max),
        }
    }

    /// `list[str] | None = None`: Some(None) for absent or null.
    pub fn opt_str_list(&mut self, name: &str) -> Option<Option<Vec<String>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => self.str_list_value(name, v, None, None).map(Some),
        }
    }

    fn str_list_value(
        &mut self,
        name: &str,
        v: &Value,
        min: Option<usize>,
        max: Option<usize>,
    ) -> Option<Vec<String>> {
        let Value::Array(items) = v else {
            self.errs.push(VErr::new(
                "list_type",
                self.loc(name),
                "Input should be a valid list",
                v.clone(),
            ));
            return None;
        };
        let mut out = Vec::new();
        let mut ok = true;
        for (i, it) in items.iter().enumerate() {
            match check_str(it, self.list_loc(name, i), None, None) {
                Ok(s) => out.push(s),
                Err(e) => {
                    self.errs.push(e);
                    ok = false;
                }
            }
        }
        if !ok {
            return None;
        }
        if let Err(e) = check_list_len(items.len(), self.loc(name), v, min, max) {
            self.errs.push(e);
            return None;
        }
        Some(out)
    }

    /// `list[dict]` (default `[]`).
    pub fn dict_list(&mut self, name: &str, required: bool) -> Option<Vec<Value>> {
        match self.obj.get(name) {
            None => {
                if required {
                    self.missing(name);
                    None
                } else {
                    Some(Vec::new())
                }
            }
            Some(v) => self.dict_list_value(name, v),
        }
    }
    pub fn opt_dict_list(&mut self, name: &str) -> Option<Option<Vec<Value>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => self.dict_list_value(name, v).map(Some),
        }
    }
    fn dict_list_value(&mut self, name: &str, v: &Value) -> Option<Vec<Value>> {
        let Value::Array(items) = v else {
            self.errs.push(VErr::new(
                "list_type",
                self.loc(name),
                "Input should be a valid list",
                v.clone(),
            ));
            return None;
        };
        let mut ok = true;
        for (i, it) in items.iter().enumerate() {
            if !it.is_object() {
                self.errs.push(VErr::new(
                    "dict_type",
                    self.list_loc(name, i),
                    "Input should be a valid dictionary",
                    it.clone(),
                ));
                ok = false;
            }
        }
        ok.then(|| items.clone())
    }

    /// `dict[str, str]` (default `{}`).
    pub fn str_map(&mut self, name: &str) -> Option<Map<String, Value>> {
        match self.obj.get(name) {
            None => Some(Map::new()),
            Some(v) => {
                let Value::Object(m) = v else {
                    self.errs.push(VErr::new(
                        "dict_type",
                        self.loc(name),
                        "Input should be a valid dictionary",
                        v.clone(),
                    ));
                    return None;
                };
                let mut ok = true;
                for (k, val) in m {
                    if !val.is_string() {
                        self.errs.push(VErr::new(
                            "string_type",
                            self.loc_key(name, k),
                            "Input should be a valid string",
                            val.clone(),
                        ));
                        ok = false;
                    }
                }
                ok.then(|| m.clone())
            }
        }
    }

    /// `str | None = Field(max_length=)`.
    pub fn opt_str_max(&mut self, name: &str, max: usize) -> Option<Option<String>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_str(v, self.loc(name), None, Some(max));
                self.take(r).map(Some)
            }
        }
    }

    /// `int | None = Field(default=None, ge=, le=)`.
    pub fn opt_int_bounded(&mut self, name: &str, ge: i128, le: i128) -> Option<Option<i128>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_int(v, self.loc(name)).and_then(|n| {
                    check_bounds(n, Some(ge), Some(le), self.loc(name), v.clone()).map(|_| n)
                });
                self.take(r).map(Some)
            }
        }
    }

    /// `Literal[...]` with a default (or required when `default` is None).
    pub fn literal(&mut self, name: &str, options: &[&str], default: Option<&str>) -> Option<String> {
        match self.obj.get(name) {
            None => match default {
                Some(d) => Some(d.to_string()),
                None => {
                    self.missing(name);
                    None
                }
            },
            Some(v) => {
                if let Value::String(s) = v {
                    if options.contains(&s.as_str()) {
                        return Some(s.clone());
                    }
                }
                let quoted: Vec<String> = options.iter().map(|o| format!("'{o}'")).collect();
                let expected = match quoted.len() {
                    0 => String::new(),
                    1 => quoted[0].clone(),
                    n => format!("{} or {}", quoted[..n - 1].join(", "), quoted[n - 1]),
                };
                self.errs.push(
                    VErr::new(
                        "literal_error",
                        self.loc(name),
                        format!("Input should be {expected}"),
                        v.clone(),
                    )
                    .with_ctx(json!({ "expected": expected })),
                );
                None
            }
        }
    }

    /// A nested model field: Some(&obj) when it is an object; otherwise records the error
    /// (`model_attributes_type`) and returns None. `required`: absent is "missing".
    pub fn model(&mut self, name: &str, required: bool) -> Option<Option<&'a Map<String, Value>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) if !required => Some(None),
            None => {
                self.missing(name);
                None
            }
            Some(Value::Null) => {
                self.errs.push(VErr::new(
                    "model_type",
                    self.loc(name),
                    "Input should be a valid dictionary or instance of Model",
                    Value::Null,
                ));
                None
            }
            Some(Value::Object(m)) => Some(Some(m)),
            Some(v) => {
                self.errs.push(VErr::new(
                    "model_attributes_type",
                    self.loc(name),
                    "Input should be a valid dictionary or object to extract fields from",
                    v.clone(),
                ));
                None
            }
        }
    }
}
