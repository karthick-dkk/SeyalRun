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
    /// `VaultSealed` (main.py's exception handler): 503, `X-Vault-State: sealed`.
    Sealed,
    /// `KeyServiceUnavailable`: 503, `X-Vault-State: unavailable`.
    KeyDown,
}

impl From<sqlx::Error> for Fail {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!(target: "uvicorn.error", "database error: {e}");
        Fail::Unhandled
    }
}

impl From<crate::vault::VErr> for Fail {
    fn from(e: crate::vault::VErr) -> Self {
        use crate::vault::VErr;
        match e {
            VErr::Sealed(_) => Fail::Sealed,
            VErr::Unavailable(_) => Fail::KeyDown,
            _ => Fail::Unhandled,
        }
    }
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

fn vault_state_response(detail: &str, code: &str, state: &'static str) -> Response {
    let mut r = json_response(503, &json!({ "detail": detail, "code": code }));
    r.headers_mut()
        .insert("x-vault-state", HeaderValue::from_static(state));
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
            Fail::Sealed => vault_state_response(
                "Vault is sealed. Ask an admin to unseal it.",
                "vault_sealed",
                "sealed",
            ),
            Fail::KeyDown => vault_state_response(
                "Key service is unreachable. Try again shortly.",
                "vault_unavailable",
                "unavailable",
            ),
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

/// `list[str]` with the per-item locations pydantic gives.
pub fn check_list_str(v: &Value, loc: Vec<Value>) -> Result<Vec<String>, Vec<VErr>> {
    let Value::Array(a) = v else {
        return Err(vec![VErr::new(
            "list_type",
            loc,
            "Input should be a valid list",
            v.clone(),
        )]);
    };
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for (i, x) in a.iter().enumerate() {
        let mut l = loc.clone();
        l.push(json!(i));
        match check_str(x, l, None, None) {
            Ok(s) => out.push(s),
            Err(e) => errs.push(e),
        }
    }
    if errs.is_empty() {
        Ok(out)
    } else {
        Err(errs)
    }
}

/// `_tags_or_none` for a present, non-null value: `libs.hosttags.validate_tags` over the raw JSON.
/// Returns the checked pairs in the caller's order, or the refusal text.
pub fn check_tags(v: &Value) -> Result<Vec<(String, String)>, String> {
    let Value::Object(m) = v else {
        return Err("tags must be an object of key: value".into());
    };
    if m.len() > sr_hosttags::MAX_TAGS {
        return Err(format!("at most {} tags", sr_hosttags::MAX_TAGS));
    }
    let mut out = Vec::new();
    for (k, val) in m {
        match val {
            Value::String(s) => {
                sr_hosttags::check_pair(k, s).map_err(|e| e.0)?;
                out.push((k.clone(), s.clone()));
            }
            // a non-str value: the key is checked first, then the value is refused
            _ => {
                sr_hosttags::check_pair(k, "\u{0}").map_err(|e| e.0)?;
                return Err("invalid tag value".into());
            }
        }
    }
    Ok(out)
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
}

impl<'a> Fields<'a> {
    pub fn new(obj: &'a Map<String, Value>) -> Self {
        Fields {
            obj,
            errs: Vec::new(),
        }
    }
    fn missing(&mut self, name: &str) {
        self.errs.push(VErr::new(
            "missing",
            body_loc(name),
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
                let r = check_str(v, body_loc(name), min, max);
                self.take(r)
            }
        }
    }
    /// `str` with a default.
    pub fn def_str(&mut self, name: &str, default: &str, max: Option<usize>) -> Option<String> {
        match self.obj.get(name) {
            None => Some(default.to_string()),
            Some(v) => {
                let r = check_str(v, body_loc(name), None, max);
                self.take(r)
            }
        }
    }
    /// `str | None = None`: Ok(None) for absent or null.
    pub fn opt_str(&mut self, name: &str) -> Option<Option<String>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_str(v, body_loc(name), None, None);
                self.take(r).map(Some)
            }
        }
    }
    pub fn def_int(&mut self, name: &str, default: i128) -> Option<i128> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_int(v, body_loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_int(&mut self, name: &str) -> Option<Option<i128>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_int(v, body_loc(name));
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
                let r = check_int(v, body_loc(name)).and_then(|n| {
                    check_bounds(n, Some(ge), Some(le), body_loc(name), v.clone()).map(|_| n)
                });
                self.take(r)
            }
        }
    }
    pub fn def_bool(&mut self, name: &str, default: bool) -> Option<bool> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_bool(v, body_loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_bool(&mut self, name: &str) -> Option<Option<bool>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_bool(v, body_loc(name));
                self.take(r).map(Some)
            }
        }
    }
    /// `int = default` with `ge`/`le`.
    pub fn def_int_bounded(&mut self, name: &str, default: i128, ge: i128, le: i128) -> Option<i128> {
        match self.obj.get(name) {
            None => Some(default),
            Some(v) => {
                let r = check_int(v, body_loc(name)).and_then(|n| {
                    check_bounds(n, Some(ge), Some(le), body_loc(name), v.clone()).map(|_| n)
                });
                self.take(r)
            }
        }
    }
    /// `Literal[...] = default` (str values only).
    pub fn def_literal(&mut self, name: &str, default: &str, allowed: &[&str]) -> Option<String> {
        match self.obj.get(name) {
            None => Some(default.to_string()),
            Some(v) => {
                if let Value::String(s) = v {
                    if allowed.contains(&s.as_str()) {
                        return Some(s.clone());
                    }
                }
                let expected = match allowed {
                    [one] => format!("'{one}'"),
                    _ => {
                        let head: Vec<String> = allowed[..allowed.len() - 1].iter().map(|a| format!("'{a}'")).collect();
                        format!("{} or '{}'", head.join(", "), allowed[allowed.len() - 1])
                    }
                };
                self.errs.push(
                    VErr::new(
                        "literal_error",
                        body_loc(name),
                        format!("Input should be {expected}"),
                        v.clone(),
                    )
                    .with_ctx(json!({ "expected": expected })),
                );
                None
            }
        }
    }
    /// `list[str] = []`.
    pub fn def_list_str(&mut self, name: &str) -> Option<Vec<String>> {
        match self.obj.get(name) {
            None => Some(vec![]),
            Some(v) => {
                let r = check_list_str(v, body_loc(name));
                match r {
                    Ok(x) => Some(x),
                    Err(mut es) => {
                        self.errs.append(&mut es);
                        None
                    }
                }
            }
        }
    }
    /// A field whose `mode="before"` validator is `_tags_or_none` (schemas.py): absent/null keep, else
    /// checked by libs/hosttags (a refusal is a `value_error` carrying the reason).
    pub fn opt_tags(&mut self, name: &str) -> Option<Option<Vec<(String, String)>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => match check_tags(v) {
                Ok(t) => Some(Some(t)),
                Err(msg) => {
                    self.errs.push(
                        VErr::new("value_error", body_loc(name), format!("Value error, {msg}"), v.clone())
                            .with_ctx(json!({ "error": {} })),
                    );
                    None
                }
            },
        }
    }
    pub fn def_dict(&mut self, name: &str) -> Option<Map<String, Value>> {
        match self.obj.get(name) {
            None => Some(Map::new()),
            Some(v) => {
                let r = check_dict(v, body_loc(name));
                self.take(r)
            }
        }
    }
    pub fn opt_dict(&mut self, name: &str) -> Option<Option<Map<String, Value>>> {
        match self.obj.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(v) => {
                let r = check_dict(v, body_loc(name));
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
