//! Small Python/Starlette/httpx behaviours the gateway's wire format depends on.

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};
use serde_json::Value;

/// Python `str.strip()` whitespace (`str.isspace` also counts U+001C..U+001F).
pub fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}
/// `str.strip("/")`
pub fn strip_slashes(s: &str) -> &str {
    s.trim_matches('/')
}

/// Starlette decodes header values as latin-1.
pub fn latin1(b: &[u8]) -> String {
    b.iter().map(|c| *c as char).collect()
}

/// First value of a header as latin-1 text (Starlette `Headers.get`).
pub fn header_first(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).map(|v| latin1(v.as_bytes()))
}

// ---- responses -------------------------------------------------------------

pub fn json_response(status: u16, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"null".to_vec());
    let mut r = Response::new(Body::from(bytes));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

/// FastAPI `HTTPException`: `{"detail": ...}`.
pub fn detail(status: u16, msg: &str) -> Response {
    json_response(status, &serde_json::json!({ "detail": msg }))
}

pub fn detail_with(status: u16, msg: &str, headers: &[(&str, &str)]) -> Response {
    let mut r = detail(status, msg);
    for (k, v) in headers {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            r.headers_mut().insert(k, v);
        }
    }
    r
}

/// Starlette's answer for an unhandled exception.
pub fn plain_500() -> Response {
    plain(500, "Internal Server Error")
}

pub fn plain(status: u16, text: &str) -> Response {
    let mut r = Response::new(Body::from(text.to_string()));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// A refusal raised by a handler: `{"detail": ...}` plus optional headers, or an
/// unhandled error (500, plain text). Fails closed: nothing is let through.
#[derive(Debug)]
pub enum Fail {
    Http {
        status: u16,
        detail: String,
        headers: Vec<(&'static str, String)>,
    },
    Internal,
}

impl Fail {
    pub fn http(status: u16, detail: impl Into<String>) -> Fail {
        Fail::Http {
            status,
            detail: detail.into(),
            headers: Vec::new(),
        }
    }
    pub fn into_response(self) -> Response {
        match self {
            Fail::Http {
                status,
                detail: d,
                headers,
            } => {
                let hs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                detail_with(status, &d, &hs)
            }
            Fail::Internal => plain_500(),
        }
    }
}

// ---- query strings / URL encoding ------------------------------------------

/// Python `urllib.parse.quote_plus` (safe = letters, digits, `_.-~`).
pub fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn urlencode(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn unquote_plus(s: &str) -> String {
    let replaced = s.replace('+', " ");
    percent_encoding::percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

/// Starlette `request.query_params` as a list: `parse_qsl(keep_blank_values=True)`.
pub fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|seg| match seg.split_once('=') {
            Some((k, v)) => (unquote_plus(k), unquote_plus(v)),
            None => (unquote_plus(seg), String::new()),
        })
        .collect()
}

/// `QueryParams.get(key)`: the LAST value for a repeated key.
pub fn query_last<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// The decoded request path (uvicorn: `unquote(raw_path)`, errors replaced).
pub fn decode_path(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned()
}

// ---- cookies ---------------------------------------------------------------

/// Python `http.cookies._unquote`.
fn cookie_unquote(v: &str) -> String {
    if v.chars().count() < 2 || !v.starts_with('"') || !v.ends_with('"') {
        return v.to_string();
    }
    let inner: Vec<char> = v.chars().skip(1).collect::<Vec<_>>();
    let inner = &inner[..inner.len() - 1];
    let mut out = String::new();
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == '\\' && i + 1 < inner.len() {
            let oct: String = inner[i + 1..].iter().take(3).collect();
            let is_oct = oct.len() == 3
                && oct.chars().next().is_some_and(|c| ('0'..='3').contains(&c))
                && oct.chars().all(|c| ('0'..='7').contains(&c));
            if is_oct {
                if let Ok(n) = u32::from_str_radix(&oct, 8) {
                    out.push(char::from_u32(n).unwrap_or('?'));
                    i += 4;
                    continue;
                }
            }
            out.push(inner[i + 1]);
            i += 2;
            continue;
        }
        out.push(inner[i]);
        i += 1;
    }
    out
}

/// Starlette `cookie_parser`: later duplicates win; returns the value for `name`.
pub fn cookie_value(h: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for raw in h.get_all(header::COOKIE) {
        let s = latin1(raw.as_bytes());
        for chunk in s.split(';') {
            let (k, v) = match chunk.split_once('=') {
                Some((k, v)) => (k, v),
                None => ("", chunk),
            };
            if py_strip(k) == name {
                found = Some(cookie_unquote(py_strip(v)));
            }
        }
    }
    found
}

/// Python `http.cookies._quote`.
pub fn cookie_quote(v: &str) -> String {
    let legal = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~:".contains(c);
    if v.chars().all(legal) {
        return v.to_string();
    }
    let mut out = String::from("\"");
    for c in v.chars() {
        if legal(c) || " ()/<=>?@[]{}".contains(c) {
            out.push(c);
        } else if c == '"' {
            out.push_str("\\\"");
        } else if c == '\\' {
            out.push_str("\\\\");
        } else {
            out.push_str(&format!("\\{:03o}", c as u32 & 0xff));
        }
    }
    out.push('"');
    out
}

// ---- Python json.dumps (default separators, ensure_ascii) -------------------

pub fn py_dumps(v: &Value) -> String {
    let mut s = String::new();
    dump(v, &mut s);
    s
}

fn dump_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e && (c as u32) != 0x7f => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn dump(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if n.is_f64() {
                out.push_str(&sr_pyjson::py_float(n.as_f64().unwrap_or(0.0)));
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => dump_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dump(x, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dump_str(k, out);
                out.push_str(": ");
                dump(x, out);
            }
            out.push('}');
        }
    }
}

// ---- misc ------------------------------------------------------------------

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
pub fn now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Python `int(x)` on a JSON value that is a number (floats truncate) or a
/// numeric string; None where Python would raise.
pub fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => py_strip(s).replace('_', "").parse::<i64>().ok(),
        _ => None,
    }
}

/// Strings of a JSON array (non-strings dropped); anything else is empty.
pub fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

/// Python round-half-even to `nd` decimals (floats).
pub fn round_to(x: f64, nd: i32) -> f64 {
    let m = 10f64.powi(nd);
    (x * m).round_ties_even() / m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quote_plus_matches_python() {
        assert_eq!(quote_plus("a b/c~d*e"), "a+b%2Fc~d%2Ae");
    }
    #[test]
    fn query_roundtrip_keeps_order_and_blanks() {
        let q = parse_query("b=2&a&b=x+y%20z&&c=");
        assert_eq!(
            q,
            vec![
                ("b".into(), "2".into()),
                ("a".into(), "".into()),
                ("b".into(), "x y z".into()),
                ("c".into(), "".into())
            ]
        );
        assert_eq!(urlencode(&q), "b=2&a=&b=x+y+z&c=");
        assert_eq!(query_last(&q, "b"), Some("x y z"));
    }
    #[test]
    fn dumps_is_python_default() {
        let v = json!({"a": [1, 2.5, "é\u{1F600}\n"], "b": null, "c": true});
        assert_eq!(
            py_dumps(&v),
            r#"{"a": [1, 2.5, "\u00e9\ud83d\ude00\n"], "b": null, "c": true}"#
        );
    }
    #[test]
    fn strip_is_unicode_aware() {
        assert_eq!(py_strip("\u{a0} x \u{1c}"), "x");
    }
    #[test]
    fn cookie_parse_last_wins() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; sr_session=x; sr_session=\"y\""),
        );
        assert_eq!(cookie_value(&h, "sr_session").as_deref(), Some("y"));
        assert_eq!(cookie_value(&h, "nope"), None);
    }
    #[test]
    fn round_half_even() {
        assert_eq!(round_to(0.25, 1), 0.2);
        assert_eq!(round_to(12.34, 1), 12.3);
    }
}
