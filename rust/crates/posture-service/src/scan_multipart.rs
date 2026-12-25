//! Form bodies as Starlette 0.41 / python-multipart 0.0.34 read them for FastAPI `File(...)` /
//! `Form(...)` parameters (`await request.form()`), plus the field rules FastAPI applies.
//!
//! * `multipart/form-data`: a port of python-multipart's `MultipartParser` state machine (the
//!   whole body at once). A part that never reaches its closing delimiter is not in the form
//!   (python-multipart's `finalize` does not complain). Parse errors: python-multipart's
//!   `MultipartParseError` is a 400 "There was an error parsing the body" (FastAPI), Starlette's
//!   `MultiPartException` a 400 with its own message.
//! * `application/x-www-form-urlencoded`: fields only.
//! * anything else (or no Content-Type): an empty form.

#![allow(dead_code)]

use crate::fapi::{Fail, Res, VErr};
use axum::http::HeaderMap;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub enum FormVal {
    Text(String),
    File { filename: String, data: Vec<u8> },
}

pub struct Form {
    pub items: Vec<(String, FormVal)>,
}

impl Form {
    /// `FormData.get(name)`: the LAST value of a repeated field.
    pub fn get(&self, name: &str) -> Option<&FormVal> {
        self.items.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v)
    }
}

const BODY_ERR: &str = "There was an error parsing the body";
const MAX_PART: usize = 1024 * 1024;

fn parse_err<T>() -> Res<T> {
    Err(Fail::Http(400, BODY_ERR.into()))
}

/// `_user_safe_decode`: utf-8, else latin-1.
fn safe_decode(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| c as char).collect(),
    }
}

/// `email.utils.unquote` of one parameter value.
fn unquote(v: &str) -> String {
    if v.len() > 1 {
        if v.starts_with('"') && v.ends_with('"') {
            return v[1..v.len() - 1].replace("\\\\", "\\").replace("\\\"", "\"");
        }
        if v.starts_with('<') && v.ends_with('>') {
            return v[1..v.len() - 1].to_string();
        }
    }
    v.to_string()
}

/// `email.message._parseparam`: split on `;` outside quotes.
fn split_params(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = s;
    loop {
        let bytes = rest.as_bytes();
        let mut end = None;
        let mut quoted = false;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b';' if !quoted => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        match end {
            Some(e) => {
                out.push(rest[..e].trim().to_string());
                rest = &rest[e + 1..];
            }
            None => {
                out.push(rest.trim().to_string());
                break;
            }
        }
    }
    out
}

/// python-multipart `parse_options_header` (header bytes are latin-1 text).
pub fn parse_options_header(value: &str) -> (String, Vec<(String, String)>) {
    if value.is_empty() {
        return (String::new(), vec![]);
    }
    if !value.contains(';') {
        return (value.to_lowercase().trim().to_string(), vec![]);
    }
    let parts = split_params(value);
    let ctype = parts.first().map(|p| p.to_lowercase()).unwrap_or_default();
    let mut opts = vec![];
    for p in parts.iter().skip(1) {
        if p.is_empty() {
            continue;
        }
        let (k, v) = match p.split_once('=') {
            Some((k, v)) => (k.trim().to_lowercase(), v.trim().to_string()),
            None => (p.trim().to_lowercase(), String::new()),
        };
        let mut v = unquote(&v);
        if k == "filename" {
            let b: Vec<char> = v.chars().collect();
            if (b.len() >= 3 && b[1] == ':' && b[2] == '\\') || v.starts_with("\\\\") {
                v = v.rsplit('\\').next().unwrap_or("").to_string();
            }
        }
        opts.push((k, v));
    }
    (ctype, opts)
}

fn opt<'a>(opts: &'a [(String, String)], k: &str) -> Option<&'a str> {
    // a dict built in order: the last duplicate wins
    opts.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

struct Part {
    headers: Vec<(String, Vec<u8>)>,
    disposition: Vec<u8>,
}

fn finish_headers(p: &Part) -> Res<(String, Option<String>)> {
    let disp = safe_latin1(&p.disposition);
    let (_, opts) = parse_options_header(&disp);
    let Some(name) = opt(&opts, "name") else {
        return Err(Fail::Http(400, "The Content-Disposition header field \"name\" must be provided.".into()));
    };
    let name = safe_decode(&latin1_bytes(name));
    let filename = opt(&opts, "filename").map(|f| safe_decode(&latin1_bytes(f)));
    Ok((name, filename))
}

fn safe_latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn latin1_bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u32 as u8).collect()
}

/// The multipart state machine over the whole body.
fn parse_multipart(body: &[u8], boundary: &[u8]) -> Res<Vec<(String, FormVal)>> {
    let mut items = vec![];
    let bnd: Vec<u8> = [b"\r\n--".as_slice(), boundary].concat();
    let n = body.len();
    let mut i = 0;
    // START: leading CR/LF jump to the first '-'
    if i < n && (body[i] == b'\r' || body[i] == b'\n') {
        match body.iter().position(|&c| c == b'-') {
            Some(p) => i = p,
            None => return Ok(items),
        }
    }
    // START_BOUNDARY: "--boundary" then CRLF (or "--" = end)
    let start = &bnd[2..];
    for (k, &want) in start.iter().enumerate() {
        if i + k >= n {
            return Ok(items);
        }
        if body[i + k] != want {
            return parse_err();
        }
    }
    i += start.len();
    if i >= n {
        return Ok(items);
    }
    if body[i] == b'-' {
        return Ok(items); // END_BOUNDARY: nothing else matters
    }
    if body[i] != b'\r' {
        return parse_err();
    }
    i += 1;
    if i >= n {
        return Ok(items);
    }
    if body[i] != b'\n' {
        return parse_err();
    }
    i += 1;
    loop {
        // headers
        let mut part = Part { headers: vec![], disposition: vec![] };
        loop {
            if i >= n {
                return Ok(items);
            }
            if body[i..].starts_with(b"\r\n") {
                i += 2;
                break;
            }
            if body[i] == b'\r' {
                // HEADERS_ALMOST_DONE
                if i + 1 >= n {
                    return Ok(items);
                }
                if body[i + 1] != b'\n' {
                    return parse_err();
                }
                i += 2;
                break;
            }
            let Some(colon) = body[i..].iter().position(|&c| c == b':').map(|p| p + i) else {
                if body[i..].iter().all(|&c| is_token(c)) {
                    return Ok(items);
                }
                return parse_err();
            };
            let field = &body[i..colon];
            if !field.iter().all(|&c| is_token(c)) || field.is_empty() {
                return parse_err();
            }
            let mut j = colon + 1;
            while j < n && body[j] == b' ' {
                j += 1;
            }
            let Some(cr) = body[j..].iter().position(|&c| c == b'\r').map(|p| p + j) else {
                return Ok(items);
            };
            let value = body[j..cr].to_vec();
            let fname = String::from_utf8_lossy(field).to_lowercase();
            if fname == "content-disposition" {
                part.disposition = value.clone();
            }
            part.headers.push((fname, value));
            if cr + 1 >= n {
                return Ok(items);
            }
            if body[cr + 1] != b'\n' {
                return parse_err();
            }
            i = cr + 2;
        }
        let (name, filename) = finish_headers(&part)?;
        // data up to the next delimiter
        let data_start = i;
        let mut search = i;
        loop {
            let Some(d) = find(body, &bnd, search) else {
                return Ok(items); // never closed: not part of the form
            };
            let after = d + bnd.len();
            if after >= n {
                return Ok(items);
            }
            let c = body[after];
            let data = &body[data_start..d];
            let mut push = |items: &mut Vec<(String, FormVal)>| -> Res<()> {
                match &filename {
                    Some(f) => items.push((name.clone(), FormVal::File { filename: f.clone(), data: data.to_vec() })),
                    None => {
                        if data.len() > MAX_PART {
                            return Err(Fail::Http(400, "Part exceeded maximum size of 1024KB.".into()));
                        }
                        items.push((name.clone(), FormVal::Text(safe_decode(data))));
                    }
                }
                Ok(())
            };
            if c == b'\r' {
                if after + 1 >= n {
                    return Ok(items);
                }
                if body[after + 1] == b'\n' {
                    push(&mut items)?;
                    i = after + 2;
                    break;
                }
            } else if c == b'-' {
                if after + 1 >= n {
                    return Ok(items);
                }
                if body[after + 1] == b'-' {
                    push(&mut items)?;
                    return Ok(items);
                }
            } else if c == b' ' || c == b'\t' {
                // BOUNDARY_PADDING: spaces/tabs then CRLF
                let mut k = after;
                while k < n && (body[k] == b' ' || body[k] == b'\t') {
                    k += 1;
                }
                if k >= n {
                    return Ok(items);
                }
                if body[k] != b'\r' {
                    return parse_err();
                }
                if k + 1 >= n {
                    return Ok(items);
                }
                if body[k + 1] != b'\n' {
                    return parse_err();
                }
                push(&mut items)?;
                i = k + 2;
                break;
            }
            search = d + 1;
        }
        if i >= n {
            return Ok(items);
        }
    }
}

/// `await request.form()` for the FastAPI route.
pub fn read_form(headers: &HeaderMap, raw: &[u8]) -> Res<Form> {
    let ct = crate::fapi::header_str(headers, "content-type").unwrap_or_default();
    let (ctype, params) = parse_options_header(&ct);
    if ctype == "multipart/form-data" {
        let Some(b) = opt(&params, "boundary") else {
            return Err(Fail::Http(400, "Missing boundary in multipart.".into()));
        };
        let items = parse_multipart(raw, &latin1_bytes(b))?;
        return Ok(Form { items });
    }
    if ctype == "application/x-www-form-urlencoded" {
        let items = form_urlencoded::parse(raw).map(|(k, v)| (k.into_owned(), FormVal::Text(v.into_owned()))).collect();
        return Ok(Form { items });
    }
    Ok(Form { items: vec![] })
}

fn missing(name: &str) -> VErr {
    VErr::new("missing", vec![json!("body"), json!(name)], "Field required", Value::Null)
}

/// `UploadFile = File(...)`: (filename, bytes). Takes the bytes out of the form: uploads can be
/// hundreds of MiB, so they are not copied again.
pub fn file_field(f: &mut Form, name: &str, errs: &mut Vec<VErr>) -> Option<(String, Vec<u8>)> {
    match f.items.iter_mut().rev().find(|(k, _)| k == name).map(|(_, v)| v) {
        None => {
            errs.push(missing(name));
            None
        }
        Some(FormVal::Text(s)) => {
            errs.push(
                VErr::new("value_error", vec![json!("body"), json!(name)], "Value error, Expected UploadFile, received: <class 'str'>", json!(s))
                    .with_ctx(json!({"error": {}})),
            );
            None
        }
        Some(FormVal::File { filename, data }) => Some((std::mem::take(filename), std::mem::take(data))),
    }
}

/// `str = Form(...)` (required) / `str | None = Form(default=None)`.
pub fn text_field(f: &Form, name: &str, required: bool, errs: &mut Vec<VErr>) -> Option<Option<String>> {
    match f.get(name) {
        None => {
            if required {
                errs.push(missing(name));
                return None;
            }
            Some(None)
        }
        Some(FormVal::Text(s)) => Some(Some(s.clone())),
        Some(FormVal::File { filename, .. }) => {
            errs.push(VErr::new(
                "string_type",
                vec![json!("body"), json!(name)],
                "Input should be a valid string",
                json!(format!("UploadFile(filename={}, size=None, headers=Headers(...))", crate::pyval::py_repr(&json!(filename)))),
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mp(body: &str) -> Res<Vec<(String, FormVal)>> {
        parse_multipart(body.as_bytes(), b"XX")
    }

    #[test]
    fn basic_parts() {
        let b = "--XX\r\nContent-Disposition: form-data; name=\"scanner\"\r\n\r\ngeneric\r\n--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\nContent-Type: text/csv\r\n\r\nx,y\r\n1,2\r\n--XX--\r\n";
        let items = mp(b).ok().unwrap();
        assert_eq!(items.len(), 2);
        assert!(matches!(&items[0].1, FormVal::Text(s) if s == "generic"));
        assert!(matches!(&items[1].1, FormVal::File { filename, data } if filename == "a.csv" && data == b"x,y\r\n1,2"));
    }

    #[test]
    fn unterminated_part_is_dropped() {
        let b = "--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue";
        assert!(mp(b).ok().unwrap().is_empty());
    }

    #[test]
    fn bad_start_is_error() {
        assert!(mp("garbage").is_err());
    }
}
