//! Python semantics the FastAPI service leans on: `str()`/`repr()` of JSON values,
//! `int()`, `str.strip()`, `json.loads` (with CPython's error messages and positions)
//! and `json.dumps`. Everything here works on `serde_json::Value` (order preserved).

use serde_json::{Map, Number, Value};
use std::fmt::Write;

/// `str.isspace` for one char: Unicode White_Space plus U+001C..U+001F.
pub fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// Python's truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// How Python prints a parsed JSON number (`repr(int)` / `repr(float)`).
pub fn num_text(n: &Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let lit = n.to_string();
    if lit.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
        return if lit == "-0" { "0".into() } else { lit };
    }
    sr_pyjson::py_float(n.as_f64().unwrap_or(0.0))
}

fn is_printable(c: char) -> bool {
    if c.is_ascii() {
        return !c.is_ascii_control();
    }
    let u = c as u32;
    !(c.is_control()
        || u == 0xA0
        || u == 0xAD
        || (0x2000..=0x200F).contains(&u)
        || (0x2028..=0x202F).contains(&u)
        || (0x205F..=0x206F).contains(&u)
        || u == 0x3000
        || u == 0xFEFF
        || (0xE000..=0xF8FF).contains(&u)
        || (0xFFF0..=0xFFFF).contains(&u)
        || u >= 0xF0000)
}

fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut o = String::with_capacity(s.len() + 2);
    o.push(quote);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == quote => {
                o.push('\\');
                o.push(c)
            }
            c if is_printable(c) => o.push(c),
            c => {
                let u = c as u32;
                if u < 0x100 {
                    let _ = write!(o, "\\x{u:02x}");
                } else if u < 0x10000 {
                    let _ = write!(o, "\\u{u:04x}");
                } else {
                    let _ = write!(o, "\\U{u:08x}");
                }
            }
        }
    }
    o.push(quote);
    o
}

/// `repr(value)` of what `json.loads` returns.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => num_text(n),
        Value::String(s) => repr_str(s),
        Value::Array(a) => format!("[{}]", a.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, v)| format!("{}: {}", repr_str(k), py_repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// `str(value)`.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python `int(s)` for a str (ASCII digits; single underscores between digits).
pub fn int_from_str(s: &str) -> Option<i128> {
    let t = py_strip(s);
    let (neg, digits) = match t.as_bytes().first()? {
        b'+' => (false, &t[1..]),
        b'-' => (true, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return None;
    }
    let mut n: i128 = 0;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = c.to_digit(10)? as i128;
        n = n.saturating_mul(10).saturating_add(d);
    }
    Some(if neg { -n } else { n })
}

/// Python `int(value)` on a decoded JSON value; Err = the TypeError/ValueError/OverflowError
/// the service would have died on (an unhandled 500).
pub fn py_int(v: &Value) -> Result<i128, ()> {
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
            match n.as_f64() {
                Some(f) if f.is_finite() => Ok(f.trunc() as i128),
                _ => Err(()),
            }
        }
        Value::String(s) => int_from_str(s).ok_or(()),
        _ => Err(()),
    }
}

// ---------------------------------------------------------------- json.dumps

fn push_json_str(s: &str, ascii: bool, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c if ascii && (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    let _ = write!(o, "\\u{u:04x}");
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

fn dump(v: &Value, ascii: bool, spaced: bool, o: &mut String) {
    match v {
        Value::Null => o.push_str("null"),
        Value::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => o.push_str(&num_text(n)),
        Value::String(s) => push_json_str(s, ascii, o),
        Value::Array(a) => {
            o.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    o.push_str(if spaced { ", " } else { "," });
                }
                dump(x, ascii, spaced, o);
            }
            o.push(']');
        }
        Value::Object(m) => {
            o.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    o.push_str(if spaced { ", " } else { "," });
                }
                push_json_str(k, ascii, o);
                o.push_str(if spaced { ": " } else { ":" });
                dump(x, ascii, spaced, o);
            }
            o.push('}');
        }
    }
}

/// Starlette `JSONResponse`: `json.dumps(ensure_ascii=False, separators=(",", ":"))`.
pub fn dumps_response(v: &Value) -> String {
    let mut o = String::new();
    dump(v, false, false, &mut o);
    o
}

/// SQLAlchemy's JSON column serializer: plain `json.dumps(v)`.
pub fn dumps_db(v: &Value) -> String {
    let mut o = String::new();
    dump(v, true, true, &mut o);
    o
}

// ---------------------------------------------------------------- json.loads

#[derive(Debug, PartialEq, Eq)]
pub struct JsonErr {
    pub msg: &'static str,
    /// Character (not byte) offset, as `JSONDecodeError.pos`.
    pub pos: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoadErr {
    /// The bytes are not text Python would decode (UnicodeDecodeError).
    Decode,
    Json(JsonErr),
}

struct P {
    s: Vec<char>,
    max_depth: usize,
}

type R<T> = Result<T, JsonErr>;

fn err<T>(msg: &'static str, pos: usize) -> R<T> {
    Err(JsonErr { msg, pos })
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Marker message: CPython raises RecursionError here, which FastAPI turns into a generic 400.
const RECURSION: &str = "recursion";
const MAX_DEPTH: usize = 900;
/// Stack size main() gives every runtime thread: recursion to MAX_DEPTH (parse, clone, drop,
/// dump) must fit in a fraction of it even in a debug build (a stack overflow aborts the process).
pub const WORKER_STACK: usize = 16 * 1024 * 1024; // CPython raises RecursionError (an unhandled 500) near 1000

impl P {
    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }
    fn skip(&self, mut i: usize) -> usize {
        while self.at(i).is_some_and(is_ws) {
            i += 1;
        }
        i
    }

    fn value(&self, i: usize, depth: usize) -> R<(Value, usize)> {
        if depth > self.max_depth {
            return err(RECURSION, i);
        }
        match self.at(i) {
            Some('"') => {
                let (s, e) = self.string(i + 1)?;
                Ok((Value::String(s), e))
            }
            Some('{') => self.object(i + 1, depth),
            Some('[') => self.array(i + 1, depth),
            Some('n') if self.lit(i, "null") => Ok((Value::Null, i + 4)),
            Some('t') if self.lit(i, "true") => Ok((Value::Bool(true), i + 4)),
            Some('f') if self.lit(i, "false") => Ok((Value::Bool(false), i + 5)),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(i),
            _ => err("Expecting value", i),
        }
    }

    fn lit(&self, i: usize, w: &str) -> bool {
        w.chars()
            .enumerate()
            .all(|(k, c)| self.at(i + k) == Some(c))
    }

    fn number(&self, start: usize) -> R<(Value, usize)> {
        let mut i = start;
        if self.at(i) == Some('-') {
            i += 1;
        }
        match self.at(i) {
            Some('0') => i += 1,
            Some(c) if c.is_ascii_digit() => {
                while self.at(i).is_some_and(|c| c.is_ascii_digit()) {
                    i += 1
                }
            }
            _ => return err("Expecting value", start),
        }
        if self.at(i) == Some('.') && self.at(i + 1).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
            while self.at(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1
            }
        }
        if matches!(self.at(i), Some('e' | 'E')) {
            let mut j = i + 1;
            if matches!(self.at(j), Some('+' | '-')) {
                j += 1;
            }
            if self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                while self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                    j += 1
                }
                i = j;
            }
        }
        let text: String = self.s[start..i].iter().collect();
        match serde_json::from_str::<Value>(&text) {
            Ok(v @ Value::Number(_)) => Ok((v, i)),
            _ => err("Expecting value", start),
        }
    }

    /// `i` is just past the opening quote.
    fn string(&self, i: usize) -> R<(String, usize)> {
        let begin = i - 1;
        let mut out = String::new();
        let mut i = i;
        loop {
            let Some(c) = self.at(i) else {
                return err("Unterminated string starting at", begin);
            };
            match c {
                '"' => return Ok((out, i + 1)),
                '\\' => {
                    let Some(e) = self.at(i + 1) else {
                        return err("Unterminated string starting at", begin);
                    };
                    match e {
                        '"' | '\\' | '/' => out.push(e),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let (cp, next) = self.hex4(i + 2, i + 1)?;
                            let mut cp = cp;
                            let mut next = next;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.at(next) == Some('\\')
                                && self.at(next + 1) == Some('u')
                            {
                                if let Ok((lo, n2)) = self.hex4(next + 2, next + 1) {
                                    if (0xDC00..0xE000).contains(&lo) {
                                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        next = n2;
                                    }
                                }
                            }
                            // A lone surrogate is a legal Python str; Rust cannot hold it.
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            i = next;
                            continue;
                        }
                        _ => return err("Invalid \\escape", i),
                    }
                    i += 2;
                }
                c if (c as u32) < 0x20 => return err("Invalid control character at", i),
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
    }

    fn hex4(&self, at: usize, errpos: usize) -> R<(u32, usize)> {
        let mut v = 0u32;
        for k in 0..4 {
            match self.at(at + k).and_then(|c| c.to_digit(16)) {
                Some(d) => v = v * 16 + d,
                None => return err("Invalid \\uXXXX escape", errpos),
            }
        }
        Ok((v, at + 4))
    }

    fn object(&self, i: usize, depth: usize) -> R<(Value, usize)> {
        let mut map = Map::new();
        let mut i = self.skip(i);
        match self.at(i) {
            Some('}') => return Ok((Value::Object(map), i + 1)),
            Some('"') => {}
            _ => return err("Expecting property name enclosed in double quotes", i),
        }
        i += 1;
        loop {
            let (key, e) = self.string(i)?;
            i = self.skip(e);
            if self.at(i) != Some(':') {
                return err("Expecting ':' delimiter", i);
            }
            i = self.skip(i + 1);
            let (val, e) = self.value(i, depth + 1)?;
            map.insert(key, val);
            i = self.skip(e);
            let nc = self.at(i);
            i += 1;
            match nc {
                Some('}') => break,
                Some(',') => {}
                _ => return err("Expecting ',' delimiter", i - 1),
            }
            i = self.skip(i);
            let nc = self.at(i);
            i += 1;
            if nc != Some('"') {
                return err("Expecting property name enclosed in double quotes", i - 1);
            }
        }
        Ok((Value::Object(map), i))
    }

    fn array(&self, i: usize, depth: usize) -> R<(Value, usize)> {
        let mut out = Vec::new();
        let mut i = self.skip(i);
        if self.at(i) == Some(']') {
            return Ok((Value::Array(out), i + 1));
        }
        loop {
            let (val, e) = self.value(i, depth + 1)?;
            out.push(val);
            i = self.skip(e);
            let nc = self.at(i);
            i += 1;
            match nc {
                Some(']') => break,
                Some(',') => {}
                _ => return err("Expecting ',' delimiter", i - 1),
            }
            i = self.skip(i);
        }
        Ok((Value::Array(out), i))
    }
}

/// Python's `json.detect_encoding` + decode (utf-8, utf-8-sig, utf-16/32 with or without BOM).
fn decode_body(b: &[u8]) -> Result<String, LoadErr> {
    fn utf16(b: &[u8], be: bool) -> Result<String, LoadErr> {
        if !b.len().is_multiple_of(2) {
            return Err(LoadErr::Decode);
        }
        let units: Vec<u16> = b
            .chunks(2)
            .map(|c| {
                if be {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    u16::from_le_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|_| LoadErr::Decode)
    }
    fn utf32(b: &[u8], be: bool) -> Result<String, LoadErr> {
        if !b.len().is_multiple_of(4) {
            return Err(LoadErr::Decode);
        }
        b.chunks(4)
            .map(|c| {
                let a = [c[0], c[1], c[2], c[3]];
                char::from_u32(if be {
                    u32::from_be_bytes(a)
                } else {
                    u32::from_le_bytes(a)
                })
                .ok_or(LoadErr::Decode)
            })
            .collect()
    }
    if b.starts_with(&[0xff, 0xfe, 0, 0]) {
        return utf32(&b[4..], false);
    }
    if b.starts_with(&[0, 0, 0xfe, 0xff]) {
        return utf32(&b[4..], true);
    }
    if b.starts_with(&[0xff, 0xfe]) {
        return utf16(&b[2..], false);
    }
    if b.starts_with(&[0xfe, 0xff]) {
        return utf16(&b[2..], true);
    }
    if let Some(rest) = b.strip_prefix(b"\xef\xbb\xbf") {
        return String::from_utf8(rest.to_vec()).map_err(|_| LoadErr::Decode);
    }
    if b.len() >= 4 {
        if b[0] == 0 {
            return if b[1] != 0 {
                utf16(b, true)
            } else {
                utf32(b, true)
            };
        }
        if b[1] == 0 {
            return if b[2] != 0 || b[3] != 0 {
                utf16(b, false)
            } else {
                utf32(b, false)
            };
        }
    } else if b.len() == 2 {
        if b[0] == 0 {
            return utf16(b, true);
        }
        if b[1] == 0 {
            return utf16(b, false);
        }
    }
    String::from_utf8(b.to_vec()).map_err(|_| LoadErr::Decode)
}

/// CPython's C scanner nests this deep before it raises RecursionError (measured on the
/// service image, Python 3.12: 9982 open brackets still report their syntax error).
const PY_SCAN_DEPTH: usize = 9982;

/// A document nested deeper than MAX_DEPTH. Python still reports a syntax error in it as a
/// 422 `json_invalid` (down to PY_SCAN_DEPTH), so the document is parsed once more, to that
/// depth, on a thread whose stack is sized for it; the value is dropped there too. A document
/// that is valid is still refused (400): what Python does with one depends on the route
/// (RecursionError while validating or serialising, an unhandled 500).
fn deep_verdict(mut p: P) -> LoadErr {
    p.max_depth = PY_SCAN_DEPTH;
    let run = move || {
        let start = p.skip(0);
        match p.value(start, 0) {
            Err(e) if e.msg != RECURSION => LoadErr::Json(e),
            Err(_) => LoadErr::Decode,
            Ok((_, end)) => {
                let end2 = p.skip(end);
                if end2 != p.s.len() {
                    LoadErr::Json(JsonErr { msg: "Extra data", pos: end2 })
                } else {
                    LoadErr::Decode
                }
            }
        }
    };
    // Stack pages are committed only as they are touched.
    std::thread::Builder::new()
        .stack_size(1024 * 1024 * 1024)
        .spawn(run)
        .ok()
        .and_then(|t| t.join().ok())
        .unwrap_or(LoadErr::Decode)
}

/// `json.loads(body)` for request bytes: CPython's encoding detection, messages and
/// positions. NaN/Infinity (accepted by Python) are rejected here.
pub fn loads(body: &[u8]) -> Result<Value, LoadErr> {
    let text = decode_body(body)?;
    let p = P {
        s: text.chars().collect(),
        max_depth: MAX_DEPTH,
    };
    let start = p.skip(0);
    let (v, end) = match p.value(start, 0) {
        Ok(x) => x,
        Err(e) if e.msg == RECURSION => return Err(deep_verdict(p)),
        Err(e) => return Err(LoadErr::Json(e)),
    };
    let end2 = p.skip(end);
    if end2 != p.s.len() {
        return Err(LoadErr::Json(JsonErr {
            msg: "Extra data",
            pos: end2,
        }));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn le(s: &str) -> (String, usize) {
        match loads(s.as_bytes()) {
            Err(LoadErr::Json(e)) => (e.msg.to_string(), e.pos),
            other => panic!("{s:?}: {other:?}"),
        }
    }

    #[test]
    fn json_errors_match_cpython() {
        // Recorded from CPython 3.12 (json.loads): (input, pos, msg)
        for (s, pos, msg) in [
            ("{\"a\":\"\\x\"}", 6, "Invalid \\escape"),
            ("{\"a\":\"\\u12\"}", 7, "Invalid \\uXXXX escape"),
            ("{\"a\":\"abc", 5, "Unterminated string starting at"),
            ("{\"a\":\"a\nb\"}", 7, "Invalid control character at"),
            ("{\"a\" 1}", 5, "Expecting ':' delimiter"),
            (
                "{\"a\":1,}",
                7,
                "Expecting property name enclosed in double quotes",
            ),
            ("[1,]", 3, "Expecting value"),
            ("[1 2]", 3, "Expecting ',' delimiter"),
            (
                "{a:1}",
                1,
                "Expecting property name enclosed in double quotes",
            ),
            ("", 0, "Expecting value"),
            ("  ", 2, "Expecting value"),
            ("nul", 0, "Expecting value"),
            ("[", 1, "Expecting value"),
            ("{", 1, "Expecting property name enclosed in double quotes"),
            ("{\"a\"", 4, "Expecting ':' delimiter"),
            ("{\"a\":", 5, "Expecting value"),
            ("01", 1, "Extra data"),
            ("1.", 1, "Extra data"),
            ("-", 0, "Expecting value"),
            ("\"abc", 0, "Unterminated string starting at"),
            ("[1,2", 4, "Expecting ',' delimiter"),
            ("{\"a\":1 \"b\":2}", 7, "Expecting ',' delimiter"),
            ("1 2", 2, "Extra data"),
            ("[1,,2]", 3, "Expecting value"),
            ("{\"a\":1}}", 7, "Extra data"),
        ] {
            assert_eq!(le(s), (msg.to_string(), pos), "{s:?}");
        }
    }

    #[test]
    fn loads_values_and_dumps() {
        let v = loads(b"\xef\xbb\xbf {\"z\":1,\"a\":[1.0,1e2,10000000000000000000000,\"\\u00e9\\ud83d\\ude00\"],\"z\":3}").unwrap();
        assert_eq!(
            dumps_response(&v),
            "{\"z\":3,\"a\":[1.0,100.0,10000000000000000000000,\"é😀\"]}"
        );
        assert_eq!(
            dumps_db(&v),
            "{\"z\": 3, \"a\": [1.0, 100.0, 10000000000000000000000, \"\\u00e9\\ud83d\\ude00\"]}"
        );
        assert_eq!(loads(b"\xff"), Err(LoadErr::Decode));
        // UTF-16 with a BOM decodes (to nothing here): "Expecting value" at 0, as CPython
        assert_eq!(
            loads(b"\xff\xfe"),
            Err(LoadErr::Json(JsonErr {
                msg: "Expecting value",
                pos: 0
            }))
        );
        assert_eq!(loads(b"[\x001\x00]\x00").ok(), Some(json!([1]))); // utf-16-le without a BOM, as Python detects it
        assert_eq!(loads(b"[\x001\x00]"), Err(LoadErr::Decode)); // odd length: UnicodeDecodeError
        assert_eq!(loads(b"\x00[\x001\x00]").ok(), Some(json!([1])));
    }

    /// The deepest document the parser accepts must not overflow a worker thread's stack
    /// (a stack overflow aborts the process; it is not a 500), debug build included.
    #[test]
    fn deepest_accepted_nesting_fits_a_worker_stack() {
        let t = std::thread::Builder::new()
            .stack_size(WORKER_STACK / 4) // a quarter of what main() gives the runtime's threads
            .spawn(|| {
                let deep = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
                let v = loads(deep.as_bytes()).unwrap();
                let _ = dumps_response(&v);
                let _ = dumps_db(&v);
                let _ = py_repr(&v);
                let _ = v.clone();
                let too_deep =
                    format!("{}{}", "[".repeat(MAX_DEPTH + 5), "]".repeat(MAX_DEPTH + 5));
                assert_eq!(loads(too_deep.as_bytes()), Err(LoadErr::Decode));
                assert_eq!(loads("[".repeat(100000).as_bytes()), Err(LoadErr::Decode));
                assert_eq!(loads("[".repeat(PY_SCAN_DEPTH + 1).as_bytes()), Err(LoadErr::Decode));
                assert_eq!(
                    loads("[".repeat(PY_SCAN_DEPTH).as_bytes()),
                    Err(LoadErr::Json(JsonErr { msg: "Expecting value", pos: PY_SCAN_DEPTH }))
                );
            })
            .unwrap();
        t.join().unwrap();
    }

    #[test]
    fn str_repr_int() {
        assert_eq!(py_str(&json!("a")), "a");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(
            py_str(&json!({"a": [1, "it's", null]})),
            "{'a': [1, \"it's\", None]}"
        );
        assert_eq!(py_str(&json!("a\nb\u{7}")), "a\nb\u{7}");
        assert_eq!(py_repr(&json!("a\nb\u{7}")), "'a\\nb\\x07'");
        assert_eq!(py_int(&json!("  4 ")), Ok(4));
        assert_eq!(py_int(&json!("1_0")), Ok(10));
        assert_eq!(py_int(&json!(3.9)), Ok(3));
        assert_eq!(py_int(&json!(true)), Ok(1));
        assert_eq!(py_int(&json!("x")), Err(()));
        assert_eq!(py_int(&json!(null)), Err(()));
        assert_eq!(py_int(&json!([1])), Err(()));
        assert_eq!(py_strip("\u{1c} x \u{a0}"), "x");
    }
}
